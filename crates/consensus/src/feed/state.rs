//! Shared state for the feed module.

use crate::{alias::marshal, consensus::Digest};
use alloy_primitives::hex;
use commonware_actor::Feedback;
use commonware_codec::Encode;
use commonware_consensus::{
    Epochable as _, Reporter,
    simplex::{
        scheme::bls12381_threshold::vrf::Scheme,
        types::{Activity, Attributable as _},
    },
    types::{Epoch, Height},
};
use commonware_cryptography::{bls12381::primitives::variant::MinSig, ed25519::PublicKey};
use commonware_utils::Participant;
use parking_lot::RwLock;
use std::{
    collections::HashSet,
    sync::{Arc, OnceLock},
    time::Instant,
};
use tempo_node::rpc::consensus::{
    CertifiedBlock, ConsensusFeed, ConsensusState, Event, Query, SharedEvent, types::Response,
};
use tokio::sync::broadcast;
use tracing::{Level, instrument};

/// Capacity in finalized blocks (one event per block); at ~2 blocks/s this is about a minute.
/// tokio rounds it up to the next power of two, so keep it one. The ring only fills while a
/// subscriber's RPC sink is backpressured, because each subscription task forwards an event
/// before receiving the next and jsonrpsee already buffers up to 1024 messages per connection.
/// tokio drops a slot's value only after every receiver has read it, so a subscriber that stops
/// reading keeps up to this many full blocks alive. A lagged receiver resumes at the oldest
/// retained slot, so this also bounds how stale its replay is. Subscribers skip on lag; clients
/// that need every block can backfill with `consensus_getFinalization`.
const BROADCAST_CHANNEL_SIZE: usize = 128;

/// Internal shared state for the feed.
pub(super) struct FeedState {
    /// Latest finalized block.
    pub(super) latest_finalized: Option<CertifiedBlock>,
}

/// The finalized tip as observed since startup.
#[derive(Clone, Copy, Debug)]
pub struct ObservedTip {
    /// The first observed height. This can be the tip stored before a restart.
    pub first: u64,
    /// The highest observed height.
    pub latest: u64,
    /// When the network last reported its tip. `None` if only the stored tip is known.
    pub heard_at: Option<Instant>,
}

impl ObservedTip {
    fn advance(&mut self, height: u64, heard_at: Option<Instant>) {
        self.latest = self.latest.max(height);
        self.heard_at = heard_at.or(self.heard_at);
    }
}

/// The validators whose votes this node has seen in the latest epoch since startup.
#[derive(Clone, Debug)]
pub(crate) struct SeenVoters {
    epoch: Epoch,
    /// Number of validators voting in the epoch.
    pub(crate) committee: usize,
    /// The validators that voted, including this node.
    pub(crate) voters: HashSet<Participant>,
}

/// Records the votes that a consensus engine accepts, for the readiness check.
#[derive(Clone)]
pub(crate) struct VoteReporter {
    feed_state: FeedStateHandle,
    committee: usize,
}

impl Reporter for VoteReporter {
    type Activity = Activity<Scheme<PublicKey, MinSig>, Digest>;

    fn report(&mut self, activity: Self::Activity) -> Feedback {
        let voter = match &activity {
            Activity::Notarize(vote) => vote.signer(),
            Activity::Nullify(vote) => vote.signer(),
            Activity::Finalize(vote) => vote.signer(),
            _ => return Feedback::Ok,
        };
        self.feed_state
            .observe_vote(activity.epoch(), self.committee, voter);
        Feedback::Ok
    }
}

/// Handle to shared feed state.
///
/// This handle can be cloned and used by both:
/// - The feed actor (to update state when processing finalized blocks)
/// - RPC handlers (implements `ConsensusFeed`)
#[derive(Clone)]
pub struct FeedStateHandle {
    state: Arc<RwLock<FeedState>>,
    /// Tracked apart from the published block, which is missing while its body is unavailable.
    observed_tip: Arc<RwLock<Option<ObservedTip>>>,
    seen_voters: Arc<RwLock<Option<SeenVoters>>>,
    marshal: Arc<OnceLock<marshal::Mailbox>>,
    events_tx: broadcast::Sender<Arc<SharedEvent>>,
}

impl FeedStateHandle {
    /// Create a new feed state handle.
    ///
    /// The marshal mailbox can be set later using `set_marshal`.
    /// Until set, historical finalization lookups will return `None`.
    pub fn new() -> Self {
        let (events_tx, _) = broadcast::channel(BROADCAST_CHANNEL_SIZE);
        Self {
            state: Arc::new(RwLock::new(FeedState {
                latest_finalized: None,
            })),
            observed_tip: Arc::default(),
            seen_voters: Arc::default(),
            marshal: Arc::new(OnceLock::new()),
            events_tx,
        }
    }

    /// Set the marshal mailbox for historical finalization lookups. Should only be called once.
    pub(crate) fn set_marshal(&self, marshal: marshal::Mailbox) {
        let _ = self.marshal.set(marshal);
    }

    /// Update the latest finalized block and broadcast it to RPC subscribers.
    pub(crate) fn publish_certified(&self, block: CertifiedBlock, seen: u64) -> usize {
        self.state.write().latest_finalized = Some(block.clone());
        let subscribers = self.events_tx.receiver_count();
        let _ = self
            .events_tx
            .send(SharedEvent::new(Event::Finalized { block, seen }));
        subscribers
    }

    /// Records a finalized tip reported by marshal. The first one can be the tip that marshal
    /// stored before a restart, so only later ones count as heard from the network.
    pub(super) fn observe_marshal_tip(&self, height: u64) {
        let mut tip = self.observed_tip.write();
        let heard_at = tip.is_some().then(Instant::now);
        tip.get_or_insert(ObservedTip {
            first: height,
            latest: height,
            heard_at,
        })
        .advance(height, heard_at);
    }

    /// Records the finalized tip reported by a follower's upstream node.
    pub(crate) fn observe_upstream_tip(&self, height: u64) {
        let heard_at = Some(Instant::now());
        self.observed_tip
            .write()
            .get_or_insert(ObservedTip {
                first: height,
                latest: height,
                heard_at,
            })
            .advance(height, heard_at);
    }

    /// Returns the finalized tip observed since startup, or `None` before the first one.
    pub fn observed_tip(&self) -> Option<ObservedTip> {
        *self.observed_tip.read()
    }

    /// Returns a reporter that records the votes of an epoch with a committee of this size.
    pub(crate) fn vote_reporter(&self, committee: usize) -> VoteReporter {
        VoteReporter {
            feed_state: self.clone(),
            committee,
        }
    }

    /// Records a vote. The engine of the previous epoch can still report votes after the next one
    /// started; those are ignored.
    fn observe_vote(&self, epoch: Epoch, committee: usize, voter: Participant) {
        let mut seen = self.seen_voters.write();
        if seen.as_ref().is_none_or(|seen| seen.epoch < epoch) {
            *seen = Some(SeenVoters {
                epoch,
                committee,
                voters: HashSet::new(),
            });
        }
        if let Some(seen) = seen.as_mut().filter(|seen| seen.epoch == epoch) {
            seen.voters.insert(voter);
        }
    }

    /// Returns the voters seen since startup, or `None` before the first vote.
    pub(crate) fn seen_voters(&self) -> Option<SeenVoters> {
        self.seen_voters.read().clone()
    }

    /// Get the marshal mailbox, logging if not yet set.
    fn marshal(&self) -> Option<marshal::Mailbox> {
        let marshal = self.marshal.get().cloned();
        if marshal.is_none() {
            tracing::debug!("marshal not yet set");
        }
        marshal
    }
}

impl Default for FeedStateHandle {
    fn default() -> Self {
        Self::new()
    }
}

impl std::fmt::Debug for FeedStateHandle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let state = self.state.read();
        f.debug_struct("FeedStateHandle")
            .field("latest_finalized", &state.latest_finalized)
            .field("marshal_set", &self.marshal.get().is_some())
            .field("subscriber_count", &self.events_tx.receiver_count())
            .finish()
    }
}

impl ConsensusFeed for FeedStateHandle {
    #[instrument(skip_all, fields(%query), ret(level = Level::DEBUG, Display))]
    async fn get_finalization(&self, query: Query) -> Response<CertifiedBlock> {
        match query {
            Query::Latest => self
                .state
                .read()
                .latest_finalized
                .clone()
                .map_or(Response::Missing("certifications"), Response::Success),
            Query::Height(height) => 'process: {
                let height = Height::new(height);
                let Some(marshal) = self.marshal() else {
                    break 'process Response::NotReady;
                };

                let Some(finalization) = marshal.get_finalization(height).await else {
                    break 'process Response::Missing("certificate");
                };
                let Some(block) = marshal.get_block(height).await else {
                    break 'process Response::Missing("block");
                };

                Response::Success(CertifiedBlock {
                    epoch: finalization.proposal.round.epoch().get(),
                    view: finalization.proposal.round.view().get(),
                    block: block.inner().execution_block(),
                    digest: finalization.proposal.payload.0,
                    certificate: hex::encode(finalization.encode()),
                })
            }
        }
    }

    async fn get_latest(&self) -> ConsensusState {
        ConsensusState {
            finalized: self.state.read().latest_finalized.clone(),
            notarized: None,
        }
    }

    async fn subscribe(&self) -> Option<broadcast::Receiver<Arc<SharedEvent>>> {
        Some(self.events_tx.subscribe())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stored_tip_is_not_heard_from_the_network() {
        let feed = FeedStateHandle::new();
        assert!(feed.observed_tip().is_none());

        feed.observe_marshal_tip(5);
        let tip = feed.observed_tip().unwrap();
        assert_eq!((tip.first, tip.latest), (5, 5));
        assert!(tip.heard_at.is_none());

        feed.observe_marshal_tip(7);
        let tip = feed.observed_tip().unwrap();
        assert_eq!((tip.first, tip.latest), (5, 7));
        assert!(tip.heard_at.is_some());
    }

    #[test]
    fn counts_each_voter_once_in_the_latest_epoch() {
        let feed = FeedStateHandle::new();
        assert!(feed.seen_voters().is_none());

        let vote = |epoch, committee, voter| {
            feed.observe_vote(Epoch::new(epoch), committee, Participant::new(voter));
            let seen = feed.seen_voters().unwrap();
            (seen.committee, seen.voters.len())
        };
        assert_eq!(vote(1, 4, 0), (4, 1));
        assert_eq!(vote(1, 4, 0), (4, 1));
        assert_eq!(vote(1, 4, 1), (4, 2));
        assert_eq!(vote(2, 5, 0), (5, 1));
        assert_eq!(vote(1, 4, 2), (5, 1));
    }

    #[test]
    fn upstream_confirms_stored_tip_without_lowering_it() {
        let feed = FeedStateHandle::new();
        feed.observe_marshal_tip(5);
        feed.observe_upstream_tip(4);

        let tip = feed.observed_tip().unwrap();
        assert_eq!((tip.first, tip.latest), (5, 5));
        assert!(tip.heard_at.is_some());
    }
}
