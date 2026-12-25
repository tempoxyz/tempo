//! Shared state for the feed module.

use crate::alias::marshal;
use alloy_consensus::BlockHeader as _;
use alloy_primitives::hex;
use commonware_codec::Encode;
use commonware_consensus::types::Height;
use parking_lot::RwLock;
use std::sync::{Arc, OnceLock};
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
    /// Height of the first finalized block published after startup.
    first_finalized_height: Option<u64>,
}

/// Heights of the finalized blocks published to the feed since startup.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FinalizedHeights {
    /// The first published block. This can be the tip stored before a restart.
    pub first: u64,
    /// The latest published block.
    pub latest: u64,
}

/// Handle to shared feed state.
///
/// This handle can be cloned and used by both:
/// - The feed actor (to update state when processing finalized blocks)
/// - RPC handlers (implements `ConsensusFeed`)
#[derive(Clone)]
pub struct FeedStateHandle {
    state: Arc<RwLock<FeedState>>,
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
                first_finalized_height: None,
            })),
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
        {
            let mut state = self.state.write();
            state
                .first_finalized_height
                .get_or_insert(block.block.number());
            state.latest_finalized = Some(block.clone());
        }
        let subscribers = self.events_tx.receiver_count();
        let _ = self
            .events_tx
            .send(SharedEvent::new(Event::Finalized { block, seen }));
        subscribers
    }

    /// Returns the finalized heights published since startup, or `None` before the first one.
    pub fn finalized_heights(&self) -> Option<FinalizedHeights> {
        let state = self.state.read();
        Some(FinalizedHeights {
            first: state.first_finalized_height?,
            latest: state.latest_finalized.as_ref()?.block.number(),
        })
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
