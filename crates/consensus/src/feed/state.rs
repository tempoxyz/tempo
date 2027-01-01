//! Shared state for the feed module.

use crate::{
    alias::marshal,
    consensus::{Block, Digest},
};
use alloy_primitives::hex;
use commonware_codec::Encode;
use commonware_consensus::{Heightable as _, types::Height};
use commonware_cryptography::Digested;
use parking_lot::RwLock;
use std::sync::{Arc, OnceLock, Weak};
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
    /// The feed must not keep a proposal or its access list alive.
    proposals: [Weak<Block>; 8],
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
                proposals: Default::default(),
            })),
            marshal: Arc::new(OnceLock::new()),
            events_tx,
        }
    }

    /// Set the marshal mailbox for historical finalization lookups. Should only be called once.
    pub(crate) fn set_marshal(&self, marshal: marshal::Mailbox) {
        let _ = self.marshal.set(marshal);
    }

    /// Remember a benchmark proposal while consensus still holds the body.
    /// Never wait for an RPC reader on the proposal path.
    pub(crate) fn remember_proposal(&self, block: &Digested<Block>) {
        if let Some(mut state) = self.state.try_write() {
            state.proposals.rotate_right(1);
            state.proposals[0] = Arc::downgrade(&block.inner_shared());
        }
    }

    /// Only reuse the exact block named by the tip. The same height can have
    /// siblings, and a certificate can arrive after the proposal was dropped.
    pub(super) fn proposal(&self, height: Height, digest: Digest) -> Option<Arc<Block>> {
        self.state
            .read()
            .proposals
            .iter()
            .filter_map(Weak::upgrade)
            .find(|block| block.digest() == digest && block.height() == height)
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
    use alloy_consensus::Header;
    use reth_primitives_traits::SealedBlock;
    use tempo_primitives::{BlockBody, TempoHeader};

    fn proposal(number: u64, tag: u8) -> Digested<Block> {
        let sealed = SealedBlock::seal_slow(tempo_primitives::Block {
            header: TempoHeader {
                inner: Header {
                    number,
                    extra_data: vec![tag].into(),
                    ..Default::default()
                },
                ..Default::default()
            },
            body: BlockBody::default(),
        });
        Block::try_from_execution_block(sealed).unwrap().into()
    }

    #[test]
    fn a_tip_selects_the_right_sibling_without_retaining_the_body() {
        let feed = FeedStateHandle::new();
        let a = proposal(123, 1);
        let b = proposal(123, 2);
        let height = a.inner().height();
        let digest = a.inner().digest();
        feed.remember_proposal(&b);
        assert!(feed.proposal(height, digest).is_none());
        feed.remember_proposal(&a);
        assert!(feed.proposal(height.next(), digest).is_none());
        assert!(Arc::ptr_eq(
            &feed.proposal(height, digest).unwrap(),
            &a.inner_shared()
        ));
        assert!(Arc::ptr_eq(
            &feed.proposal(height, b.inner().digest()).unwrap(),
            &b.inner_shared()
        ));

        drop(a);
        assert!(feed.proposal(height, digest).is_none());
    }

    #[test]
    fn readers_and_eviction_leave_the_archive_as_the_fallback() {
        let feed = FeedStateHandle::new();
        let first = proposal(1, 0);
        let height = first.inner().height();
        let digest = first.inner().digest();
        let reader = feed.state.read();
        feed.remember_proposal(&first);
        drop(reader);
        assert!(feed.proposal(height, digest).is_none());

        feed.remember_proposal(&first);
        let capacity = feed.state.read().proposals.len();
        for _ in 1..capacity {
            feed.remember_proposal(&proposal(2, 1));
        }
        assert!(feed.proposal(height, digest).is_some());
        feed.remember_proposal(&proposal(3, 2));
        assert!(feed.proposal(height, digest).is_none());
    }
}
