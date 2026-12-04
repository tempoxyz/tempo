//! Tracks active peers and consists of an [`Actor`] and a [`Mailbox`].
//!
//! This actor acts as a layer on top of the commonware p2p network actor. It
//! reads chain state to determine who this node should peer with, and registers
//! these peers with the P2P actor.
//!
//! The actor is configured via [`Config`] passed to the [`init`] function.
//!
//! Other parts of the system interact with the actor through its [`Mailbox`],
//! which implements [`commonware_p2p::Provider`] (forwarded to the P2P actor)
//! and [`commonware_consensus::Reporter`] to receive
//! [`crate::executor::Finalized`] blocks from the executor actor.
//!
//! # How peers are determined
//!
//! Peers are read from two pieces of finalized state:
//!
//! - the DKG outcome in the header of the latest epoch boundary block at or
//!   below the highest finalized block;
//! - the Validator Config V2 contract at the highest finalized block.
//!
//! The highest finalized block is the latest one the executor reported. The
//! executor first reports the finalized block it starts from, after its
//! startup backfill, and then each block once the execution layer accepted
//! the forkchoice update finalizing it, so its state is readable by hash.
//!
//! The peer set is split into two tiers:
//!
//! 1. **Primary**: the players of the DKG outcome.
//! 2. **Secondary**: the next players of the DKG outcome and the contract's
//!    active validators, minus those already primary.
//!
//! Addresses for all peers are resolved against the contract. DKG peers that
//! are no longer active are looked up by public key; every DKG peer must have
//! a well-formed entry in the contract.
//!
//! # When peers are updated
//!
//! No peers are read before the executor's first report. Peers are read on
//! every finalized block reported by the executor, and the latest report is
//! read again every 30 seconds without a new one. A new peer set is tracked
//! under the finalized height it was read at when its membership changes;
//! when only addresses change, the existing set's addresses are overwritten.

use std::{num::NonZeroU32, sync::Arc};

use commonware_actor::Feedback;
use commonware_consensus::types::FixedEpocher;
use commonware_cryptography::ed25519::PublicKey;
use commonware_p2p::{
    Address, AddressableManager, AddressableTrackedPeers, Provider, authenticated::lookup,
};
use commonware_runtime::{Clock, Metrics, Spawner};
use commonware_utils::ordered;
use futures::channel::mpsc;
use reth_provider::HeaderProvider as _;
use tempo_dkg_onchain_artifacts::MlDsaKeys;
use tempo_node::TempoFullNode;
use tempo_primitives::TempoHeader;

use crate::{network::P2pSuite, validators::ExecutionNode};

mod actor;
mod ingress;

pub(crate) use actor::Actor;
pub(crate) use ingress::Mailbox;

/// Oracle capability used by the peer manager to register peer sets (with per-peer PQ suites
/// on the real lookup network, or address-only on simulated test networks).
pub trait PeerOracle: Provider<PublicKey = PublicKey> + Clone + Send + Sync + 'static {
    fn track_peers(
        &mut self,
        id: u64,
        primary: ordered::Map<PublicKey, (Address, P2pSuite)>,
        secondary: ordered::Map<PublicKey, (Address, P2pSuite)>,
    ) -> Feedback;

    fn overwrite_addresses(&mut self, peers: ordered::Map<PublicKey, Address>) -> Feedback;
}

impl PeerOracle for lookup::Oracle<PublicKey, P2pSuite> {
    fn track_peers(
        &mut self,
        id: u64,
        primary: ordered::Map<PublicKey, (Address, P2pSuite)>,
        secondary: ordered::Map<PublicKey, (Address, P2pSuite)>,
    ) -> Feedback {
        self.track_suites(id, AddressableTrackedPeers::new(primary, secondary))
    }

    fn overwrite_addresses(&mut self, peers: ordered::Map<PublicKey, Address>) -> Feedback {
        self.overwrite(peers)
    }
}

impl<E: Clock + Send + Sync + 'static> PeerOracle
    for commonware_p2p::simulated::SocketManager<PublicKey, E>
{
    fn track_peers(
        &mut self,
        id: u64,
        primary: ordered::Map<PublicKey, (Address, P2pSuite)>,
        secondary: ordered::Map<PublicKey, (Address, P2pSuite)>,
    ) -> Feedback {
        let primary =
            ordered::Map::from_iter_dedup(primary.into_iter().map(|(k, (addr, _))| (k, addr)));
        let secondary =
            ordered::Map::from_iter_dedup(secondary.into_iter().map(|(k, (addr, _))| (k, addr)));
        AddressableManager::track(self, id, AddressableTrackedPeers::new(primary, secondary))
    }

    fn overwrite_addresses(&mut self, peers: ordered::Map<PublicKey, Address>) -> Feedback {
        AddressableManager::overwrite(self, peers)
    }
}

/// Configuration of the peer manager actor.
pub(crate) struct Config<TOracle, TExecutionNode> {
    /// The mailbox to the P2P network to register the peer sets.
    pub(crate) oracle: TOracle,
    /// A handle to the full execution node to read block headers and look up
    /// the Validator Config contract
    pub(crate) execution_node: Arc<TExecutionNode>,
    /// The  epoch strategy used by the node.
    pub(crate) epoch_strategy: FixedEpocher,
    /// The P2P network's maximum peer set size. The network panics on larger
    /// peer sets; a warning is logged past 2/3 of it.
    pub(crate) max_peers: NonZeroU32,
    /// Fallback ML-DSA-65 public keys when booting on a pre-PQ genesis.
    pub(crate) fallback_ml_dsa_keys: Option<Arc<MlDsaKeys>>,
}

/// Initializes the actor. It reads no peers until the executor reports a
/// finalized block.
pub(crate) fn init<TContext, TPeerManager, TExecutionNode>(
    context: TContext,
    config: Config<TPeerManager, TExecutionNode>,
) -> (Actor<TContext, TPeerManager, TExecutionNode>, Mailbox)
where
    TContext: Clock + Metrics + Spawner,
    TPeerManager: PeerOracle,
    TExecutionNode: ExecutionLayer,
{
    let (tx, rx) = mpsc::unbounded();
    let actor = Actor::new(context, config, rx);
    let mailbox = Mailbox::new(tx);
    (actor, mailbox)
}

/// Execution-layer reads used to discover peers at reported finalized blocks.
pub(crate) trait ExecutionLayer: ExecutionNode + Send + Sync + 'static {
    fn header_by_number(&self, height: u64) -> eyre::Result<Option<TempoHeader>>;
}

impl ExecutionLayer for TempoFullNode {
    fn header_by_number(&self, height: u64) -> eyre::Result<Option<TempoHeader>> {
        self.provider
            .header_by_number(height)
            .map_err(eyre::Report::new)
    }
}
