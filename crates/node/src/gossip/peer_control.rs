//! Peer control for the `tempo` subprotocol.
//!
//! Consensus decides whether a certificate is invalid because it owns the
//! epoch scheme. Reth's network handle applies the report and decides when
//! reputation warrants a ban.

use reth_ethereum::network::api::{PeerId, Peers, ReputationChangeKind};

/// Applies reputation changes to a peer and ends its sessions.
pub trait PeerControl: Send + Sync + 'static {
    /// Penalizes a peer for a malformed message or a certificate that fails
    /// verification with an available scheme.
    fn penalize(&self, peer: PeerId);

    /// Closes the connection to a peer that broke the rules of `tempo/2`
    /// without changing its reputation. The peer may connect again.
    fn disconnect(&self, peer: PeerId);
}

impl<N: Peers + 'static> PeerControl for N {
    fn penalize(&self, peer: PeerId) {
        self.reputation_change(peer, ReputationChangeKind::BadMessage);
    }

    fn disconnect(&self, peer: PeerId) {
        self.disconnect_peer(peer);
    }
}

/// A no-op implementation for tests that do not exercise reputation.
#[derive(Debug, Clone, Copy, Default)]
pub struct NoPeerControl;

impl PeerControl for NoPeerControl {
    fn penalize(&self, _peer: PeerId) {}

    fn disconnect(&self, _peer: PeerId) {}
}
