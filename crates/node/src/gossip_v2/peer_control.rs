//! Peer reputation for `tempo/2`.
//!
//! Consensus decides whether a certificate is invalid because it owns the
//! epoch scheme. Reth's network handle applies the report and decides when
//! reputation warrants a ban.
//!
//! Reputation belongs to the peer and outlives its connections. Closing a
//! connection does not: consensus closes one session through
//! [`TransportSender::close`](super::TransportSender::close), which cannot
//! reach a later connection of the same peer.

use reth_ethereum::network::api::{PeerId, Peers, ReputationChangeKind};

/// Applies reputation changes to a peer.
pub trait PeerControl: Send + Sync + 'static {
    /// Penalizes a peer for a malformed message or a certificate that fails
    /// verification with an available scheme.
    fn penalize(&self, peer: PeerId);
}

impl<N: Peers + 'static> PeerControl for N {
    fn penalize(&self, peer: PeerId) {
        self.reputation_change(peer, ReputationChangeKind::BadMessage);
    }
}

/// A no-op implementation for tests that do not exercise reputation.
#[derive(Debug, Clone, Copy, Default)]
pub struct NoPeerControl;

impl PeerControl for NoPeerControl {
    fn penalize(&self, _peer: PeerId) {}
}
