//! The `tempo` RLPx subprotocol for gossiping consensus finalization
//! certificates between Tempo nodes.
//!
//! A follower with gossip ingest enabled processes this protocol alongside
//! upstream RPC. This provides a second finalization path, so an unavailable or
//! unresponsive RPC server does not by itself stop follower progress. The
//! follower can receive a certified tip from a peer, verify it with the scheme
//! of that epoch, and update its execution layer.
//!
//! By default a node announces both versions. In `tempo/1` every node pushes every
//! certificate to every peer. In `tempo/2` a node announces the round it holds
//! and sends the certificate only to the peers that asked for it, so a follower
//! receives about one copy however many peers it has.
//!
//! This module contains the code that must live next to reth: the frame format,
//! the streams polled by reth's session manager, and the coordinator that shows
//! consensus one session per peer whatever connections back it. The transport
//! enforces byte-level guards and a per-connection rate limit. Consensus handles
//! the rules for asking, peer fairness, verification limits, and certificate
//! verification. The transport does not inspect certificate payloads because
//! the consensus crate already depends on the node crate. The dependency cannot
//! point in both directions.

pub mod peer_control;
pub mod transport;
pub mod wire;

pub use peer_control::{NoPeerControl, PeerControl};
pub use transport::{
    Config, Delivery, Frame, GossipProtocol, PeerEvent, Session, TransportHandle, TransportSender,
    Versions, init,
};
