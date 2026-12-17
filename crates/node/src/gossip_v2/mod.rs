//! The `tempo/2` RLPx subprotocol for gossiping consensus finalization
//! certificates between Tempo nodes.
//!
//! A node announces the round it holds and sends the certificate only to the
//! peers that asked for it, so a follower receives about one copy however many
//! peers it has. [`wire`] describes the frames and who sends what.
//!
//! `tempo/2` shares no code with `tempo/1` in [`crate::gossip`]. A node can
//! offer either or both. Two peers that both offer both use `tempo/2`, because
//! RLPx keeps the highest version of a name that both announce.
//!
//! This module contains the code that must live next to reth: the frame format,
//! the streams polled by reth's session manager, and the coordinator that hides
//! transient duplicate connections behind one logical peer. The transport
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
    init,
};
