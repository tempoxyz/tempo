//! The non-reth/non-chainspec part of the node configuration.
//!
//! This is a verbatim copy of the alto config for now.
//!
//! It feels more apt to call this "config" rather than "genesis" as both
//! summit and the tempo node are doing: the validator set is
//! not coming to consensus over the information contained in this type,
//! and neither does this information feed into the genesis block generated
//! by the execution client/reth. This genesis block is entirely the domain
//! of the chainspec, which is separate from the config.

use std::num::{NonZeroU32, NonZeroUsize};

use commonware_utils::NZUsize;
use governor::Quota;

// Hardcoded values to configure commonware's alto toy chain. These could be made into
// configuration variables at some point.
pub const VOTES_CHANNEL_IDENT: commonware_p2p::Channel = 0;
pub const CERTIFICATES_CHANNEL_IDENT: commonware_p2p::Channel = 1;
pub const RESOLVER_CHANNEL_IDENT: commonware_p2p::Channel = 2;
pub const BROADCASTER_CHANNEL_IDENT: commonware_p2p::Channel = 3;
pub const MARSHAL_CHANNEL_IDENT: commonware_p2p::Channel = 4;
pub const DKG_CHANNEL_IDENT: commonware_p2p::Channel = 5;

/// Number of peer sets the lookup network retains.
///
/// Each tracked set is the full union of current players, next players, and
/// active validators, so older sets only keep connections alive to peers that
/// have left that union. Retaining a single set disconnects them at the
/// boundary and keeps the derived channel mailboxes (sized by
/// `max_peers_per_set * tracked_peer_sets * burst`) at one third of the cost.
pub(crate) const PEERSETS_TO_TRACK: NonZeroUsize = NZUsize!(1);

#[cfg(not(test))]
pub(crate) const BLOCKS_FREEZER_TABLE_INITIAL_SIZE_BYTES: u32 = 2u32.pow(21); // 100MB
#[cfg(test)]
pub(crate) const BLOCKS_FREEZER_TABLE_INITIAL_SIZE_BYTES: u32 = 2u32.pow(8);

pub const BROADCASTER_LIMIT: Quota =
    Quota::per_second(NonZeroU32::new(8).expect("value is not zero"));
/// Broadcast limit with leader terms. One peer sends every block of a term, and a
/// block dropped by the limiter costs its leader the rest of the term.
pub const LEADER_TERM_BROADCASTER_LIMIT: Quota =
    Quota::per_second(NonZeroU32::new(64).expect("value is not zero"));
pub const DKG_LIMIT: Quota = Quota::per_second(NonZeroU32::new(128).expect("value is not zero"));
pub const MARSHAL_LIMIT: Quota = Quota::per_second(NonZeroU32::new(8).expect("value is not zero"));
pub const VOTES_LIMIT: Quota = Quota::per_second(NonZeroU32::new(128).expect("value is not zero"));
pub const CERTIFICATES_LIMIT: Quota =
    Quota::per_second(NonZeroU32::new(128).expect("value is not zero"));
pub const RESOLVER_LIMIT: Quota =
    Quota::per_second(NonZeroU32::new(128).expect("value is not zero"));
pub const NAMESPACE: &[u8] = b"TEMPO";
