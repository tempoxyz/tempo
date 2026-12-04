//! The consensus p2p network and the size limit of its messages.
use std::num::NonZeroU32;
use tempo_pq::scheme::Scheme;

use commonware_actor::Feedback;
use commonware_consensus::{
    marshal::{self, standard::Standard},
    simplex,
};
use commonware_cryptography::ed25519::{PrivateKey, PublicKey};
use commonware_p2p::{
    Address, AddressableManager, AddressableTrackedPeers, PeerSetSubscription, Provider,
    TrackedPeers, authenticated::lookup, utils::mux,
};
use commonware_runtime::Supervisor as _;
use commonware_stream::cups;
use commonware_utils::ordered;
use eyre::OptionExt as _;
use tempo_pq::{
    handshake::{self, Directory, HybridSakeCups, Suite},
    scheme::MlDsaPrivateKey,
};

use crate::{
    Args,
    consensus::{Digest, block::Block},
    dkg,
};

/// Returns the p2p payload limit admitting every message consensus sends for committees of at
/// most `max_participants`.
///
/// Finalized and notarized backfill responses carry a certificate with a full block, so the limit
/// exceeds the largest block. Simplex and DKG run on muxer subchannels, so their payloads carry a
/// subchannel prefix; marshal and broadcast do not.
///
/// # Panics
///
/// Panics if the limit does not fit in a `u32`. A limit above the transport maximum makes
/// starting the p2p network panic instead.
pub(crate) fn max_message_size(max_participants: NonZeroU32) -> u32 {
    commonware_p2p::max_message_size([
        mux::prefixed(simplex::max_payload_size::<Scheme, Digest>(
            max_participants.get(),
        )),
        marshal::max_payload_size::<Standard<Block>, Scheme>(max_participants.get(), &()),
        mux::prefixed(dkg::max_message_size(max_participants)),
    ])
}

/// Authenticates peers with commonware's SAKE, running the hybrid handshake of
/// [`tempo_pq::handshake`]: X25519 + ML-KEM-768 key exchange, signed by both the Ed25519 identity
/// and the ML-DSA-65 key registered for each peer.
///
/// Every peer is registered with a suite carrying its hybrid key, which runs SAKE V2. A node on
/// the classical handshake (SAKE V0, X25519, Ed25519 alone) cannot connect, so every validator
/// must switch together; records keep CUPS V1 over ChaCha20-Poly1305.
fn p2p_upgrader(
    signing_key: PrivateKey,
    pq_signing_key: MlDsaPrivateKey,
    synchrony_bound: std::time::Duration,
    max_handshake_age: std::time::Duration,
) -> HybridSakeCups {
    handshake::upgrader(
        tempo_pq::hybrid::PrivateKey::from_parts(signing_key, pq_signing_key),
        synchrony_bound,
        max_handshake_age,
        cups::Version::V1,
    )
}

/// The p2p network's peer manager, which registers each tracked peer with the handshake suite
/// that carries its hybrid key.
///
/// The suite of a peer is read from `directory` when its peer set is tracked, and the network
/// keeps it for as long as it tracks that set. The caller must therefore fill `directory` with
/// the keys of a peer set before it tracks the set. [`Self::overwrite`] only changes addresses
/// and keeps every peer's suites.
#[derive(Clone, Debug)]
pub(crate) struct PeerManager {
    oracle: lookup::Oracle<PublicKey, Suite>,
    directory: Directory,
}

impl PeerManager {
    pub(crate) const fn new(
        oracle: lookup::Oracle<PublicKey, Suite>,
        directory: Directory,
    ) -> Self {
        Self { oracle, directory }
    }

    /// Pairs each peer's address with the suite `directory` gives it.
    fn with_suites(
        &self,
        peers: &ordered::Map<PublicKey, Address>,
    ) -> ordered::Map<PublicKey, (Address, Suite)> {
        ordered::Map::from_iter_dedup(
            peers
                .iter_pairs()
                .map(|(key, address)| (key.clone(), (address.clone(), self.directory.suite(key)))),
        )
    }
}

impl Provider for PeerManager {
    type PublicKey = PublicKey;

    async fn peer_set(&mut self, id: u64) -> Option<TrackedPeers<PublicKey>> {
        self.oracle.peer_set(id).await
    }

    async fn subscribe(&mut self) -> PeerSetSubscription<PublicKey> {
        self.oracle.subscribe().await
    }
}

impl AddressableManager for PeerManager {
    fn track<R>(&mut self, id: u64, peers: R) -> Feedback
    where
        R: Into<AddressableTrackedPeers<PublicKey>> + Send,
    {
        let peers = peers.into();
        let peers = AddressableTrackedPeers::new(
            self.with_suites(&peers.primary),
            self.with_suites(&peers.secondary),
        );
        self.oracle.track_suites(id, peers)
    }

    fn overwrite(&mut self, peers: ordered::Map<PublicKey, Address>) -> Feedback {
        self.oracle.overwrite(peers)
    }
}

/// Starts the consensus p2p network with every message size limited to `max_message_size`.
pub(crate) async fn instantiate(
    context: &commonware_runtime::tokio::Context,
    config: &Args,
    signing_key: PrivateKey,
    pq_signing_key: MlDsaPrivateKey,
    max_message_size: u32,
) -> eyre::Result<(
    lookup::Network<commonware_runtime::tokio::Context, HybridSakeCups>,
    lookup::Oracle<PublicKey, Suite>,
)> {
    // TODO: Find out why `union_unique` should be used. This is the only place
    // where `NAMESPACE` is used at all. We follow alto's example for now.
    let namespace = commonware_utils::union_unique(crate::config::NAMESPACE, b"_P2P");
    let cfg = lookup::Config {
        namespace,
        handshake: p2p_upgrader(
            signing_key,
            pq_signing_key,
            config.synchrony_bound.into_duration(),
            config.handshake_stale_after.into_duration(),
        ),
        listen: config.listen_address,
        max_message_size,
        mailbox_size: config.mailbox_size,
        send_batch_size: commonware_utils::NZUsize!(8),
        bypass_ip_check: config.bypass_ip_check,
        allow_private_ips: config.allow_private_ips,
        allow_dns: config.allow_dns,
        tracked_peer_sets: crate::config::PEERSETS_TO_TRACK,
        max_peers_per_set: config
            .max_peers_per_set
            .try_into()
            .expect("a u32 always fits in usize on supported targets"),
        handshake_timeout: config.handshake_timeout.into_duration(),
        dial_timeout: config.dial_timeout.into_duration(),
        max_concurrent_handshakes: config.max_concurrent_handshakes,
        block_duration: config.time_to_unblock_byzantine_peer.into_duration(),
        dial_frequency: config.wait_before_peers_redial.into_duration(),
        ping_frequency: config.wait_before_peers_reping.into_duration(),
        peer_connection_cooldown: config.connection_per_peer_min_period.into_duration(),
        allowed_handshake_rate_per_ip: commonware_runtime::Quota::with_period(
            config.handshake_per_ip_min_period.into_duration(),
        )
        .ok_or_eyre("handshake per ip min period must be non-zero")?,
        allowed_handshake_rate_per_subnet: commonware_runtime::Quota::with_period(
            config.handshake_per_subnet_min_period.into_duration(),
        )
        .ok_or_eyre("handshake per subnet min period must be non-zero")?,
    };

    Ok(lookup::Network::new(context.child("network"), cfg))
}

#[cfg(test)]
mod tests {
    use super::max_message_size;

    /// Pins the derived limit so any change to it, from Tempo or a commonware upgrade, is
    /// reviewed: all peers must agree on it.
    #[test]
    fn max_message_size_for_20_validators_is_pinned() {
        assert_eq!(max_message_size(commonware_utils::NZU32!(20)), 8_454_976);
    }
}
