//! The consensus p2p network and the size limit of its messages.
use std::num::NonZeroU32;

use commonware_consensus::{
    marshal::{self, standard::Standard},
    simplex,
};
use commonware_cryptography::{
    ChaCha20Poly1305, Signer as _,
    ed25519::{PrivateKey, PublicKey},
    ml_dsa::{self, MlDsa65},
    ml_kem::MlKem768,
};
use commonware_p2p::{authenticated::lookup, utils::mux};
use commonware_runtime::Supervisor as _;
use commonware_stream::{
    SakeCups, SakeCupsSuite,
    cups::{self, Cups},
    sake::{self, Sake},
};
use eyre::OptionExt as _;

use crate::{
    Args,
    alias::ConsensusScheme,
    consensus::{Digest, block::Block},
    dkg,
};

/// Post-quantum P2P stream upgrader using ML-KEM-768 and ML-DSA-65.
pub(crate) type P2pUpgrader =
    SakeCups<ml_dsa::PrivateKey<MlDsa65>, ChaCha20Poly1305, MlKem768, PublicKey>;

/// Per-peer handshake suite carrying the peer's ML-DSA-65 public key.
pub type P2pSuite = SakeCupsSuite<ml_dsa::PublicKey<MlDsa65>>;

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
        mux::prefixed(simplex::max_payload_size::<ConsensusScheme, Digest>(
            max_participants.get(),
        )),
        marshal::max_payload_size::<Standard<Block>, ConsensusScheme>(max_participants.get(), &()),
        mux::prefixed(dkg::max_message_size(max_participants)),
    ])
}

/// Builds the ML-KEM-768 + ML-DSA-65 SAKE V1 / CUPS V1 upgrader.
fn p2p_upgrader(
    name: PublicKey,
    ml_dsa_signer: ml_dsa::PrivateKey<MlDsa65>,
    synchrony_bound: std::time::Duration,
    max_handshake_age: std::time::Duration,
) -> P2pUpgrader {
    Cups::new(
        Sake {
            name,
            signer: ml_dsa_signer,
            kem: MlKem768,
            synchrony_bound,
            max_handshake_age,
            version: sake::Version::V1,
        },
        cups::Version::V1,
    )
}

/// Starts the consensus p2p network with every message size limited to `max_message_size`.
pub(crate) async fn instantiate(
    context: &commonware_runtime::tokio::Context,
    config: &Args,
    signing_key: PrivateKey,
    max_message_size: u32,
) -> eyre::Result<(
    lookup::Network<commonware_runtime::tokio::Context, P2pUpgrader>,
    lookup::Oracle<PublicKey, P2pSuite>,
)> {
    // TODO: Find out why `union_unique` should be used. This is the only place
    // where `NAMESPACE` is used at all. We follow alto's example for now.
    let namespace = commonware_utils::union_unique(crate::config::NAMESPACE, b"_P2P");
    let name = signing_key.public_key();
    let ml_dsa_signer = tempo_consensus_config::derive_ml_dsa_key(&signing_key);
    let cfg = lookup::Config {
        namespace,
        handshake: p2p_upgrader(
            name,
            ml_dsa_signer,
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
        assert!(max_message_size(commonware_utils::NZU32!(20)) > 8_388_780);
    }
}
