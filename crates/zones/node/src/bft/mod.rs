//! Simplex BFT consensus among a zone's quorum members.
//!
//! Enabled by the manifest's `[consensus]` section in place of the portal leadership schedule.
//! Every quorum member votes with its Ed25519 P2P identity. Leaders are stable: one member
//! proposes every block of a term until the term ends or is nullified because the leader
//! stalled. Proposed blocks spread through marshal's buffered broadcast, and marshal backfills
//! the finalized blocks a member missed. The proposer of each finalized block is published to
//! the [`LeadershipSchedule`](zone_p2p::LeadershipSchedule), so it settles batches, receives
//! forwarded transactions, and reports the leader role.

mod application;
mod block;
mod engine;

use std::{num::NonZeroUsize, time::Duration};

use commonware_consensus::types::{Epoch, Round, TermLength, View};
use commonware_cryptography::ed25519::PublicKey;
use commonware_runtime::{Spawner as _, Supervisor as _};
use commonware_utils::{NZUsize, ordered::Set};
use eyre::{OptionExt as _, WrapErr as _};
use reth_primitives_traits::SealedBlock;
use tokio::sync::oneshot;
use zone_p2p::{ConsensusConfig, ConsensusNetwork, ZoneManifest};
use zone_sequencer::ZoneSequencerProvider;

pub(crate) use application::Config as ApplicationConfig;

/// Finalized blocks marshal may hand out before the first is applied.
const MAX_PENDING_ACKS: NonZeroUsize = NZUsize!(16);
/// Prefix of the consensus storage partitions under the P2P storage directory.
const PARTITION_PREFIX: &str = "zone-consensus";

/// Local consensus timeouts. Members may use different values.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ConsensusTimeouts {
    leader: Duration,
    certification: Duration,
    stall: Duration,
}

impl ConsensusTimeouts {
    /// Validates the timeouts.
    ///
    /// `leader` bounds the wait for a proposal and must cover a Tempo block interval, since
    /// every zone block imports a new Tempo header. `certification` bounds the wait for a
    /// proposal to certify and must exceed `leader`. `stall` bounds how long a view may stay
    /// unfinalized before the term's leader is evicted, and must be non-zero.
    pub fn new(
        leader: Duration,
        certification: Duration,
        stall: Duration,
    ) -> Result<Self, ConsensusTimeoutsError> {
        if leader.is_zero() {
            return Err(ConsensusTimeoutsError::ZeroLeaderTimeout);
        }
        if certification <= leader {
            return Err(ConsensusTimeoutsError::CertificationNotAboveLeader {
                leader,
                certification,
            });
        }
        if stall.is_zero() {
            return Err(ConsensusTimeoutsError::ZeroStallTimeout);
        }
        Ok(Self {
            leader,
            certification,
            stall,
        })
    }
}

impl Default for ConsensusTimeouts {
    fn default() -> Self {
        Self {
            leader: Duration::from_secs(5),
            certification: Duration::from_secs(10),
            stall: Duration::from_secs(30),
        }
    }
}

/// Invalid [`ConsensusTimeouts`].
#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum ConsensusTimeoutsError {
    #[error("the consensus leader timeout must be greater than zero")]
    ZeroLeaderTimeout,
    #[error(
        "the consensus certification timeout ({certification:?}) must exceed the leader timeout ({leader:?})"
    )]
    CertificationNotAboveLeader {
        leader: Duration,
        certification: Duration,
    },
    #[error("the consensus stall timeout must be greater than zero")]
    ZeroStallTimeout,
}

/// A member's consensus setup, waiting for the P2P network to hand over its channels.
pub(crate) struct Pending {
    network: oneshot::Receiver<ConsensusNetwork>,
    consensus: ConsensusConfig,
    participants: Set<PublicKey>,
}

impl Pending {
    /// Pairs the channels the P2P network will hand over with the manifest's voters. `None`
    /// when the manifest does not enable `[consensus]`.
    pub(crate) fn new(
        network: Option<oneshot::Receiver<ConsensusNetwork>>,
        manifest: &ZoneManifest,
    ) -> Option<Self> {
        Some(Self {
            network: network?,
            consensus: *manifest.consensus()?,
            participants: participants(manifest),
        })
    }
}

/// The manifest's quorum members, which vote in consensus.
fn participants(manifest: &ZoneManifest) -> Set<PublicKey> {
    Set::from_iter_dedup(
        manifest
            .quorum_nodes()
            .map(|(node, _)| node.ed25519_public_key().clone()),
    )
}

/// The leader of the first view, which governs until the first block finalizes.
pub(crate) fn initial_leader(manifest: &ZoneManifest, consensus: &ConsensusConfig) -> PublicKey {
    engine::Leaders::new(
        &engine_config(consensus, &ConsensusTimeouts::default()),
        participants(manifest),
    )
    .leader(Round::new(Epoch::zero(), View::new(1)))
}

/// Runs consensus on the P2P runtime until it fails.
pub(crate) async fn run<P>(
    pending: Pending,
    application: ApplicationConfig<P>,
    timeouts: ConsensusTimeouts,
) -> eyre::Result<()>
where
    P: ZoneSequencerProvider + Send + Sync,
{
    let Pending {
        network,
        consensus,
        participants,
    } = pending;
    let ConsensusNetwork {
        context,
        signer,
        oracle,
        namespace,
        votes,
        certificates,
        resolver,
        broadcast,
        marshal,
    } = network
        .await
        .wrap_err("the P2P runtime stopped before handing over the consensus channels")?;
    let config = engine_config(&consensus, &timeouts);
    let leaders = engine::Leaders::new(&config, participants.clone());
    // TODO: start an existing zone from an activation block instead of genesis.
    let genesis = application
        .provider
        .block(0.into())?
        .ok_or_eyre("zone genesis block is missing")?;
    let genesis = block::Block::new(SealedBlock::seal_slow(genesis));
    let engine = engine::Engine {
        config,
        signer,
        participants,
        namespace,
        peers: oracle.clone(),
        blocker: oracle,
        partition_prefix: PARTITION_PREFIX.to_owned(),
        genesis,
        max_pending_acks: MAX_PENDING_ACKS,
    };
    let channels = engine::Channels {
        votes,
        certificates,
        resolver,
        broadcast,
        marshal,
    };
    context
        .child("engine")
        .spawn(move |context| {
            engine.run(context, channels, move |mailbox| {
                application::ZoneApplication::new(application, leaders, MAX_PENDING_ACKS, mailbox)
            })
        })
        .await
        .wrap_err("the consensus engine task was aborted")?
}

fn engine_config(consensus: &ConsensusConfig, timeouts: &ConsensusTimeouts) -> engine::Config {
    engine::Config {
        term_length: TermLength::new(consensus.term_length()),
        leader_timeout: timeouts.leader,
        certification_timeout: timeouts.certification,
        stall_timeout: timeouts.stall,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use test_case::test_case;

    #[test_case(0, 10, 30 => Err(ConsensusTimeoutsError::ZeroLeaderTimeout))]
    #[test_case(5, 5, 30 => Err(ConsensusTimeoutsError::CertificationNotAboveLeader { leader: Duration::from_secs(5), certification: Duration::from_secs(5) }))]
    #[test_case(5, 10, 0 => Err(ConsensusTimeoutsError::ZeroStallTimeout))]
    #[test_case(5, 10, 30 => Ok(ConsensusTimeouts::default()))]
    fn validates_timeouts(
        leader: u64,
        certification: u64,
        stall: u64,
    ) -> Result<ConsensusTimeouts, ConsensusTimeoutsError> {
        ConsensusTimeouts::new(
            Duration::from_secs(leader),
            Duration::from_secs(certification),
            Duration::from_secs(stall),
        )
    }
}
