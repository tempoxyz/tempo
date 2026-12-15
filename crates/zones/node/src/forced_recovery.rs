//! Operator-pushed recovery from a crashed leader.
//!
//! A finalized `setLeader` moves authority only from its activation block onward, so the anchors
//! between a crashed leader's last block and that activation have no live producer. The operator
//! closes the gap by sending the same [`Directive`] to every zone node with `zone_forceRecovery`.
//! Each node validates the directive against its own chain and historical portal state, installs
//! it into the [`LeadershipSchedule`] and persists it under the datadir, so a restart reinstalls it
//! before any role-dependent task starts. A later directive replaces the outstanding one. The next
//! applied portal transition completes it, and the first startup after that removes the file.
//!
//! The operator is trusted to send one correct directive to every node: replacement is
//! unconditional, and a node that was down during recovery gets the survivors' file copied in.

use std::{
    path::{Path, PathBuf},
    sync::Mutex,
    time::Duration,
};

use alloy_consensus::BlockHeader as _;
use alloy_eips::BlockNumberOrTag;
use alloy_primitives::{Address, B256};
use alloy_provider::{DynProvider, Provider as _};
use alloy_rpc_types_eth::BlockId;
use eyre::{OptionExt as _, WrapErr as _};
use reth_provider::ProviderError;
use reth_storage_api::{BlockNumReader, HeaderProvider, StateProviderFactory};
use serde::{Deserialize, Serialize};
use tempo_alloy::TempoNetwork;
use tempo_contracts::zones::ZonePortal;
use tempo_primitives::TempoHeader;
use tracing::info;
use zone_l1::TempoStateExt as _;
use zone_p2p::{LeadershipSchedule, P2pPeerId, ZoneManifest};
use zone_rpc::types::ForceRecoveryStatus;
use zone_sequencer::DurableBlockReader;

use crate::{deposit_allowlist::persist_json, role::canonical_recovery_height};

/// Datadir file holding the most recently accepted directive.
pub(crate) const FORCED_RECOVERY_FILE_NAME: &str = "forced-recovery.json";

/// Bound on the historical portal read, so a hung L1 connection cannot stall a recovery.
const L1_READ_TIMEOUT: Duration = Duration::from_secs(10);

/// Crashed-leader recovery directive, sent by the operator to every zone node.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct Directive {
    /// Individual secp256k1 address of the quorum member that leads during recovery.
    pub(crate) leader: Address,
    /// Zone block the recovery leader builds on: the highest canonical head among the surviving
    /// quorum members, so every block another signer may have attested to is kept.
    pub(crate) recovery_block_hash: B256,
}

/// Why a directive was not accepted.
#[derive(Debug, thiserror::Error)]
pub(crate) enum Error {
    /// The directive does not fit this node: an unknown leader, or a recovery block that is
    /// unknown or not canonical here.
    #[error("{0:#}")]
    Rejected(eyre::Report),
    /// The recovery block is not persisted yet, or reading local or L1 state or writing the file
    /// failed. Retrying may succeed.
    #[error("{0:#}")]
    Unavailable(eyre::Report),
}

/// Directive as persisted, with the recovery window derived from it, so a restart reinstalls it
/// without reading historical state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Persisted {
    leader: Address,
    recovery_block_hash: B256,
    /// Portal epoch whose application completes the directive.
    recovery_epoch: u64,
    /// First Tempo anchor the directive governs.
    recovery_start_tempo_block: u64,
}

/// Persisted directive location. Installs are serialized so the file always holds the directive
/// the schedule last accepted.
#[derive(Debug)]
pub(crate) struct Store {
    path: PathBuf,
    write_lock: Mutex<()>,
}

impl Store {
    /// Create a store for the directive file at `path`.
    pub(crate) fn new(path: PathBuf) -> Self {
        Self {
            path,
            write_lock: Default::default(),
        }
    }

    /// Validate `directive`, persist it, then install it, replacing any outstanding one.
    ///
    /// Persisting first means a failed write changes nothing, and a restart never reinstalls a
    /// directive this one replaced. A completed directive written here is removed by the next
    /// [`restore`].
    pub(crate) async fn accept<P>(
        &self,
        provider: &P,
        l1_provider: &DynProvider<TempoNetwork>,
        portal_address: Address,
        manifest: &ZoneManifest,
        schedule: &LeadershipSchedule,
        directive: Directive,
    ) -> Result<ForceRecoveryStatus, Error>
    where
        P: BlockNumReader
            + DurableBlockReader
            + HeaderProvider<Header = TempoHeader>
            + StateProviderFactory,
    {
        let leader = recovery_leader(manifest, directive.leader).map_err(Error::Rejected)?;
        let persisted = validate(provider, l1_provider, portal_address, directive).await?;
        let _guard = self.write_lock.lock().expect("poisoned");
        // Recheck after the L1 reads. A retry may name an ancestor, but a fresh
        // directive must not replace a handoff already applied locally.
        let head = provider
            .best_block_number()
            .map_err(|err| Error::Unavailable(err.into()))?;
        let hash = provider
            .sealed_header(head)
            .map_err(|err| Error::Unavailable(err.into()))?
            .ok_or_else(|| Error::Unavailable(eyre::eyre!("canonical head unavailable")))?
            .hash();
        if hash != persisted.recovery_block_hash {
            if read_persisted(&self.path).map_err(Error::Unavailable)? == Some(persisted) {
                return Ok(if schedule.forced_recovery().is_some() {
                    ForceRecoveryStatus::AlreadyInstalled
                } else {
                    ForceRecoveryStatus::Completed
                });
            }
            return Err(Error::Rejected(eyre::eyre!(
                "recovery block is not the canonical head"
            )));
        }
        persist_json(&self.path, &persisted).map_err(Error::Unavailable)?;
        if schedule.install_forced_recovery(
            persisted.recovery_epoch,
            leader.clone(),
            persisted.recovery_block_hash,
            persisted.recovery_start_tempo_block,
        ) {
            info!(
                target: "zone::recovery",
                leader = %directive.leader,
                recovery_zone_hash = %directive.recovery_block_hash,
                recovery_epoch = persisted.recovery_epoch,
                recovery_start_tempo_block = persisted.recovery_start_tempo_block,
                "Installed forced recovery"
            );
            return Ok(ForceRecoveryStatus::Installed);
        }
        if schedule.forced_recovery().is_some_and(|current| {
            current.epoch == persisted.recovery_epoch
                && current.leader == leader
                && current.recovery_block_hash == persisted.recovery_block_hash
        }) {
            return Ok(ForceRecoveryStatus::AlreadyInstalled);
        }
        metrics::counter!("zone_forced_recovery_directives_total", "result" => "completed")
            .increment(1);
        Ok(ForceRecoveryStatus::Completed)
    }
}

/// Reinstall the directive persisted at `path`, if any, before role-dependent tasks start.
///
/// `schedule` must already be seeded from the portal state at the local Tempo anchor. A directive
/// that epoch has passed is completed and its file is removed. The recovery leader checks that the
/// recovery block is canonical before it promotes, so nothing else is read here.
///
/// To bring back a node that was down during a recovery, unwind it to the recovery block if it
/// built past it, and copy the file from a survivor before starting it.
pub(crate) fn restore(
    path: &Path,
    manifest: &ZoneManifest,
    schedule: &LeadershipSchedule,
) -> eyre::Result<()> {
    let Some(persisted) = read_persisted(path)? else {
        return Ok(());
    };
    if schedule
        .latest()
        .is_some_and(|portal| portal.epoch >= persisted.recovery_epoch)
    {
        std::fs::remove_file(path)
            .wrap_err_with(|| format!("failed to remove {}", path.display()))?;
        info!(
            target: "zone::recovery",
            leader = %persisted.leader,
            recovery_block_hash = %persisted.recovery_block_hash,
            recovery_epoch = persisted.recovery_epoch,
            "Removed completed forced recovery directive"
        );
        return Ok(());
    }
    let leader = recovery_leader(manifest, persisted.leader)
        .wrap_err_with(|| format!("failed to restore {}", path.display()))?;
    if !schedule.install_forced_recovery(
        persisted.recovery_epoch,
        leader,
        persisted.recovery_block_hash,
        persisted.recovery_start_tempo_block,
    ) {
        return Ok(());
    }
    info!(
        target: "zone::recovery",
        leader = %persisted.leader,
        recovery_zone_hash = %persisted.recovery_block_hash,
        recovery_epoch = persisted.recovery_epoch,
        recovery_start_tempo_block = persisted.recovery_start_tempo_block,
        "Restored forced recovery"
    );
    Ok(())
}

/// Read the persisted directive, `None` when the file does not exist.
fn read_persisted(path: &Path) -> eyre::Result<Option<Persisted>> {
    match std::fs::read(path) {
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(err) => Err(err).wrap_err_with(|| format!("failed to read {}", path.display())),
        Ok(bytes) => serde_json::from_slice(&bytes)
            .map(Some)
            .wrap_err_with(|| format!("failed to parse {}", path.display())),
    }
}

/// Ed25519 identity of the quorum member `leader` names.
fn recovery_leader(manifest: &ZoneManifest, leader: Address) -> eyre::Result<P2pPeerId> {
    manifest
        .node_by_secp256k1_address(leader)
        .filter(|node| !node.is_rpc_only())
        .map(|node| node.ed25519_public_key().clone())
        .ok_or_else(|| {
            eyre::eyre!("forced recovery leader {leader} is not a quorum member of the manifest")
        })
}

/// Check `directive` against local and portal state and derive its recovery window.
///
/// The recovery block must be in the local canonical chain and already persisted, so the
/// directive file never names a block a crash could drop before it reaches the database. Its
/// embedded Tempo anchor and the finalized portal epoch at the first missing anchor fix the
/// recovery window. Whether a transition already completed it is
/// decided by the schedule when installing.
async fn validate<P>(
    provider: &P,
    l1_provider: &DynProvider<TempoNetwork>,
    portal_address: Address,
    directive: Directive,
) -> Result<Persisted, Error>
where
    P: BlockNumReader
        + DurableBlockReader
        + HeaderProvider<Header = TempoHeader>
        + StateProviderFactory,
{
    let recovery_zone_height = canonical_recovery_height(provider, directive.recovery_block_hash)
        .map_err(|err| {
        if err.downcast_ref::<ProviderError>().is_some() {
            Error::Unavailable(err)
        } else {
            Error::Rejected(err)
        }
    })?;
    let durable_height = provider
        .last_durable_block_num_hash()
        .map_err(|err| Error::Unavailable(err.into()))?
        .number;
    if recovery_zone_height > durable_height {
        return Err(Error::Unavailable(eyre::eyre!(
            "recovery block at height {recovery_zone_height} is not persisted yet (durable height \
             {durable_height}); retry"
        )));
    }
    let recovery_anchor = provider
        .history_by_block_number(recovery_zone_height)
        .and_then(|state| state.tempo_block_number())
        .map_err(|err| Error::Unavailable(err.into()))?;
    // A handoff at the first missing anchor may have produced no blocks.
    let recovery_start_tempo_block = recovery_anchor
        .checked_add(1)
        .ok_or_eyre("forced recovery Tempo anchor overflow")
        .map_err(Error::Rejected)?;
    // The durable checkpoint only establishes finality through the preceding anchor.
    let finalized = tokio::time::timeout(
        L1_READ_TIMEOUT,
        l1_provider
            .get_block_by_number(BlockNumberOrTag::Finalized)
            .into_future(),
    )
    .await
    .map_err(|_| Error::Unavailable(eyre::eyre!("timed out reading finalized Tempo block")))?
    .map_err(|err| Error::Unavailable(err.into()))?
    .ok_or_else(|| Error::Unavailable(eyre::eyre!("no finalized Tempo block")))?
    .header
    .number();
    if finalized < recovery_start_tempo_block {
        return Err(Error::Unavailable(eyre::eyre!(
            "Tempo block {recovery_start_tempo_block} is not finalized yet; retry"
        )));
    }
    let portal = ZonePortal::new(portal_address, l1_provider);
    let call = portal
        .leaderEpoch()
        .block(BlockId::number(recovery_start_tempo_block));
    let recovery_portal_epoch = tokio::time::timeout(L1_READ_TIMEOUT, call.call())
        .await
        .map_err(|_| eyre::eyre!("timed out after {L1_READ_TIMEOUT:?}"))
        .and_then(|result| result.map_err(eyre::Report::from))
        .wrap_err_with(|| {
            format!("failed to read portal epoch at Tempo block {recovery_start_tempo_block}")
        })
        .map_err(Error::Unavailable)?;
    Ok(Persisted {
        leader: directive.leader,
        recovery_block_hash: directive.recovery_block_hash,
        recovery_epoch: recovery_portal_epoch
            .checked_add(1)
            .ok_or_eyre("forced recovery epoch overflow")
            .map_err(Error::Rejected)?,
        recovery_start_tempo_block,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use commonware_cryptography::{Signer as _, ed25519::PrivateKey};
    use zone_p2p::LeadershipState;

    #[test]
    fn recovery_spans_only_one_portal_epoch() {
        let schedule = LeadershipSchedule::seeded(LeadershipState::new(1, peer(1), 0));
        schedule
            .publish(LeadershipState::new(2, peer(2), 120))
            .unwrap();
        schedule
            .publish(LeadershipState::new(3, peer(4), 130))
            .unwrap();
        schedule
            .publish(LeadershipState::new(4, peer(3), 150))
            .unwrap();
        assert!(schedule.install_forced_recovery(3, peer(3), B256::ZERO, 120));
        assert_eq!(schedule.leader_for(120).unwrap().leader, peer(3));
        assert_eq!(schedule.leader_for(130).unwrap().leader, peer(4));
        assert_eq!(schedule.leader_for(150).unwrap().leader, peer(3));
    }

    fn peer(seed: u64) -> P2pPeerId {
        PrivateKey::from_seed(seed).public_key()
    }

    fn manifest() -> ZoneManifest {
        let mut input = format!(
            "zone_id = 7\nleader_ed25519_public_key = \"{}\"\n",
            const_hex::encode_prefixed(peer(1).as_ref())
        );
        for seed in 1_u64..=3 {
            input.push_str(&format!(
                "\n[[nodes]]\nname = \"node-{seed}\"\ned25519_public_key = \"{}\"\nsecp256k1_address = \"0x{seed:040x}\"\naddress = \"127.0.0.1:{}\"\n",
                const_hex::encode_prefixed(peer(seed).as_ref()),
                9200 + seed,
            ));
        }
        ZoneManifest::parse(&input).unwrap()
    }

    #[test]
    fn directive_rejects_unknown_fields() {
        let err = serde_json::from_value::<Directive>(serde_json::json!({
            "leader": Address::repeat_byte(0x22),
            "recoveryBlockHash": B256::repeat_byte(0x33),
            "expectedEpoch": "0x1",
        }))
        .unwrap_err();
        assert!(
            err.to_string().contains("unknown field `expectedEpoch`"),
            "{err}"
        );
    }

    #[test]
    fn restore_without_a_file_installs_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let schedule = LeadershipSchedule::seeded(LeadershipState::new(7, peer(1), 0));
        restore(
            &dir.path().join(FORCED_RECOVERY_FILE_NAME),
            &manifest(),
            &schedule,
        )
        .unwrap();
        assert_eq!(schedule.forced_recovery(), None);
    }

    #[test]
    fn restore_reinstalls_an_outstanding_directive() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(FORCED_RECOVERY_FILE_NAME);
        let persisted = Persisted {
            leader: Address::with_last_byte(2),
            recovery_block_hash: B256::repeat_byte(0x33),
            recovery_epoch: 8,
            recovery_start_tempo_block: 51,
        };
        persist_json(&path, &persisted).unwrap();
        let schedule = LeadershipSchedule::seeded(LeadershipState::new(7, peer(1), 0));
        restore(&path, &manifest(), &schedule).unwrap();

        let recovery = schedule.forced_recovery().unwrap();
        assert_eq!(
            (
                recovery.epoch,
                recovery.leader,
                recovery.recovery_block_hash,
                recovery.recovery_start_tempo_block
            ),
            (8, peer(2), B256::repeat_byte(0x33), 51)
        );
        assert!(path.exists());
    }

    #[test]
    fn restore_removes_a_completed_directive_without_resolving_its_leader() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(FORCED_RECOVERY_FILE_NAME);
        persist_json(
            &path,
            &Persisted {
                leader: Address::repeat_byte(0x99),
                recovery_block_hash: B256::repeat_byte(0x33),
                recovery_epoch: 8,
                recovery_start_tempo_block: 51,
            },
        )
        .unwrap();
        let schedule = LeadershipSchedule::seeded(LeadershipState::new(8, peer(3), 60));
        restore(&path, &manifest(), &schedule).unwrap();

        assert_eq!(schedule.forced_recovery(), None);
        assert!(!path.exists());
    }

    #[test]
    fn restore_rejects_a_leader_outside_the_quorum() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(FORCED_RECOVERY_FILE_NAME);
        persist_json(
            &path,
            &Persisted {
                leader: Address::repeat_byte(0x99),
                recovery_block_hash: B256::repeat_byte(0x33),
                recovery_epoch: 8,
                recovery_start_tempo_block: 51,
            },
        )
        .unwrap();
        let schedule = LeadershipSchedule::seeded(LeadershipState::new(7, peer(1), 0));
        let err = restore(&path, &manifest(), &schedule).unwrap_err();
        assert!(
            format!("{err:#}").contains("is not a quorum member of the manifest"),
            "{err:#}"
        );
    }
}
