//! Operator-pushed recovery from a crashed leader.
//!
//! A finalized `setLeader` moves authority only from its activation block onward, so the anchors
//! between a crashed leader's last block and that activation have no live producer. The operator
//! closes the gap by sending the same [`Directive`] to every zone node with `zone_forceRecovery`.
//! Each node validates the directive against its own chain and historical portal state, installs
//! it into the [`LeadershipSchedule`] and persists it under the datadir, so a restart reinstalls it
//! before any role-dependent task starts. The next applied portal transition completes it, and the
//! first startup after that removes the file without validating it again.

use std::{
    path::{Path, PathBuf},
    time::Duration,
};

use alloy_primitives::{Address, B256};
use alloy_provider::DynProvider;
use alloy_rpc_types_eth::BlockId;
use eyre::{OptionExt as _, WrapErr as _};
use reth_storage_api::{BlockNumReader, HeaderProvider, StateProviderFactory};
use serde::{Deserialize, Serialize};
use tempo_alloy::TempoNetwork;
use tempo_contracts::zones::ZonePortal;
use tempo_primitives::TempoHeader;
use tracing::{info, warn};
use zone_l1::TempoStateExt as _;
use zone_p2p::{LeadershipSchedule, P2pPeerId, ZoneManifest};
use zone_rpc::types::ForceRecoveryStatus;
use zone_sequencer::DurableBlockReader;

use crate::{deposit_allowlist::persist_json, role::canonical_recovery_height};

/// Datadir file holding the most recently accepted directive.
pub(crate) const FORCED_RECOVERY_FILE_NAME: &str = "forced-recovery.json";

/// Bound on each historical portal read, so a hung L1 connection cannot stall a recovery.
const L1_READ_TIMEOUT: Duration = Duration::from_secs(10);

/// Crashed-leader recovery directive, sent by the operator to every zone node.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct Directive {
    /// Individual secp256k1 address of the quorum member that leads during recovery.
    pub(crate) leader: Address,
    /// Zone block the recovery leader builds on: the highest tip among the surviving quorum
    /// members, so every block another signer may have attested to is kept.
    pub(crate) recovery_block_hash: B256,
    /// The outstanding directive this one replaces, when its recovery leader failed too. On a node
    /// holding a different directive, a replacement applies only while the named one is still
    /// installed, so a delayed retry of a superseded directive cannot undo it. A node holding none
    /// installs it as a first directive.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) replaces: Option<Replaced>,
}

/// Identity of the directive a replacement supersedes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct Replaced {
    /// Recovery leader the outstanding directive names.
    pub(crate) leader: Address,
    /// Recovery block the outstanding directive names.
    pub(crate) recovery_block_hash: B256,
}

/// Why a directive was not accepted.
#[derive(Debug, thiserror::Error)]
pub(crate) enum Error {
    /// The directive does not fit this node: an unknown leader, a recovery block that is not
    /// canonical here (yet), or a different outstanding directive.
    #[error("{0:#}")]
    Rejected(eyre::Report),
    /// Reading local or L1 state, or writing the file, failed. Retrying may succeed.
    #[error("{0:#}")]
    Unavailable(eyre::Report),
}

/// Directive as persisted, with the epoch whose application completes it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Persisted {
    leader: Address,
    recovery_block_hash: B256,
    recovery_epoch: u64,
}

/// Schedule override for a directive that is not completed yet.
struct Pending {
    recovery_zone_height: u64,
    leader: P2pPeerId,
    recovery_epoch: u64,
    recovery_start_tempo_block: u64,
}

/// Persisted directive location. Installs are serialized so the file always holds the directive
/// the schedule last accepted.
#[derive(Debug)]
pub(crate) struct Store {
    path: PathBuf,
    write_lock: tokio::sync::Mutex<()>,
}

impl Store {
    /// Create a store for the directive file at `path`.
    pub(crate) fn new(path: PathBuf) -> Self {
        Self {
            path,
            write_lock: Default::default(),
        }
    }

    /// Validate and install `directive`, then persist it.
    ///
    /// Validation reads run before the lock. A directive for the same recovery epoch replaces the
    /// outstanding one when its recovery block descends from the installed one, which recovers
    /// from a recovery leader that failed too; any other different directive is rejected. The
    /// schedule also refuses one a transition already completed, so the file is never overwritten
    /// with one the node refused. A failed write leaves the directive installed but not durable;
    /// the operator retries, and reinstalling is a no-op.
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
        let Some(Pending {
            recovery_zone_height,
            leader,
            recovery_epoch,
            recovery_start_tempo_block,
        }) = validate(provider, l1_provider, portal_address, manifest, directive).await?
        else {
            return Ok(ForceRecoveryStatus::Completed);
        };
        let _guard = self.write_lock.lock().await;
        let persisted = Persisted {
            leader: directive.leader,
            recovery_block_hash: directive.recovery_block_hash,
            recovery_epoch,
        };
        let current = schedule.forced_recovery();
        let already_installed = current.as_ref().is_some_and(|current| {
            current.epoch == recovery_epoch
                && current.leader == leader
                && current.recovery_block_hash == directive.recovery_block_hash
        });
        let installed = match (current, directive.replaces) {
            (Some(_), _) if already_installed => false,
            (Some(current), Some(replaced)) => {
                let current = Some(current)
                    .filter(|current| {
                        current.epoch == recovery_epoch
                            && current.recovery_block_hash == replaced.recovery_block_hash
                            && manifest
                                .node_by_secp256k1_address(replaced.leader)
                                .is_some_and(|node| node.ed25519_public_key() == &current.leader)
                    })
                    .ok_or_else(|| {
                        Error::Rejected(eyre::eyre!(
                            "the directive to replace (leader {}, block {}) is not installed",
                            replaced.leader,
                            replaced.recovery_block_hash
                        ))
                    })?;
                let current_height = canonical_recovery_height(
                    provider,
                    current.recovery_block_hash,
                )
                .map_err(|err| {
                    Error::Rejected(err.wrap_err("the installed recovery block is not canonical"))
                })?;
                // Both blocks are canonical here, so the lower one is an ancestor of the other.
                if current_height > recovery_zone_height {
                    return Err(Error::Rejected(eyre::eyre!(
                        "replacement recovery block at height {recovery_zone_height} precedes the \
                         installed one at {current_height}"
                    )));
                }
                // Persist first: a live replacement whose write failed would make a restart
                // reinstall the superseded directive while peers hold the new one.
                persist_json(&self.path, &persisted).map_err(Error::Unavailable)?;
                if let Err(err) = schedule.replace_forced_recovery(
                    &current,
                    leader,
                    directive.recovery_block_hash,
                    recovery_start_tempo_block,
                ) {
                    let previous = Persisted {
                        leader: replaced.leader,
                        recovery_block_hash: replaced.recovery_block_hash,
                        recovery_epoch,
                    };
                    persist_json(&self.path, &previous).map_err(Error::Unavailable)?;
                    return Err(Error::Rejected(err));
                }
                warn!(
                    target: "zone::recovery",
                    leader = %directive.leader,
                    recovery_zone_hash = %directive.recovery_block_hash,
                    replaced_zone_hash = %current.recovery_block_hash,
                    recovery_epoch,
                    "Replaced forced recovery directive"
                );
                true
            }
            // With nothing installed, such as on a restarted recovery leader that held back its
            // own file, the fleet's current directive installs like any first one.
            (None, _) | (_, None) => schedule
                .install_forced_recovery(
                    recovery_epoch,
                    leader,
                    directive.recovery_block_hash,
                    recovery_start_tempo_block,
                )
                .map_err(Error::Rejected)?,
        };
        if !installed && schedule.forced_recovery().is_none() {
            return Ok(ForceRecoveryStatus::Completed);
        }
        persist_json(&self.path, &persisted).map_err(Error::Unavailable)?;
        if installed {
            info!(
                target: "zone::recovery",
                leader = %directive.leader,
                recovery_zone_hash = %directive.recovery_block_hash,
                recovery_epoch,
                recovery_start_tempo_block,
                "Installed forced recovery"
            );
            Ok(ForceRecoveryStatus::Installed)
        } else {
            Ok(ForceRecoveryStatus::AlreadyInstalled)
        }
    }
}

/// Reinstall the directive persisted at `path`, if any, before role-dependent tasks start.
///
/// `schedule` must already be seeded from the portal state at the local Tempo anchor. A directive
/// that epoch has passed is completed: its file is removed without reading anything else, so a
/// later manifest change or pruned history cannot block startup.
///
/// A directive naming `local` as the recovery leader is kept on disk but not installed. While
/// this node was down the operator may have replaced it with another leader, so it leads again
/// only once `zone_forceRecovery` confirms the fleet's current directive.
pub(crate) async fn restore<P>(
    path: &Path,
    provider: &P,
    l1_provider: &DynProvider<TempoNetwork>,
    portal_address: Address,
    manifest: &ZoneManifest,
    schedule: &LeadershipSchedule,
    local: &P2pPeerId,
) -> eyre::Result<()>
where
    P: BlockNumReader
        + DurableBlockReader
        + HeaderProvider<Header = TempoHeader>
        + StateProviderFactory,
{
    let persisted: Persisted = match std::fs::read(path) {
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(err) => {
            return Err(err).wrap_err_with(|| format!("failed to read {}", path.display()));
        }
        Ok(bytes) => serde_json::from_slice(&bytes)
            .wrap_err_with(|| format!("failed to parse {}", path.display()))?,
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
    if manifest
        .node_by_secp256k1_address(persisted.leader)
        .is_some_and(|node| node.ed25519_public_key() == local)
    {
        warn!(
            target: "zone::recovery",
            leader = %persisted.leader,
            recovery_block_hash = %persisted.recovery_block_hash,
            recovery_epoch = persisted.recovery_epoch,
            "Not leading on a restored forced recovery directive; waiting for zone_forceRecovery \
             to confirm it"
        );
        return Ok(());
    }
    let directive = Directive {
        leader: persisted.leader,
        recovery_block_hash: persisted.recovery_block_hash,
        replaces: None,
    };
    let Some(Pending {
        leader,
        recovery_epoch,
        recovery_start_tempo_block,
        ..
    }) = validate(provider, l1_provider, portal_address, manifest, directive).await?
    else {
        // The seeded schedule lagged the local anchor's portal state; the next restart removes it.
        return Ok(());
    };
    eyre::ensure!(
        recovery_epoch == persisted.recovery_epoch,
        "{} records recovery epoch {}, but its recovery block derives {recovery_epoch}",
        path.display(),
        persisted.recovery_epoch
    );
    schedule.install_forced_recovery(
        recovery_epoch,
        leader,
        directive.recovery_block_hash,
        recovery_start_tempo_block,
    )?;
    info!(
        target: "zone::recovery",
        leader = %directive.leader,
        recovery_zone_hash = %directive.recovery_block_hash,
        recovery_epoch,
        recovery_start_tempo_block,
        "Restored forced recovery"
    );
    Ok(())
}

/// Check `directive` against local and portal state. `None` means a transition past it is
/// already applied locally.
///
/// The recovery block must be in the local canonical chain and already persisted, so the
/// directive file never names a block a crash could drop before it reaches the database. Its
/// embedded Tempo anchor and the
/// portal epoch at that anchor fix the recovery window, so every node derives the same window
/// from the same hash, including after a restart on a longer chain. The directive is complete
/// once a transition past it is applied locally, not when one is merely finalized: a finalized
/// `setLeader` whose activation the zone has not reached is the stall this directive resolves.
async fn validate<P>(
    provider: &P,
    l1_provider: &DynProvider<TempoNetwork>,
    portal_address: Address,
    manifest: &ZoneManifest,
    directive: Directive,
) -> Result<Option<Pending>, Error>
where
    P: BlockNumReader
        + DurableBlockReader
        + HeaderProvider<Header = TempoHeader>
        + StateProviderFactory,
{
    let leader = manifest
        .node_by_secp256k1_address(directive.leader)
        .filter(|node| !node.is_rpc_only())
        .ok_or_else(|| {
            Error::Rejected(eyre::eyre!(
                "forced recovery leader {} is not a quorum member of the manifest",
                directive.leader
            ))
        })?
        .ed25519_public_key()
        .clone();
    let recovery_zone_height = canonical_recovery_height(provider, directive.recovery_block_hash)
        .map_err(Error::Rejected)?;
    let durable_height = provider
        .last_durable_block_num_hash()
        .map_err(|err| Error::Unavailable(err.into()))?
        .number;
    if recovery_zone_height > durable_height {
        return Err(Error::Rejected(eyre::eyre!(
            "recovery block at height {recovery_zone_height} is not persisted yet (durable height \
             {durable_height}); retry"
        )));
    }
    let local_state = || -> eyre::Result<(u64, u64)> {
        let recovery_anchor = provider
            .history_by_block_number(recovery_zone_height)?
            .tempo_block_number()?;
        let local_anchor = provider.latest()?.tempo_block_number()?;
        Ok((recovery_anchor, local_anchor))
    };
    let (recovery_anchor, local_anchor) = local_state().map_err(Error::Unavailable)?;

    let portal = ZonePortal::new(portal_address, l1_provider);
    let epoch_at = |tempo_block: u64| {
        let call = portal.leaderEpoch().block(BlockId::number(tempo_block));
        async move {
            tokio::time::timeout(L1_READ_TIMEOUT, call.call())
                .await
                .map_err(|_| eyre::eyre!("timed out after {L1_READ_TIMEOUT:?}"))?
                .map_err(eyre::Report::from)
                .wrap_err_with(|| {
                    format!("failed to read portal epoch at Tempo block {tempo_block}")
                })
        }
    };
    let (recovery_portal_epoch, local_portal_epoch) =
        tokio::try_join!(epoch_at(recovery_anchor), epoch_at(local_anchor))
            .map_err(Error::Unavailable)?;
    let recovery_epoch = recovery_portal_epoch
        .checked_add(1)
        .ok_or_eyre("forced recovery epoch overflow")
        .map_err(Error::Rejected)?;
    if local_portal_epoch >= recovery_epoch {
        warn!(
            target: "zone::recovery",
            leader = %directive.leader,
            recovery_epoch,
            recovery_zone_height,
            recovery_zone_hash = %directive.recovery_block_hash,
            local_anchor,
            local_portal_epoch,
            "Forced recovery directive was already completed by an applied portal transition"
        );
        metrics::counter!("zone_forced_recovery_directives_total", "result" => "completed")
            .increment(1);
        return Ok(None);
    }
    let recovery_start_tempo_block = recovery_anchor
        .checked_add(1)
        .ok_or_eyre("forced recovery Tempo anchor overflow")
        .map_err(Error::Rejected)?;
    Ok(Some(Pending {
        recovery_zone_height,
        leader,
        recovery_epoch,
        recovery_start_tempo_block,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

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
    fn persisted_directive_round_trips() {
        let persisted = Persisted {
            leader: Address::repeat_byte(0x22),
            recovery_block_hash: B256::repeat_byte(0x33),
            recovery_epoch: 8,
        };
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(FORCED_RECOVERY_FILE_NAME);
        persist_json(&path, &persisted).unwrap();
        let read: Persisted = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        assert_eq!(read, persisted);
    }
}
