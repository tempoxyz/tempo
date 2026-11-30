//! Operator-pushed recovery from a crashed leader.
//!
//! A finalized `setLeader` moves authority only from its activation block onward, so the anchors
//! between a crashed leader's last block and that activation have no live producer. The operator
//! closes the gap by sending the same [`Directive`] to every zone node with `zone_forceRecovery`.
//! Each node validates the directive against its own chain and historical portal state, installs
//! it into the [`LeadershipSchedule`] and persists it under the datadir, so a restart reinstalls it
//! before any role-dependent task starts. The next finalized portal transition completes it, and
//! the first startup after that removes the file.

use std::path::{Path, PathBuf};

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
use zone_p2p::{LeadershipSchedule, ZoneManifest};

use crate::{deposit_allowlist::persist_json, role::canonical_recovery_height};

/// Datadir file holding the most recently accepted directive.
pub(crate) const FORCED_RECOVERY_FILE_NAME: &str = "forced-recovery.json";

/// Crashed-leader recovery directive, sent by the operator to every zone node.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct Directive {
    /// Individual secp256k1 address of the quorum member that leads during recovery.
    pub(crate) leader: Address,
    /// Zone block the recovery leader builds on: the highest tip among the surviving quorum
    /// members, so every block another signer may have attested to is kept.
    pub(crate) recovery_block_hash: B256,
}

/// Result of installing a [`Directive`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Outcome {
    /// The directive now governs the leadership schedule.
    Installed,
    /// The identical directive was already installed.
    AlreadyInstalled,
    /// A finalized portal transition already reached the recovery epoch, so the directive no
    /// longer applies.
    Completed,
}

/// Persisted directive location. Runtime installs are serialized so the file always holds the
/// directive the schedule last accepted.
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
    /// The schedule is updated first: it rejects a conflicting outstanding directive, so the file
    /// is never overwritten with one the node refused. A failed write leaves the directive
    /// installed but not durable; the operator retries, and reinstalling is a no-op.
    pub(crate) async fn accept<P>(
        &self,
        provider: &P,
        l1_provider: &DynProvider<TempoNetwork>,
        portal_address: Address,
        manifest: &ZoneManifest,
        schedule: &LeadershipSchedule,
        directive: Directive,
    ) -> eyre::Result<Outcome>
    where
        P: BlockNumReader + HeaderProvider<Header = TempoHeader> + StateProviderFactory,
    {
        let _guard = self.write_lock.lock().await;
        let outcome = install(
            provider,
            l1_provider,
            portal_address,
            manifest,
            schedule,
            directive,
        )
        .await?;
        if outcome != Outcome::Completed {
            persist_json(&self.path, &directive)?;
        }
        Ok(outcome)
    }
}

/// Reinstall the directive persisted at `path`, if any, before role-dependent tasks start.
///
/// Removes the file once a finalized portal transition has completed the directive.
pub(crate) async fn restore<P>(
    path: &Path,
    provider: &P,
    l1_provider: &DynProvider<TempoNetwork>,
    portal_address: Address,
    manifest: &ZoneManifest,
    schedule: &LeadershipSchedule,
) -> eyre::Result<()>
where
    P: BlockNumReader + HeaderProvider<Header = TempoHeader> + StateProviderFactory,
{
    let directive: Directive = match std::fs::read(path) {
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(err) => {
            return Err(err).wrap_err_with(|| format!("failed to read {}", path.display()));
        }
        Ok(bytes) => serde_json::from_slice(&bytes)
            .wrap_err_with(|| format!("failed to parse {}", path.display()))?,
    };
    match install(
        provider,
        l1_provider,
        portal_address,
        manifest,
        schedule,
        directive,
    )
    .await?
    {
        Outcome::Completed => {
            std::fs::remove_file(path)
                .wrap_err_with(|| format!("failed to remove {}", path.display()))?;
            info!(
                target: "zone::recovery",
                leader = %directive.leader,
                recovery_block_hash = %directive.recovery_block_hash,
                "Removed completed forced recovery directive"
            );
        }
        Outcome::Installed | Outcome::AlreadyInstalled => {}
    }
    Ok(())
}

/// Install `directive` into `schedule` after checking it against local and portal state.
///
/// The recovery block must be in the local canonical chain. Its embedded Tempo anchor and the
/// portal epoch at that anchor fix the recovery window, so every node derives the same window
/// from the same hash, including after a restart on a longer chain.
async fn install<P>(
    provider: &P,
    l1_provider: &DynProvider<TempoNetwork>,
    portal_address: Address,
    manifest: &ZoneManifest,
    schedule: &LeadershipSchedule,
    directive: Directive,
) -> eyre::Result<Outcome>
where
    P: BlockNumReader + HeaderProvider<Header = TempoHeader> + StateProviderFactory,
{
    let leader = manifest
        .node_by_secp256k1_address(directive.leader)
        .filter(|node| !node.is_rpc_only())
        .ok_or_else(|| {
            eyre::eyre!(
                "forced recovery leader {} is not a quorum member of the manifest",
                directive.leader
            )
        })?
        .ed25519_public_key()
        .clone();
    eyre::ensure!(
        schedule.latest().is_some(),
        "forced recovery requires a finalized portal leadership snapshot"
    );

    let recovery_zone_height = canonical_recovery_height(provider, directive.recovery_block_hash)?;
    let recovery_anchor = provider
        .history_by_block_number(recovery_zone_height)?
        .tempo_block_number()?;
    let recovery_start_tempo_block = recovery_anchor
        .checked_add(1)
        .ok_or_eyre("forced recovery Tempo anchor overflow")?;
    let local_anchor = provider.latest()?.tempo_block_number()?;
    let portal = ZonePortal::new(portal_address, l1_provider);
    let epoch_at = |tempo_block: u64| {
        let call = portal.leaderEpoch().block(BlockId::number(tempo_block));
        async move {
            call.call().await.wrap_err_with(|| {
                format!("failed to read portal epoch at Tempo block {tempo_block}")
            })
        }
    };
    // The directive is complete once a transition past it is applied locally, not when one is
    // merely finalized: a finalized `setLeader` whose activation the zone has not reached is the
    // stall this directive resolves.
    let (recovery_portal_epoch, local_portal_epoch) =
        tokio::try_join!(epoch_at(recovery_anchor), epoch_at(local_anchor))?;
    let recovery_epoch = recovery_portal_epoch
        .checked_add(1)
        .ok_or_eyre("forced recovery epoch overflow")?;

    if local_portal_epoch >= recovery_epoch {
        warn!(
            target: "zone::recovery",
            leader = %directive.leader,
            recovery_epoch,
            recovery_zone_height,
            recovery_zone_hash = %directive.recovery_block_hash,
            local_anchor,
            local_portal_epoch,
            "Forced recovery directive was already completed by a finalized portal transition"
        );
        metrics::counter!("zone_forced_recovery_directives_total", "result" => "completed")
            .increment(1);
        return Ok(Outcome::Completed);
    }
    if !schedule.install_forced_recovery(
        recovery_epoch,
        leader.clone(),
        directive.recovery_block_hash,
        recovery_start_tempo_block,
    )? {
        return Ok(Outcome::AlreadyInstalled);
    }
    info!(
        target: "zone::recovery",
        leader = %directive.leader,
        peer = %leader,
        recovery_portal_epoch,
        recovery_zone_height,
        recovery_zone_hash = %directive.recovery_block_hash,
        recovery_start_tempo_block,
        "Installed forced recovery"
    );
    Ok(Outcome::Installed)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn persisted_directive_round_trips_and_rejects_unknown_fields() {
        let directive = Directive {
            leader: Address::repeat_byte(0x22),
            recovery_block_hash: B256::repeat_byte(0x33),
        };
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(FORCED_RECOVERY_FILE_NAME);
        persist_json(&path, &directive).unwrap();
        let read: Directive = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        assert_eq!(read, directive);

        let err = serde_json::from_value::<Directive>(serde_json::json!({
            "leader": directive.leader,
            "recoveryBlockHash": directive.recovery_block_hash,
            "expectedEpoch": "0x1",
        }))
        .unwrap_err();
        assert!(
            err.to_string().contains("unknown field `expectedEpoch`"),
            "{err}"
        );
    }
}
