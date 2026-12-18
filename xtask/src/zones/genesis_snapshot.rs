//! Produces a TIP-1210 genesis profile snapshot from the Zone genesis generator's setup steps.

use alloy::{genesis::Genesis, primitives::Address};
use alloy_consensus::{Header, Sealable as _};
use alloy_primitives::{B256, U256, address};
use eyre::{OptionExt as _, WrapErr as _, ensure};
use reth_chainspec::EthChainSpec as _;
use std::path::PathBuf;
use tempo_chainspec::{TempoChainSpec, hardfork::TempoHardfork, spec::TEMPO_T0_BASE_FEE};
use tempo_precompiles::PATH_USD_ADDRESS;
use tempo_primitives::TempoHeader;
use zone_evm::genesis::GenesisProfile;
use zone_precompiles::{ZONE_FEE_MANAGER_ADDRESS, tempo_state, zone_fee_manager};
use zone_primitives::constants::{TEMPO_STATE_ADDRESS, zone_chain_id};

use crate::{generate_zone_genesis::GenerateZoneGenesis, genesis_forks::ResolvedForks};

/// Writes the snapshot of the genesis profile that covers `--fork`, then checks that the
/// compiled-in profile builds the same block 0 as the setup steps for several anchors and tokens.
///
/// A released snapshot never changes, so the check fails if the setup steps no longer reproduce
/// the compiled-in snapshot. For a new snapshot, rebuild with the written file and rerun.
#[derive(Debug, clap::Parser)]
pub(crate) struct GenerateZoneGenesisSnapshot {
    /// Tempo hardfork the setup steps run at; it must be covered by exactly one profile.
    #[arg(long)]
    fork: TempoHardfork,

    /// Path the snapshot JSON is written to.
    #[arg(long)]
    out: PathBuf,
}

impl GenerateZoneGenesisSnapshot {
    pub(crate) fn run(self) -> eyre::Result<()> {
        let &[profile] = GenesisProfile::allowed(self.fork) else {
            eyre::bail!("no single genesis profile covers Tempo fork {}", self.fork);
        };

        let mut snapshot = setup_genesis(self.fork, 0, &TempoHeader::default(), PATH_USD_ADDRESS)?;
        for (address, slot) in [
            (TEMPO_STATE_ADDRESS, tempo_state::slots::TEMPO_BLOCK_HASH),
            (TEMPO_STATE_ADDRESS, tempo_state::slots::TEMPO_BLOCK_NUMBER),
            (
                ZONE_FEE_MANAGER_ADDRESS,
                zone_fee_manager::slots::DEFAULT_FEE_TOKEN,
            ),
        ] {
            let account = snapshot
                .alloc
                .get_mut(&address)
                .ok_or_eyre(format!("setup created no account {address}"))?;
            if let Some(storage) = &mut account.storage {
                storage.remove(&B256::from(slot));
                if storage.is_empty() {
                    account.storage = None;
                }
            }
        }
        snapshot.timestamp = 0;

        let mut json = serde_json::to_string_pretty(&serde_json::to_value(&snapshot)?)?;
        json.push('\n');
        std::fs::write(&self.out, json)
            .wrap_err_with(|| format!("failed writing snapshot to {}", self.out.display()))?;
        println!("{profile:?} snapshot written to {}", self.out.display());

        for (chain_id, anchor, initial_token) in check_cases()? {
            let expected = TempoChainSpec::try_from_genesis(setup_genesis(
                self.fork,
                chain_id,
                &anchor,
                initial_token,
            )?)?
            .genesis_header()
            .clone();
            let canonical = profile.canonical_genesis(&anchor, initial_token).header;
            ensure!(
                canonical == expected,
                "the compiled-in {profile:?} profile builds block 0 {} for Tempo anchor {}, but the \
                 setup steps build {}; released snapshots are immutable, so add a new profile \
                 (or, for a new snapshot, rebuild and rerun)",
                canonical.hash_slow(),
                anchor.inner.number,
                expected.hash_slow(),
            );
        }
        println!(
            "Compiled-in {profile:?} profile matches the setup steps at {}",
            self.fork
        );
        Ok(())
    }
}

/// Runs the generator's setup steps at `fork` with the snapshot's predeploys and header constants.
///
/// The genesis is anchored at `anchor`, uses `initial_token` as its default fee token and has
/// an Ethereum-only chain config for `chain_id`.
fn setup_genesis(
    fork: TempoHardfork,
    chain_id: u64,
    anchor: &TempoHeader,
    initial_token: Address,
) -> eyre::Result<Genesis> {
    let command = <GenerateZoneGenesis as clap::Parser>::try_parse_from([
        "generate-zone-genesis",
        // Only `generate` writes the output and only `validate` reads the admin.
        "--output",
        "unused",
        "--admin",
        "0x0000000000000000000000000000000000000001",
        "--chain-id",
        &chain_id.to_string(),
        "--hardfork",
        &fork.to_string(),
        "--gas-limit",
        "30000000",
        "--base-fee-per-gas",
        &TEMPO_T0_BASE_FEE.to_string(),
        "--default-fee-token",
        &initial_token.to_string(),
        "--with-createx",
        "--with-safe-deployer",
        "--with-create2-factory",
    ])?;
    let forks = ResolvedForks::offline(&command.forks)?;
    command.setup_genesis(&forks, &alloy_rlp::encode(anchor))
}

/// Returns `(chain_id, anchor, initial_token)` inputs that vary everything the builder patches.
fn check_cases() -> eyre::Result<[(u64, TempoHeader, Address); 3]> {
    let anchor = |number, timestamp, parent_hash| TempoHeader {
        inner: Header {
            number,
            timestamp,
            parent_hash,
            ..Default::default()
        },
        ..Default::default()
    };
    Ok([
        (1337, TempoHeader::default(), PATH_USD_ADDRESS),
        (
            zone_chain_id(4217, 1)?,
            anchor(41, 1_800_000_123, B256::repeat_byte(0x11)),
            address!("0x20c0000000000000000000000000000000001234"),
        ),
        (
            zone_chain_id(42431, 7)?,
            anchor(u64::MAX, u64::MAX, B256::from(U256::MAX)),
            Address::repeat_byte(0xff),
        ),
    ])
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::Parser;

    #[test]
    fn rejects_a_fork_without_a_profile() {
        let out = tempfile::tempdir().unwrap();
        let command = GenerateZoneGenesisSnapshot::try_parse_from([
            "generate-zone-genesis-snapshot",
            "--fork",
            "T15",
            "--out",
            out.path().join("t15.json").to_str().unwrap(),
        ])
        .unwrap();
        assert_eq!(
            command.run().unwrap_err().to_string(),
            "no single genesis profile covers Tempo fork T15"
        );
        assert!(!out.path().join("t15.json").exists());
    }

    /// Snapshot creation check: reproduces the checked-in T16 snapshot byte for byte, and checks
    /// the builder against the setup steps. Runs only when a snapshot is produced.
    #[test]
    #[ignore = "snapshot creation check; run when producing a snapshot"]
    fn reproduces_the_t16_snapshot() {
        let out = tempfile::tempdir().unwrap();
        let path = out.path().join("t16.json");
        GenerateZoneGenesisSnapshot::try_parse_from([
            "generate-zone-genesis-snapshot",
            "--fork",
            "T16",
            "--out",
            path.to_str().unwrap(),
        ])
        .unwrap()
        .run()
        .unwrap();
        assert_eq!(
            std::fs::read_to_string(path).unwrap(),
            include_str!("../../../crates/zones/evm/src/genesis/snapshots/t16.json")
        );
    }
}
