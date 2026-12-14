//! Explicit Tempo fork schedules for tests, independent of dev genesis defaults.

use alloy_genesis::Genesis;
use tempo_chainspec::{hardfork::TempoHardfork, zone_verifier::PcrPolicy};

/// Activates earlier Tempo forks at genesis, schedules `fork`, and disables all later forks.
///
/// Later forks use explicit nulls so Zone parent-schedule inheritance cannot re-enable them.
/// Allocations and non-Tempo fork settings are preserved.
pub fn set_tempo_fork(genesis: &mut Genesis, fork: TempoHardfork, activation: u64) {
    for &candidate in TempoHardfork::VARIANTS {
        if candidate == TempoHardfork::Genesis {
            continue;
        }
        let value = if candidate < fork {
            serde_json::json!(0)
        } else if candidate == fork {
            serde_json::json!(activation)
        } else {
            serde_json::Value::Null
        };
        genesis.config.extra_fields.insert(
            format!("{}Time", candidate.to_string().to_lowercase()),
            value,
        );
    }
}

/// Builds `zoneVerifier` entries that give each of `forks` the PCRs `pcr` repeated 48 times.
pub fn zone_verifier_entries(
    forks: impl IntoIterator<Item = TempoHardfork>,
    pcr: &str,
) -> serde_json::Value {
    let pcr = pcr.repeat(48);
    forks
        .into_iter()
        .map(|fork| {
            serde_json::json!({
                "hardfork": fork,
                "nitroV1": {"commit": "c", "image": "i", "pcrs": {"0": &pcr, "1": &pcr, "2": &pcr}},
            })
        })
        .collect()
}

/// Builds a [`PcrPolicy`] from [`zone_verifier_entries`].
pub fn pcr_policy(forks: impl IntoIterator<Item = TempoHardfork>, pcr: &str) -> PcrPolicy {
    PcrPolicy::from_json(&zone_verifier_entries(forks, pcr).to_string())
        .expect("valid zone verifier entries")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ZoneChainSpec;
    use tempo_chainspec::{TempoChainSpec, TempoHardforks, spec::DEV};
    use zone_primitives::constants::zone_chain_id;

    #[test]
    fn explicit_schedule_survives_parent_inheritance() {
        for (before, after) in [
            (TempoHardfork::T12, TempoHardfork::T13),
            (TempoHardfork::T13, TempoHardfork::T14),
        ] {
            let mut genesis = DEV.inner.genesis.clone();
            genesis.config.chain_id = zone_chain_id(1_337, 1).unwrap();
            // Start with no Tempo overrides, so later forks would otherwise be inherited.
            for &fork in TempoHardfork::VARIANTS {
                genesis
                    .config
                    .extra_fields
                    .remove(&format!("{}Time", fork.to_string().to_lowercase()));
            }
            let alloc = genesis.alloc.clone();
            set_tempo_fork(&mut genesis, after, 1_000);
            assert_eq!(genesis.alloc, alloc);

            let tempo = TempoChainSpec::from_genesis(genesis.clone());
            let zone = ZoneChainSpec::from_genesis_with_l1(genesis, &DEV).unwrap();
            for (timestamp, expected) in [
                (0, before),
                (999, before),
                (1_000, after),
                (u64::MAX, after),
            ] {
                assert_eq!(tempo.tempo_hardfork_at(timestamp), expected);
                assert_eq!(zone.tempo_hardfork_at(timestamp), expected);
            }
        }
    }
}
