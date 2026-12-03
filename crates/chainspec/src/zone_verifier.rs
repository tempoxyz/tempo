//! Zone verifier Nitro PCR policies, read from the compiled-in list and from a custom chain's
//! genesis config.

use alloc::{string::String, sync::Arc, vec::Vec};
use alloy_primitives::hex;
use serde::{Deserialize, de::IgnoredAny};
use tempo_hardfork::{
    TempoHardfork,
    constants::{mainnet::MAINNET_CHAIN_ID, moderato::MODERATO_CHAIN_ID},
};

#[cfg(not(feature = "std"))]
use once_cell::sync::Lazy as LazyLock;
#[cfg(feature = "std")]
use std::sync::LazyLock;

/// Genesis config key holding a custom chain's [`PcrPolicy`].
pub const GENESIS_KEY: &str = "zoneVerifier";

/// PCR0/1/2 policy of every chain whose genesis config sets none, one entry per hardfork.
///
/// Parsed from `pcrs.json`, where each measurement also records the `tempoxyz/tempo` commit and
/// prover image it was measured from. CI verifies those against the image's EIF.
pub static APPROVED_PCRS: LazyLock<Arc<PcrPolicy>> = LazyLock::new(|| {
    Arc::new(
        PcrPolicy::from_json(include_str!("zone_verifier/pcrs.json"))
            .expect("pcrs.json is valid, see its test"),
    )
});

/// PCR0, PCR1 and PCR2 of one prover image.
pub type Pcrs = [[u8; 48]; 3];

/// Accepted Nitro prover measurements by hardfork, in fork order. Each entry replaces the
/// accepted set of the one before it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PcrPolicy(Vec<Entry>);

impl PcrPolicy {
    /// Parses the compiled-in list.
    pub fn from_json(json: &str) -> Result<Self, PolicyError> {
        Self::from_raw(serde_json::from_str(json)?)
    }

    /// Parses a custom chain's [`GENESIS_KEY`] config. Every fork scheduled after the first entry,
    /// per `is_scheduled`, needs its own entry, so an image never outlives the fork it was built for.
    pub fn for_chain(
        value: &serde_json::Value,
        chain_id: u64,
        is_scheduled: impl Fn(TempoHardfork) -> bool,
    ) -> Result<Self, PolicyError> {
        if matches!(chain_id, MAINNET_CHAIN_ID | MODERATO_CHAIN_ID) {
            return Err(PolicyError::BuiltInChain(chain_id));
        }
        let policy = Self::from_raw(Vec::deserialize(value)?)?;
        let first = policy.0.first().map(|entry| entry.fork);
        if let Some(&fork) = TempoHardfork::VARIANTS.iter().find(|&&fork| {
            first.is_some_and(|first| fork > first)
                && is_scheduled(fork)
                && !policy.0.iter().any(|entry| entry.fork == fork)
        }) {
            return Err(PolicyError::MissingFork(fork));
        }
        Ok(policy)
    }

    /// Returns the measurements accepted with `hardfork` active, or `None` before the first entry.
    pub fn at(&self, hardfork: TempoHardfork) -> Option<&[Pcrs]> {
        self.0
            .iter()
            .rev()
            .find(|entry| hardfork >= entry.fork)
            .map(|entry| entry.accept.as_slice())
    }

    fn from_raw(entries: Vec<RawEntry>) -> Result<Self, PolicyError> {
        // Entries for hardforks this binary doesn't know yet must come last, and are ignored.
        let forks: Vec<_> = entries.iter().map_while(RawEntry::fork).collect();
        let rest = &entries[forks.len()..];
        if let Some(index) = rest.iter().position(|entry| entry.fork().is_some()) {
            return Err(PolicyError::Order(forks.len() + index));
        }
        if let Some(index) = rest.iter().position(|entry| !entry.is_fork_name()) {
            return Err(PolicyError::UnknownFork(forks.len() + index));
        }
        if forks.is_empty() {
            return Err(PolicyError::Empty);
        }
        if let Some(index) = forks.windows(2).position(|pair| pair[0] >= pair[1]) {
            return Err(PolicyError::Order(index + 1));
        }
        entries
            .into_iter()
            .zip(forks)
            .enumerate()
            .map(|(index, (entry, fork))| {
                if entry.nitro_v1.is_empty() {
                    return Err(PolicyError::EmptyAccept(index));
                }
                let accept = entry
                    .nitro_v1
                    .iter()
                    .map(|image| image.pcrs.parse())
                    .collect::<Option<_>>()
                    .ok_or(PolicyError::Pcrs(index))?;
                Ok(Entry { fork, accept })
            })
            .collect::<Result<_, _>>()
            .map(Self)
    }
}

/// Error returned when parsing a [`PcrPolicy`].
#[derive(Debug, thiserror::Error)]
pub enum PolicyError {
    #[error(transparent)]
    Json(#[from] serde_json::Error),
    #[error("the policy must have at least one entry for a known hardfork")]
    Empty,
    #[error("entry {0} must accept at least one image")]
    EmptyAccept(usize),
    #[error("entry {0} has PCRs that are not nonzero 48-byte hex")]
    Pcrs(usize),
    #[error("chain {0} uses the compiled-in zone verifier PCRs")]
    BuiltInChain(u64),
    #[error("entry {0} is not for a later hardfork than the entry before it")]
    Order(usize),
    #[error("entry {0} is not for a hardfork name")]
    UnknownFork(usize),
    #[error("hardfork {0} is scheduled after the first entry but has no entry")]
    MissingFork(TempoHardfork),
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Entry {
    fork: TempoHardfork,
    accept: Vec<Pcrs>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RawEntry {
    hardfork: String,
    nitro_v1: Vec<Image>,
}

impl RawEntry {
    fn fork(&self) -> Option<TempoHardfork> {
        use serde::de::{IntoDeserializer, value::Error};
        TempoHardfork::deserialize(IntoDeserializer::<Error>::into_deserializer(
            self.hardfork.as_str(),
        ))
        .ok()
    }

    /// Whether `hardfork` is shaped like a fork name, such as `T15` or `T15A`.
    fn is_fork_name(&self) -> bool {
        let Some(rest) = self.hardfork.strip_prefix('T') else {
            return false;
        };
        let digits = rest
            .strip_suffix(|c: char| c.is_ascii_uppercase())
            .unwrap_or(rest);
        !digits.is_empty() && !digits.starts_with('0') && digits.bytes().all(|b| b.is_ascii_digit())
    }
}

/// A prover image. `commit` and `image` record its provenance for review and CI.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Image {
    #[serde(rename = "commit")]
    _commit: IgnoredAny,
    #[serde(rename = "image")]
    _image: IgnoredAny,
    pcrs: RawPcrs,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawPcrs {
    #[serde(rename = "0")]
    pcr0: String,
    #[serde(rename = "1")]
    pcr1: String,
    #[serde(rename = "2")]
    pcr2: String,
}

impl RawPcrs {
    /// Parses 48-byte hex measurements, rejecting zero (debug enclave) values.
    fn parse(&self) -> Option<Pcrs> {
        let mut pcrs = [[0; 48]; 3];
        for (pcr, value) in pcrs.iter_mut().zip([&self.pcr0, &self.pcr1, &self.pcr2]) {
            *pcr = hex::decode_to_array(value)
                .ok()
                .filter(|pcr| *pcr != [0; 48])?;
        }
        Some(pcrs)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{Value, json};
    use test_case::test_case;

    fn image(byte: &str) -> Value {
        let pcr = byte.repeat(48);
        json!({"commit": "c", "image": "i", "pcrs": {"0": pcr, "1": pcr, "2": pcr}})
    }

    fn for_chain(entries: Value, chain_id: u64) -> Result<PcrPolicy, PolicyError> {
        PcrPolicy::for_chain(&entries, chain_id, |fork| fork <= TempoHardfork::T14)
    }

    #[test]
    fn entries_take_effect_in_order() {
        let policy = for_chain(
            json!([
                {"hardfork": "T13", "nitroV1": [image("11")]},
                {"hardfork": "T14", "nitroV1": [image("22"), image("33")]},
            ]),
            1,
        )
        .unwrap();
        let pcrs = |byte| [[byte; 48]; 3];
        assert_eq!(policy.at(TempoHardfork::T12), None);
        assert_eq!(policy.at(TempoHardfork::T13), Some(&[pcrs(0x11)][..]));
        assert_eq!(
            policy.at(TempoHardfork::T14),
            Some(&[pcrs(0x22), pcrs(0x33)][..])
        );
    }

    #[test_case(json!([{"hardfork": "T14", "nitroV1": [image("11")]}]), MAINNET_CHAIN_ID => matches Err(PolicyError::BuiltInChain(MAINNET_CHAIN_ID)))]
    #[test_case(json!([{"hardfork": "T14", "nitroV1": [image("11")]}]), MODERATO_CHAIN_ID => matches Err(PolicyError::BuiltInChain(MODERATO_CHAIN_ID)))]
    #[test_case(json!([]), 1 => matches Err(PolicyError::Empty))]
    #[test_case(json!([{"hardfork": "T99", "nitroV1": []}]), 1 => matches Err(PolicyError::Empty))]
    #[test_case(json!([{"hardfork": "T14", "nitroV1": []}]), 1 => matches Err(PolicyError::EmptyAccept(0)))]
    #[test_case(json!([{"hardfork": "T14", "nitroV1": [image("00")]}]), 1 => matches Err(PolicyError::Pcrs(0)))]
    #[test_case(json!([{"hardfork": "T14", "nitroV1": [image("1")]}]), 1 => matches Err(PolicyError::Pcrs(0)))]
    #[test_case(json!([{"hardfork": "T14", "nitroV1": [image("11")], "extra": 1}]), 1 => matches Err(PolicyError::Json(_)))]
    #[test_case(json!([{"hardfork": "T14", "nitroV1": [image("11")]}, {"hardfork": "T13", "nitroV1": [image("11")]}]), 1 => matches Err(PolicyError::Order(1)))]
    #[test_case(json!([{"hardfork": "T13", "nitroV1": [image("11")]}]), 1 => matches Err(PolicyError::MissingFork(TempoHardfork::T14)))]
    #[test_case(json!([{"hardfork": "T14", "nitroV1": [image("11")]}, {"hardfork": "T15", "nitroV1": [image("22")]}]), 1 => matches Ok(_))]
    #[test_case(json!([{"hardfork": "T14", "nitroV1": [image("11")]}, {"hardfork": "T99", "nitroV1": []}]), 1 => matches Ok(_))]
    #[test_case(json!([{"hardfork": "T14", "nitroV1": [image("11")]}, {"hardfork": "t99", "nitroV1": []}]), 1 => matches Err(PolicyError::UnknownFork(1)))]
    #[test_case(json!([{"hardfork": "T99", "nitroV1": []}, {"hardfork": "T14", "nitroV1": [image("11")]}]), 1 => matches Err(PolicyError::Order(1)))]
    fn validates_chain_policy(entries: Value, chain_id: u64) -> Result<PcrPolicy, PolicyError> {
        for_chain(entries, chain_id)
    }
}
