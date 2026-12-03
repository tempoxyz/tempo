//! Zone verifier Nitro PCR policies, read from the compiled-in list and from a custom chain's
//! genesis config.

use alloc::vec::Vec;
use alloy_primitives::hex;
use serde::{Deserialize, de::IgnoredAny};
use tempo_hardfork::{
    TempoHardfork,
    constants::{mainnet::MAINNET_CHAIN_ID, moderato::MODERATO_CHAIN_ID},
};

/// Genesis config key holding a custom chain's [`PcrPolicy`].
pub const GENESIS_KEY: &str = "zoneVerifier";

/// PCR0, PCR1 and PCR2 of one prover image.
pub type Pcrs = [[u8; 48]; 3];

/// Accepted Nitro prover measurements over time.
///
/// Entries are in activation order, and each replaces the accepted set of the one before it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PcrPolicy(Vec<Entry>);

/// One [`PcrPolicy`] entry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Entry {
    /// When the entry takes effect.
    pub activation: Activation,
    /// Measurements of the prover images accepted while the entry is in effect.
    pub accept: Vec<Pcrs>,
}

/// When a [`PcrPolicy`] entry takes effect.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Activation {
    /// When the hardfork activates.
    Hardfork(TempoHardfork),
    /// At the first block whose timestamp, in seconds, is at least this value.
    Timestamp(u64),
}

impl PcrPolicy {
    /// Parses the compiled-in `{"nitroV1": [...]}` list, whose entries activate at hardforks in
    /// increasing order.
    pub fn from_json(json: &str) -> Result<Self, PolicyError> {
        let policy = Self::from_config(serde_json::from_str(json)?)?;
        let forks = policy
            .0
            .iter()
            .enumerate()
            .map(|(index, entry)| match entry.activation {
                Activation::Hardfork(fork) => Ok(fork),
                Activation::Timestamp(_) => Err(PolicyError::NotHardfork(index)),
            })
            .collect::<Result<Vec<_>, _>>()?;
        if let Some(index) = forks.windows(2).position(|pair| pair[0] >= pair[1]) {
            return Err(PolicyError::Order(index + 1));
        }
        Ok(policy)
    }

    /// Parses a custom chain's [`GENESIS_KEY`] config and checks it against the chain's fork
    /// schedule, given as `fork_time`.
    ///
    /// Entries must take effect in strictly increasing order, every fork scheduled after the first
    /// entry needs its own hardfork entry, and no timestamp entry may coincide with a fork. So at
    /// every fork the accepted set is replaced by images built for it.
    pub fn for_chain(
        value: &serde_json::Value,
        chain_id: u64,
        fork_time: impl Fn(TempoHardfork) -> Option<u64>,
    ) -> Result<Self, PolicyError> {
        if matches!(chain_id, MAINNET_CHAIN_ID | MODERATO_CHAIN_ID) {
            return Err(PolicyError::BuiltInChain(chain_id));
        }
        let policy = Self::from_config(Config::deserialize(value)?)?;
        let times = policy
            .0
            .iter()
            .map(|entry| match entry.activation {
                Activation::Hardfork(fork) => fork_time(fork).ok_or(PolicyError::Unscheduled(fork)),
                Activation::Timestamp(time) => Ok(time),
            })
            .collect::<Result<Vec<_>, _>>()?;
        if let Some(index) = times.windows(2).position(|pair| pair[0] >= pair[1]) {
            return Err(PolicyError::Order(index + 1));
        }
        // A fork at the first entry's time but later than its fork still needs its own entry.
        let first = match policy.0[0].activation {
            Activation::Hardfork(fork) => (times[0], fork),
            Activation::Timestamp(time) => (time, TempoHardfork::Genesis),
        };
        for &fork in TempoHardfork::VARIANTS {
            let Some(time) = fork_time(fork) else {
                continue;
            };
            let has = |activation| policy.0.iter().any(|entry| entry.activation == activation);
            if has(Activation::Timestamp(time)) {
                return Err(PolicyError::AtFork(fork));
            }
            if (time, fork) > first && !has(Activation::Hardfork(fork)) {
                return Err(PolicyError::MissingFork(fork));
            }
        }
        Ok(policy)
    }

    /// Returns the measurements accepted in a block at `timestamp` with `hardfork` active, or
    /// `None` before the first entry takes effect.
    pub fn at(&self, hardfork: TempoHardfork, timestamp: u64) -> Option<&[Pcrs]> {
        self.0
            .iter()
            .rev()
            .find(|entry| match entry.activation {
                Activation::Hardfork(fork) => hardfork >= fork,
                Activation::Timestamp(time) => timestamp >= time,
            })
            .map(|entry| entry.accept.as_slice())
    }

    fn from_config(config: Config) -> Result<Self, PolicyError> {
        if config.nitro_v1.is_empty() {
            return Err(PolicyError::Empty);
        }
        config
            .nitro_v1
            .into_iter()
            .enumerate()
            .map(|(index, entry)| {
                let activation = match (entry.hardfork, entry.activation_time) {
                    (Some(fork), None) => Activation::Hardfork(fork),
                    (None, Some(time)) => Activation::Timestamp(time),
                    _ => return Err(PolicyError::Activation(index)),
                };
                if entry.accept.is_empty() {
                    return Err(PolicyError::EmptyAccept(index));
                }
                let accept = entry
                    .accept
                    .iter()
                    .map(|image| image.pcrs.parse())
                    .collect::<Option<_>>()
                    .ok_or(PolicyError::Pcrs(index))?;
                Ok(Entry { activation, accept })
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
    #[error("nitroV1 must not be empty")]
    Empty,
    #[error("entry {0} must set exactly one of hardfork and activationTime")]
    Activation(usize),
    #[error("entry {0} must accept at least one image")]
    EmptyAccept(usize),
    #[error("entry {0} has PCRs that are not nonzero 48-byte hex")]
    Pcrs(usize),
    #[error("chain {0} uses the compiled-in zone verifier PCRs")]
    BuiltInChain(u64),
    #[error("hardfork {0} has an entry but is not scheduled")]
    Unscheduled(TempoHardfork),
    #[error("entry {0} does not take effect after the entry before it")]
    Order(usize),
    #[error("compiled-in entry {0} must activate at a hardfork")]
    NotHardfork(usize),
    #[error("an activationTime coincides with hardfork {0}")]
    AtFork(TempoHardfork),
    #[error("hardfork {0} is scheduled after the first entry but has no entry")]
    MissingFork(TempoHardfork),
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Config {
    nitro_v1: Vec<RawEntry>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RawEntry {
    hardfork: Option<TempoHardfork>,
    activation_time: Option<u64>,
    accept: Vec<Image>,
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
    pcr0: alloc::string::String,
    #[serde(rename = "1")]
    pcr1: alloc::string::String,
    #[serde(rename = "2")]
    pcr2: alloc::string::String,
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

    const T13: u64 = 100;
    const T14: u64 = 200;

    fn image(byte: &str) -> Value {
        let pcr = byte.repeat(48);
        json!({"commit": "c", "image": "i", "pcrs": {"0": pcr, "1": pcr, "2": pcr}})
    }

    fn policy(entries: Value) -> Value {
        json!({ "nitroV1": entries })
    }

    fn for_chain(entries: Value, chain_id: u64) -> Result<PcrPolicy, PolicyError> {
        PcrPolicy::for_chain(&policy(entries), chain_id, |fork| match fork {
            TempoHardfork::T13 => Some(T13),
            TempoHardfork::T14 => Some(T14),
            fork if fork < TempoHardfork::T13 => Some(0),
            _ => None,
        })
    }

    #[test]
    fn entries_take_effect_in_order() {
        let policy = for_chain(
            json!([
                {"hardfork": "T13", "accept": [image("11")]},
                {"activationTime": 150, "accept": [image("22"), image("33")]},
                {"hardfork": "T14", "accept": [image("44")]},
            ]),
            1,
        )
        .unwrap();
        let pcrs = |byte| [[byte; 48]; 3];
        assert_eq!(policy.at(TempoHardfork::T12, 50), None);
        assert_eq!(policy.at(TempoHardfork::T13, 149), Some(&[pcrs(0x11)][..]));
        assert_eq!(
            policy.at(TempoHardfork::T13, 150),
            Some(&[pcrs(0x22), pcrs(0x33)][..])
        );
        assert_eq!(policy.at(TempoHardfork::T14, T14), Some(&[pcrs(0x44)][..]));
    }

    #[test_case(json!([{"hardfork": "T14", "accept": [image("11")]}]), MAINNET_CHAIN_ID => matches Err(PolicyError::BuiltInChain(MAINNET_CHAIN_ID)))]
    #[test_case(json!([{"hardfork": "T14", "accept": [image("11")]}]), MODERATO_CHAIN_ID => matches Err(PolicyError::BuiltInChain(MODERATO_CHAIN_ID)))]
    #[test_case(json!([]), 1 => matches Err(PolicyError::Empty))]
    #[test_case(json!([{"hardfork": "T14", "activationTime": 1, "accept": [image("11")]}]), 1 => matches Err(PolicyError::Activation(0)))]
    #[test_case(json!([{"accept": [image("11")]}]), 1 => matches Err(PolicyError::Activation(0)))]
    #[test_case(json!([{"hardfork": "T14", "accept": []}]), 1 => matches Err(PolicyError::EmptyAccept(0)))]
    #[test_case(json!([{"hardfork": "T14", "accept": [image("00")]}]), 1 => matches Err(PolicyError::Pcrs(0)))]
    #[test_case(json!([{"hardfork": "T14", "accept": [image("1")]}]), 1 => matches Err(PolicyError::Pcrs(0)))]
    #[test_case(json!([{"hardfork": "T14", "accept": [image("11")], "extra": 1}]), 1 => matches Err(PolicyError::Json(_)))]
    #[test_case(json!([{"hardfork": "T15", "accept": [image("11")]}]), 1 => matches Err(PolicyError::Unscheduled(TempoHardfork::T15)))]
    #[test_case(json!([{"hardfork": "T14", "accept": [image("11")]}, {"hardfork": "T13", "accept": [image("11")]}]), 1 => matches Err(PolicyError::Order(1)))]
    #[test_case(json!([{"hardfork": "T13", "accept": [image("11")]}, {"activationTime": T14, "accept": [image("11")]}]), 1 => matches Err(PolicyError::AtFork(TempoHardfork::T14)))]
    #[test_case(json!([{"hardfork": "T13", "accept": [image("11")]}]), 1 => matches Err(PolicyError::MissingFork(TempoHardfork::T14)))]
    #[test_case(json!([{"activationTime": 150, "accept": [image("11")]}]), 1 => matches Err(PolicyError::MissingFork(TempoHardfork::T14)))]
    #[test_case(json!([{"hardfork": "T14", "accept": [image("11")]}]), 1 => matches Ok(_))]
    fn validates_chain_policy(entries: Value, chain_id: u64) -> Result<PcrPolicy, PolicyError> {
        for_chain(entries, chain_id)
    }

    #[test_case(json!([{"activationTime": 1, "accept": [image("11")]}]) => matches Err(PolicyError::NotHardfork(0)))]
    #[test_case(json!([{"hardfork": "T14", "accept": [image("11")]}, {"hardfork": "T13", "accept": [image("11")]}]) => matches Err(PolicyError::Order(1)))]
    #[test_case(json!([{"hardfork": "T13", "accept": [image("11")]}, {"hardfork": "T14", "accept": [image("11")]}]) => matches Ok(_))]
    fn validates_compiled_policy(entries: Value) -> Result<PcrPolicy, PolicyError> {
        PcrPolicy::from_json(&policy(entries).to_string())
    }
}
