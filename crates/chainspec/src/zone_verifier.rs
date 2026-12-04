//! Zone verifier Nitro PCR policies, read from the compiled-in list and from a custom chain's
//! genesis config.

use alloc::{string::String, sync::Arc, vec::Vec};
use alloy_primitives::hex;
use serde::{
    Deserialize, Deserializer, Serialize, Serializer, de::IgnoredAny, ser::SerializeStruct,
};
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

/// Returns `true` for chains that use the compiled-in [`APPROVED_PCRS`] policy and reject
/// custom [`GENESIS_KEY`] overrides (Mainnet, Moderato, and local dev chains 1337 and 31337).
pub const fn is_built_in_chain(chain_id: u64) -> bool {
    matches!(
        chain_id,
        MAINNET_CHAIN_ID | MODERATO_CHAIN_ID | 1_337 | 31_337
    )
}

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

/// Accepted Nitro prover measurements by hardfork, in fork order. Each entry replaces the image of
/// the one before it.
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
        let policy = Self::from_raw(Vec::deserialize(value)?)?;
        policy.validate_for_chain(chain_id, is_scheduled)?;
        Ok(policy)
    }

    /// Checks that the chain may set a custom policy and that every fork scheduled after the
    /// first entry, per `is_scheduled`, has its own entry.
    pub fn validate_for_chain(
        &self,
        chain_id: u64,
        is_scheduled: impl Fn(TempoHardfork) -> bool,
    ) -> Result<(), PolicyError> {
        if is_built_in_chain(chain_id) {
            return Err(PolicyError::BuiltInChain(chain_id));
        }
        if let Some(&fork) = TempoHardfork::VARIANTS.iter().find(|&&fork| {
            fork > self.0[0].fork
                && is_scheduled(fork)
                && !self.0.iter().any(|entry| entry.fork == fork)
        }) {
            return Err(PolicyError::MissingFork(fork));
        }
        Ok(())
    }

    /// Returns the measurements accepted with `hardfork` active, or `None` before the first entry.
    pub fn at(&self, hardfork: TempoHardfork) -> Option<Pcrs> {
        self.0
            .iter()
            .rev()
            .find(|entry| hardfork >= entry.fork)
            .map(|entry| entry.pcrs)
    }

    fn from_raw(entries: Vec<RawEntry>) -> Result<Self, PolicyError> {
        if entries.is_empty() {
            return Err(PolicyError::Empty);
        }
        if let Some(index) = entries
            .windows(2)
            .position(|pair| pair[0].hardfork >= pair[1].hardfork)
        {
            return Err(PolicyError::Order(index + 1));
        }
        entries
            .into_iter()
            .enumerate()
            .map(|(index, entry)| {
                let pcrs = entry
                    .nitro_v1
                    .pcrs
                    .parse()
                    .ok_or(PolicyError::Pcrs(index))?;
                Ok(Entry {
                    fork: entry.hardfork,
                    pcrs,
                })
            })
            .collect::<Result<_, _>>()
            .map(Self)
    }
}

impl Serialize for PcrPolicy {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_seq(self.0.iter())
    }
}

impl<'de> Deserialize<'de> for PcrPolicy {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let entries = Vec::<RawEntry>::deserialize(deserializer)?;
        Self::from_raw(entries).map_err(serde::de::Error::custom)
    }
}

/// Error returned when parsing a [`PcrPolicy`].
#[derive(Debug, thiserror::Error)]
pub enum PolicyError {
    #[error(transparent)]
    Json(#[from] serde_json::Error),
    #[error("the policy must have at least one entry")]
    Empty,
    #[error("entry {0} has PCRs that are not nonzero 48-byte hex")]
    Pcrs(usize),
    #[error("chain {0} uses the compiled-in zone verifier PCRs")]
    BuiltInChain(u64),
    #[error("entry {0} is not for a later hardfork than the entry before it")]
    Order(usize),
    #[error("hardfork {0} is scheduled after the first entry but has no entry")]
    MissingFork(TempoHardfork),
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Entry {
    fork: TempoHardfork,
    pcrs: Pcrs,
}

impl Serialize for Entry {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        #[derive(Serialize)]
        #[serde(rename_all = "camelCase")]
        struct EntryRef<'a> {
            hardfork: TempoHardfork,
            nitro_v1: ImageRef<'a>,
        }

        #[derive(Serialize)]
        struct ImageRef<'a> {
            pcrs: PcrsRef<'a>,
        }

        struct PcrsRef<'a>(&'a Pcrs);

        impl Serialize for PcrsRef<'_> {
            fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
                let mut map = serializer.serialize_struct("Pcrs", 3)?;
                let mut buf = [0u8; 96];
                for (key, pcr) in ["0", "1", "2"].into_iter().zip(self.0) {
                    hex::encode_to_slice(pcr, &mut buf).expect("96 bytes hold 48 hex bytes");
                    let value = core::str::from_utf8(&buf).expect("hex is valid UTF-8");
                    map.serialize_field(key, value)?;
                }
                map.end()
            }
        }

        EntryRef {
            hardfork: self.fork,
            nitro_v1: ImageRef {
                pcrs: PcrsRef(&self.pcrs),
            },
        }
        .serialize(serializer)
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RawEntry {
    hardfork: TempoHardfork,
    nitro_v1: Image,
}

/// A prover image. `commit` and `image` record its provenance for review and CI.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Image {
    #[serde(default, rename = "commit")]
    _commit: IgnoredAny,
    #[serde(default, rename = "image")]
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
                {"hardfork": "T13", "nitroV1": image("11")},
                {"hardfork": "T14", "nitroV1": image("22")},
            ]),
            1,
        )
        .unwrap();
        let pcrs = |byte| [[byte; 48]; 3];
        assert_eq!(policy.at(TempoHardfork::T12), None);
        assert_eq!(policy.at(TempoHardfork::T13), Some(pcrs(0x11)));
        assert_eq!(policy.at(TempoHardfork::T14), Some(pcrs(0x22)));
    }

    #[test_case(json!([{"hardfork": "T14", "nitroV1": image("11")}]), MAINNET_CHAIN_ID => matches Err(PolicyError::BuiltInChain(MAINNET_CHAIN_ID)))]
    #[test_case(json!([{"hardfork": "T14", "nitroV1": image("11")}]), MODERATO_CHAIN_ID => matches Err(PolicyError::BuiltInChain(MODERATO_CHAIN_ID)))]
    #[test_case(json!([{"hardfork": "T14", "nitroV1": image("11")}]), 1_337 => matches Err(PolicyError::BuiltInChain(1_337)))]
    #[test_case(json!([{"hardfork": "T14", "nitroV1": image("11")}]), 31_337 => matches Err(PolicyError::BuiltInChain(31_337)))]
    #[test_case(json!([]), 1 => matches Err(PolicyError::Empty))]
    #[test_case(json!([{"hardfork": "T14", "nitroV1": image("00")}]), 1 => matches Err(PolicyError::Pcrs(0)))]
    #[test_case(json!([{"hardfork": "T14", "nitroV1": image("1")}]), 1 => matches Err(PolicyError::Pcrs(0)))]
    #[test_case(json!([{"hardfork": "T14", "nitroV1": image("11"), "extra": 1}]), 1 => matches Err(PolicyError::Json(_)))]
    #[test_case(json!([{"hardfork": "T14", "nitroV1": image("11")}, {"hardfork": "T13", "nitroV1": image("11")}]), 1 => matches Err(PolicyError::Order(1)))]
    #[test_case(json!([{"hardfork": "T13", "nitroV1": image("11")}]), 1 => matches Err(PolicyError::MissingFork(TempoHardfork::T14)))]
    #[test_case(json!([{"hardfork": "T14", "nitroV1": image("11")}, {"hardfork": "T15", "nitroV1": image("22")}]), 1 => matches Ok(_))]
    #[test_case(json!([{"hardfork": "T14", "nitroV1": image("11")}, {"hardfork": "T99", "nitroV1": image("22")}]), 1 => matches Err(PolicyError::Json(_)))]
    fn validates_chain_policy(entries: Value, chain_id: u64) -> Result<PcrPolicy, PolicyError> {
        for_chain(entries, chain_id)
    }

    #[test]
    fn policy_json_roundtrips() {
        let value = serde_json::to_value(APPROVED_PCRS.as_ref()).unwrap();
        let parsed: PcrPolicy = serde_json::from_value(value).unwrap();
        assert_eq!(parsed, **APPROVED_PCRS);
    }
}
