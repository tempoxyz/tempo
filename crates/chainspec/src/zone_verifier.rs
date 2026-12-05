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

/// SHA-256 OCI digest of a prover container image run in Google Confidential Space.
pub type ImageDigest = [u8; 32];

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
        if matches!(chain_id, MAINNET_CHAIN_ID | MODERATO_CHAIN_ID) {
            return Err(PolicyError::BuiltInChain(chain_id));
        }
        let policy = Self::from_raw(Vec::deserialize(value)?)?;
        if let Some(&fork) = TempoHardfork::VARIANTS.iter().find(|&&fork| {
            fork > policy.0[0].fork
                && is_scheduled(fork)
                && !policy.0.iter().any(|entry| entry.fork == fork)
        }) {
            return Err(PolicyError::MissingFork(fork));
        }
        Ok(policy)
    }

    /// Returns the measurements accepted with `hardfork` active, or `None` before the first entry.
    pub fn at(&self, hardfork: TempoHardfork) -> Option<Pcrs> {
        self.entry_at(hardfork).map(|entry| entry.pcrs)
    }

    /// Returns the Confidential Space container image digest accepted with `hardfork` active, or
    /// `None` when the active entry sets none.
    pub fn confidential_space_at(&self, hardfork: TempoHardfork) -> Option<ImageDigest> {
        self.entry_at(hardfork)
            .and_then(|entry| entry.confidential_space)
    }

    fn entry_at(&self, hardfork: TempoHardfork) -> Option<&Entry> {
        self.0.iter().rev().find(|entry| hardfork >= entry.fork)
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
                let confidential_space = entry
                    .confidential_space_v1
                    .map(|image| image.parse().ok_or(PolicyError::ImageDigest(index)))
                    .transpose()?;
                Ok(Entry {
                    fork: entry.hardfork,
                    pcrs,
                    confidential_space,
                })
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
    #[error("the policy must have at least one entry")]
    Empty,
    #[error("entry {0} has PCRs that are not nonzero 48-byte hex")]
    Pcrs(usize),
    #[error("entry {0} has a Confidential Space image digest that is not sha256:<64 hex>")]
    ImageDigest(usize),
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
    confidential_space: Option<ImageDigest>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RawEntry {
    hardfork: TempoHardfork,
    nitro_v1: Image,
    /// Optional second prover image, run in Google Confidential Space. When set, the zone
    /// verifier's dual-attestation mode accepts proofs from it.
    #[serde(default)]
    confidential_space_v1: Option<ConfidentialSpaceImage>,
}

/// A prover container image run in Google Confidential Space.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ConfidentialSpaceImage {
    #[serde(rename = "commit")]
    _commit: IgnoredAny,
    #[serde(rename = "image")]
    _image: IgnoredAny,
    image_digest: String,
}

impl ConfidentialSpaceImage {
    /// Parses `sha256:<64 lowercase hex>`, rejecting zero.
    fn parse(&self) -> Option<ImageDigest> {
        let hex_digest = self.image_digest.strip_prefix("sha256:")?;
        if hex_digest.bytes().any(|byte| byte.is_ascii_uppercase()) {
            return None;
        }
        hex::decode_to_array(hex_digest)
            .ok()
            .filter(|digest| *digest != [0; 32])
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

    fn confidential_space(digest: &str) -> Value {
        json!({"commit": "c", "image": "i", "imageDigest": digest})
    }

    #[test]
    fn confidential_space_image_follows_its_entry() {
        let digest = format!("sha256:{}", "ab".repeat(32));
        let policy = for_chain(
            json!([
                {"hardfork": "T13", "nitroV1": image("11")},
                {"hardfork": "T14", "nitroV1": image("22"), "confidentialSpaceV1": confidential_space(&digest)},
            ]),
            1,
        )
        .unwrap();
        assert_eq!(policy.confidential_space_at(TempoHardfork::T12), None);
        assert_eq!(policy.confidential_space_at(TempoHardfork::T13), None);
        assert_eq!(
            policy.confidential_space_at(TempoHardfork::T14),
            Some([0xab; 32])
        );
    }

    #[test_case("sha256:00" ; "short")]
    #[test_case("sha512:abababababababababababababababababababababababababababababababab" ; "algorithm")]
    #[test_case("sha256:ABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABAB" ; "uppercase")]
    #[test_case("sha256:0000000000000000000000000000000000000000000000000000000000000000" ; "zero")]
    fn rejects_bad_confidential_space_digest(digest: &str) {
        assert!(matches!(
            for_chain(
                json!([{"hardfork": "T14", "nitroV1": image("11"), "confidentialSpaceV1": confidential_space(digest)}]),
                1,
            ),
            Err(PolicyError::ImageDigest(0))
        ));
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
}
