//! TIP-1196 sequencer key service: issues symmetric deposit codes and opens queued deposits.
//!
//! The deposit key `K_v` and blinding key `B_v` are reachable only through
//! [`SymmetricKeyService::issue`] and [`SymmetricKeyService::open`]. Neither exposes raw AES or the
//! blinding function on caller-chosen inputs, which would let a caller test guesses against any
//! deposit. [`LocalSymmetricKeyService`] runs both operations in process from a key file; an HSM or
//! enclave backend implements the same trait.

use std::{
    fmt,
    path::Path,
    sync::Arc,
    time::{SystemTime, UNIX_EPOCH},
};

use alloy_primitives::{Address, B256};
use k256::elliptic_curve::rand_core::{OsRng, RngCore};
use serde::Deserialize;
use zone_precompiles::symmetric_deposit::{self, IssuedDepositCode, SymmetricDepositKey};

use crate::abi::{SymmetricOpening, SymmetricPayload};

/// Most codes one issuance request may ask for.
pub const MAX_ISSUED_DEPOSIT_CODES: usize = 256;

/// Codes issued for one request, all under the same key version.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IssuedDepositCodes {
    /// The issuance key version the codes were encrypted under.
    pub key_version: u32,
    /// Planned retirement time of `key_version`, in unix seconds.
    pub expires_at: u64,
    /// The issued codes, in request order.
    pub codes: Vec<IssuedDepositCode>,
}

/// Why a code request was refused.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum IssueDepositCodesError {
    /// `count` was zero or above [`MAX_ISSUED_DEPOSIT_CODES`].
    #[error("count must be between 1 and {MAX_ISSUED_DEPOSIT_CODES}")]
    InvalidCount,
    /// The issuance key version's `expires_at` has passed, so the operator must rotate to a new
    /// issuance version. Held expired versions still open deposits.
    #[error("issuance key version {version} expired at {expires_at}")]
    IssuanceKeyExpired {
        /// The expired issuance version.
        version: u32,
        /// Its planned retirement time, in unix seconds.
        expires_at: u64,
    },
    /// The key service could not issue codes.
    #[error("key service unavailable: {0}")]
    Unavailable(String),
}

/// The two operations TIP-1196 allows on the sequencer's deposit keys.
pub trait SymmetricKeyService: Send + Sync + fmt::Debug {
    /// The zone chain ID every issued and opened code commits to.
    fn zone_chain_id(&self) -> u64;

    /// Issues `count` codes for `recipient` and `memo` under the current issuance version,
    /// drawing each salt inside the service and mixing in `caller_entropy`. Refuses once the
    /// issuance version's `expires_at` has passed.
    fn issue(
        &self,
        recipient: Address,
        memo: B256,
        count: usize,
        caller_entropy: B256,
    ) -> Result<IssuedDepositCodes, IssueDepositCodesError>;

    /// Opens `payload` with the newest held key version whose recomputed `tag` matches, or
    /// returns the canonical unopened opening when none does.
    fn open(&self, payload: &SymmetricPayload) -> SymmetricOpening;
}

/// A shared key service handle.
pub type SharedSymmetricKeyService = Arc<dyn SymmetricKeyService>;

/// One held key version.
#[derive(Clone)]
pub struct SymmetricKeyVersion {
    /// The version's deposit and blinding keys.
    pub key: SymmetricDepositKey,
    /// Planned retirement time of the version, in unix seconds, reported with issued codes.
    pub expires_at: u64,
}

impl fmt::Debug for SymmetricKeyVersion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SymmetricKeyVersion")
            .field("version", &self.key.version)
            .field("expires_at", &self.expires_at)
            .finish_non_exhaustive()
    }
}

/// An in-process key service holding every key version the operator has not destroyed.
#[derive(Debug, Clone)]
pub struct LocalSymmetricKeyService {
    zone_chain_id: u64,
    issuance_version: u32,
    /// Held versions, newest (highest version) first.
    versions: Vec<SymmetricKeyVersion>,
}

/// Why a key ring was rejected.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum SymmetricKeyRingError {
    /// No key versions were given.
    #[error("no symmetric deposit key versions")]
    Empty,
    /// Two entries share a version.
    #[error("symmetric deposit key version {0} appears more than once")]
    DuplicateVersion(u32),
    /// Version 0 is reserved for unopened deposits.
    #[error("symmetric deposit key version 0 is reserved")]
    ZeroVersion,
    /// A key is all zero, or a version reuses its own deposit key as its blinding key.
    #[error("symmetric deposit key version {0} has a zero or reused key")]
    WeakKey(u32),
    /// The issuance version is not held.
    #[error("issuance version {0} is not among the held key versions")]
    MissingIssuanceVersion(u32),
}

impl LocalSymmetricKeyService {
    /// Creates a service for the zone with chain ID `zone_chain_id` that issues under
    /// `issuance_version` and opens with every version in `versions`.
    pub fn new(
        zone_chain_id: u64,
        issuance_version: u32,
        mut versions: Vec<SymmetricKeyVersion>,
    ) -> Result<Self, SymmetricKeyRingError> {
        if versions.is_empty() {
            return Err(SymmetricKeyRingError::Empty);
        }
        versions.sort_by_key(|entry| std::cmp::Reverse(entry.key.version));
        for (index, entry) in versions.iter().enumerate() {
            let key = &entry.key;
            if key.version == 0 {
                return Err(SymmetricKeyRingError::ZeroVersion);
            }
            if versions[..index]
                .iter()
                .any(|other| other.key.version == key.version)
            {
                return Err(SymmetricKeyRingError::DuplicateVersion(key.version));
            }
            if key.aes_key == [0; 32] || key.blind_key == [0; 32] || key.aes_key == key.blind_key {
                return Err(SymmetricKeyRingError::WeakKey(key.version));
            }
        }
        if !versions
            .iter()
            .any(|entry| entry.key.version == issuance_version)
        {
            return Err(SymmetricKeyRingError::MissingIssuanceVersion(
                issuance_version,
            ));
        }
        Ok(Self {
            zone_chain_id,
            issuance_version,
            versions,
        })
    }

    /// Loads a key ring from a JSON key file:
    ///
    /// ```json
    /// {
    ///   "issuanceVersion": 2,
    ///   "keys": [
    ///     { "version": 2, "depositKey": "0x..", "blindingKey": "0x..", "expiresAt": 1800000000 },
    ///     { "version": 1, "depositKey": "0x..", "blindingKey": "0x..", "expiresAt": 1790000000 }
    ///   ]
    /// }
    /// ```
    ///
    /// Destroying a version means removing it from the file once its codes have expired and every
    /// deposit queued under it is processed.
    pub fn load(path: &Path, zone_chain_id: u64) -> eyre::Result<Self> {
        let contents = zeroize::Zeroizing::new(std::fs::read_to_string(path).map_err(|err| {
            eyre::eyre!(
                "failed to read symmetric deposit key file {}: {err}",
                path.display()
            )
        })?);
        Self::from_json(&contents, zone_chain_id).map_err(|err| {
            eyre::eyre!(
                "invalid symmetric deposit key file {}: {err}",
                path.display()
            )
        })
    }

    /// Parses a key ring in the [`Self::load`] format.
    pub fn from_json(contents: &str, zone_chain_id: u64) -> eyre::Result<Self> {
        // serde's messages quote the offending value, which can be key material in a mistyped
        // field, so report only where parsing failed.
        let file: KeyFile = serde_json::from_str(contents).map_err(|err| {
            eyre::eyre!(
                "malformed key file ({:?} error at line {}, column {})",
                err.classify(),
                err.line(),
                err.column()
            )
        })?;
        let versions = file
            .keys
            .into_iter()
            .map(|entry| SymmetricKeyVersion {
                key: SymmetricDepositKey {
                    version: entry.version,
                    aes_key: entry.deposit_key.0,
                    blind_key: entry.blinding_key.0,
                },
                expires_at: entry.expires_at,
            })
            .collect();
        Ok(Self::new(zone_chain_id, file.issuance_version, versions)?)
    }

    /// The version new codes are issued under.
    pub const fn issuance_version(&self) -> u32 {
        self.issuance_version
    }

    /// Issues codes at unix time `now`, drawing each salt's randomness from `random`.
    fn issue_with(
        &self,
        recipient: Address,
        memo: B256,
        count: usize,
        caller_entropy: B256,
        now: u64,
        mut random: impl FnMut() -> [u8; 32],
    ) -> Result<IssuedDepositCodes, IssueDepositCodesError> {
        if count == 0 || count > MAX_ISSUED_DEPOSIT_CODES {
            return Err(IssueDepositCodesError::InvalidCount);
        }
        let entry = self
            .versions
            .iter()
            .find(|entry| entry.key.version == self.issuance_version)
            .expect("issuance version is held");
        // Codes issued past the version's retirement could not be relied on, so stop issuing
        // until the operator rotates. Opening still uses every held version.
        if entry.expires_at <= now {
            return Err(IssueDepositCodesError::IssuanceKeyExpired {
                version: entry.key.version,
                expires_at: entry.expires_at,
            });
        }
        let codes = (0..count)
            .map(|_| {
                symmetric_deposit::issue(
                    &entry.key,
                    self.zone_chain_id,
                    recipient,
                    memo,
                    &random(),
                    caller_entropy,
                )
            })
            .collect();
        metrics::counter!(
            "zone_symmetric_deposit_codes_issued_total",
            "key_version" => entry.key.version.to_string()
        )
        .increment(count as u64);
        Ok(IssuedDepositCodes {
            key_version: entry.key.version,
            expires_at: entry.expires_at,
            codes,
        })
    }
}

impl SymmetricKeyService for LocalSymmetricKeyService {
    fn zone_chain_id(&self) -> u64 {
        self.zone_chain_id
    }

    fn issue(
        &self,
        recipient: Address,
        memo: B256,
        count: usize,
        caller_entropy: B256,
    ) -> Result<IssuedDepositCodes, IssueDepositCodesError> {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|err| IssueDepositCodesError::Unavailable(err.to_string()))?
            .as_secs();
        self.issue_with(recipient, memo, count, caller_entropy, now, || {
            let mut random = [0u8; 32];
            OsRng.fill_bytes(&mut random);
            random
        })
    }

    fn open(&self, payload: &SymmetricPayload) -> SymmetricOpening {
        symmetric_deposit::open(
            self.versions.iter().map(|entry| &entry.key),
            self.zone_chain_id,
            payload,
        )
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct KeyFile {
    issuance_version: u32,
    keys: Vec<KeyFileEntry>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct KeyFileEntry {
    version: u32,
    deposit_key: SecretKeyBytes,
    blinding_key: SecretKeyBytes,
    expires_at: u64,
}

/// 32 key bytes parsed from hex, zeroized on drop.
struct SecretKeyBytes([u8; 32]);

impl Drop for SecretKeyBytes {
    fn drop(&mut self) {
        zeroize::Zeroize::zeroize(&mut self.0);
    }
}

impl<'de> Deserialize<'de> for SecretKeyBytes {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let hex = zeroize::Zeroizing::new(String::deserialize(deserializer)?);
        let mut bytes = [0u8; 32];
        alloy_primitives::hex::decode_to_slice(hex.trim(), &mut bytes)
            .map_err(|_| serde::de::Error::custom("expected a 32-byte hex key"))?;
        Ok(Self(bytes))
    }
}

/// Counts from opening one block's symmetric deposits.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct SymmetricOpeningCounts {
    /// Deposits opened.
    pub opened: usize,
    /// Deposits no held key version opens.
    pub unopened: usize,
    /// Opened deposits withheld because the allowlist does not admit their depositor or recipient.
    pub withheld: usize,
}

/// Records an opening in the per-version metrics TIP-1196 asks operators to export.
pub(crate) fn record_opening(opening: &SymmetricOpening) {
    if opening.opened {
        metrics::counter!(
            "zone_symmetric_deposits_opened_total",
            "key_version" => opening.keyVersion.to_string()
        )
        .increment(1);
    } else {
        metrics::counter!("zone_symmetric_deposits_unopened_total").increment(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy_primitives::address;

    const CHAIN_ID: u64 = 42_170_007;

    fn version(version: u32, seed: u8, expires_at: u64) -> SymmetricKeyVersion {
        SymmetricKeyVersion {
            key: SymmetricDepositKey {
                version,
                aes_key: [seed; 32],
                blind_key: [seed.wrapping_add(1); 32],
            },
            expires_at,
        }
    }

    fn payload(code: &IssuedDepositCode) -> SymmetricPayload {
        SymmetricPayload {
            c0: code.c0,
            c1: code.c1,
            tag: code.tag,
        }
    }

    #[test]
    fn issues_under_the_issuance_version_and_opens_with_any_held_version() {
        let recipient = address!("0x1111111111111111111111111111111111111111");
        let memo = B256::repeat_byte(0x22);
        let old = LocalSymmetricKeyService::new(CHAIN_ID, 1, vec![version(1, 0x10, u64::MAX - 1)])
            .unwrap();
        let old_code = old.issue(recipient, memo, 1, B256::ZERO).unwrap();
        assert_eq!(old_code.key_version, 1);

        // Rotated: version 2 issues, version 1 is still held for outstanding codes.
        let rotated = LocalSymmetricKeyService::new(
            CHAIN_ID,
            2,
            vec![version(1, 0x10, u64::MAX - 1), version(2, 0x20, u64::MAX)],
        )
        .unwrap();
        let issued = rotated.issue(recipient, memo, 3, B256::ZERO).unwrap();
        assert_eq!((issued.key_version, issued.expires_at), (2, u64::MAX));
        assert_eq!(issued.codes.len(), 3);
        for code in &issued.codes {
            assert_eq!(
                code.tag,
                symmetric_deposit::tag(CHAIN_ID, code.blind, recipient, memo),
                "the caller's tag check passes"
            );
            let opening = rotated.open(&payload(code));
            assert!(opening.opened);
            assert_eq!(opening.keyVersion, 2);
            assert_eq!((opening.recipient, opening.memo), (recipient, memo));
        }
        assert_ne!(
            issued.codes[0].c0, issued.codes[1].c0,
            "each code draws its own salt"
        );
        let opening = rotated.open(&payload(&old_code.codes[0]));
        assert!(opening.opened);
        assert_eq!(opening.keyVersion, 1);

        // Version 1 destroyed: its outstanding code no longer opens and the deposit bounces.
        let destroyed =
            LocalSymmetricKeyService::new(CHAIN_ID, 2, vec![version(2, 0x20, u64::MAX)]).unwrap();
        assert_eq!(
            destroyed.open(&payload(&old_code.codes[0])),
            SymmetricOpening::default()
        );
    }

    #[test]
    fn codes_for_another_zone_do_not_open() {
        let recipient = address!("0x1111111111111111111111111111111111111111");
        let other =
            LocalSymmetricKeyService::new(CHAIN_ID + 1, 1, vec![version(1, 0x10, u64::MAX)])
                .unwrap();
        let service =
            LocalSymmetricKeyService::new(CHAIN_ID, 1, vec![version(1, 0x10, u64::MAX)]).unwrap();
        let code = other.issue(recipient, B256::ZERO, 1, B256::ZERO).unwrap();
        assert_eq!(
            service.open(&payload(&code.codes[0])),
            SymmetricOpening::default()
        );
    }

    #[test]
    fn issue_count_is_bounded() {
        let service =
            LocalSymmetricKeyService::new(CHAIN_ID, 1, vec![version(1, 0x10, u64::MAX)]).unwrap();
        for count in [0, MAX_ISSUED_DEPOSIT_CODES + 1] {
            assert_eq!(
                service.issue(Address::ZERO, B256::ZERO, count, B256::ZERO),
                Err(IssueDepositCodesError::InvalidCount)
            );
        }
        assert_eq!(
            service
                .issue(
                    Address::ZERO,
                    B256::ZERO,
                    MAX_ISSUED_DEPOSIT_CODES,
                    B256::ZERO
                )
                .unwrap()
                .codes
                .len(),
            MAX_ISSUED_DEPOSIT_CODES
        );
    }

    #[test]
    fn issue_with_fixed_randomness_matches_the_primitive() {
        let service =
            LocalSymmetricKeyService::new(CHAIN_ID, 1, vec![version(1, 0x10, u64::MAX)]).unwrap();
        let recipient = address!("0x1111111111111111111111111111111111111111");
        let entropy = B256::repeat_byte(5);
        let issued = service
            .issue_with(recipient, B256::ZERO, 1, entropy, 0, || [9; 32])
            .unwrap();
        assert_eq!(
            issued.codes[0],
            symmetric_deposit::issue(
                &version(1, 0x10, u64::MAX).key,
                CHAIN_ID,
                recipient,
                B256::ZERO,
                &[9; 32],
                entropy
            )
        );
    }

    #[test]
    fn expired_issuance_version_stops_issuing_but_still_opens() {
        let recipient = address!("0x1111111111111111111111111111111111111111");
        let memo = B256::repeat_byte(0x22);
        let service =
            LocalSymmetricKeyService::new(CHAIN_ID, 1, vec![version(1, 0x10, 1_000)]).unwrap();
        let issued = service
            .issue_with(recipient, memo, 1, B256::ZERO, 999, || [9; 32])
            .unwrap();
        assert_eq!(issued.expires_at, 1_000);

        for now in [1_000, 1_001] {
            assert_eq!(
                service.issue_with(recipient, memo, 1, B256::ZERO, now, || [9; 32]),
                Err(IssueDepositCodesError::IssuanceKeyExpired {
                    version: 1,
                    expires_at: 1_000
                })
            );
        }
        assert_eq!(
            service.issue(recipient, memo, 1, B256::ZERO),
            Err(IssueDepositCodesError::IssuanceKeyExpired {
                version: 1,
                expires_at: 1_000
            }),
            "issue uses the wall clock"
        );

        // A code issued before expiry still opens with the retained version.
        let opening = service.open(&payload(&issued.codes[0]));
        assert!(opening.opened);
        assert_eq!(opening.keyVersion, 1);
        assert_eq!((opening.recipient, opening.memo), (recipient, memo));

        // Rotating to an unexpired version resumes issuance; the expired one still opens.
        let rotated = LocalSymmetricKeyService::new(
            CHAIN_ID,
            2,
            vec![version(1, 0x10, 1_000), version(2, 0x20, u64::MAX)],
        )
        .unwrap();
        assert_eq!(
            rotated
                .issue(recipient, memo, 1, B256::ZERO)
                .unwrap()
                .key_version,
            2
        );
        assert_eq!(rotated.open(&payload(&issued.codes[0])).keyVersion, 1);
    }

    #[test]
    fn rejects_bad_key_rings() {
        let new = |issuance, versions| {
            LocalSymmetricKeyService::new(CHAIN_ID, issuance, versions).map(|_| ())
        };
        assert_eq!(new(1, vec![]), Err(SymmetricKeyRingError::Empty));
        assert_eq!(
            new(1, vec![version(1, 1, 0), version(1, 3, 0)]),
            Err(SymmetricKeyRingError::DuplicateVersion(1))
        );
        assert_eq!(
            new(0, vec![version(0, 1, 0)]),
            Err(SymmetricKeyRingError::ZeroVersion)
        );
        let mut reused = version(1, 1, 0);
        reused.key.blind_key = reused.key.aes_key;
        assert_eq!(new(1, vec![reused]), Err(SymmetricKeyRingError::WeakKey(1)));
        assert_eq!(
            new(1, vec![version(1, 0, 0)]),
            Err(SymmetricKeyRingError::WeakKey(1))
        );
        assert_eq!(
            new(2, vec![version(1, 1, 0)]),
            Err(SymmetricKeyRingError::MissingIssuanceVersion(2))
        );
    }

    #[test]
    fn parses_key_files() {
        let json = format!(
            r#"{{"issuanceVersion":2,"keys":[
                {{"version":1,"depositKey":"0x{a}","blindingKey":"0x{b}","expiresAt":10}},
                {{"version":2,"depositKey":"0x{c}","blindingKey":"0x{d}","expiresAt":20}}]}}"#,
            a = "11".repeat(32),
            b = "12".repeat(32),
            c = "21".repeat(32),
            d = "22".repeat(32),
        );
        let service = LocalSymmetricKeyService::from_json(&json, CHAIN_ID).unwrap();
        assert_eq!(service.issuance_version(), 2);
        assert_eq!(
            service
                .versions
                .iter()
                .map(|v| v.key.version)
                .collect::<Vec<_>>(),
            [2, 1],
            "held newest first"
        );
        assert_eq!(service.versions[1].key.aes_key, [0x11; 32]);
        assert_eq!(service.versions[1].key.blind_key, [0x12; 32]);

        assert!(LocalSymmetricKeyService::from_json(r#"{"issuanceVersion":1,"keys":[{"version":1,"depositKey":"0x11","blindingKey":"0x12","expiresAt":0}]}"#, CHAIN_ID).is_err());
    }

    #[test]
    fn malformed_key_file_errors_omit_values() {
        let secret = format!("0x{}", "ab".repeat(32));
        let valid = format!(
            r#"{{"issuanceVersion":1,"keys":[{{"version":1,"depositKey":"{secret}","blindingKey":"{secret}","expiresAt":0}}]}}"#
        );
        for field in ["version", "expiresAt"] {
            let json = valid
                .replace(
                    &format!(r#""{field}":1"#),
                    &format!(r#""{field}":"{secret}""#),
                )
                .replace(
                    &format!(r#""{field}":0"#),
                    &format!(r#""{field}":"{secret}""#),
                );
            assert_ne!(json, valid);
            let err = LocalSymmetricKeyService::from_json(&json, CHAIN_ID)
                .expect_err("mistyped field is rejected");
            assert!(
                !format!("{err:?}").contains(&secret[2..]),
                "{field}: {err:?}"
            );
        }
    }

    #[test]
    fn prepared_block_opens_admits_and_withholds_symmetric_deposits() {
        use alloy_sol_types::SolValue;

        let service =
            LocalSymmetricKeyService::new(CHAIN_ID, 1, vec![version(1, 0x10, u64::MAX)]).unwrap();
        let admitted = address!("0x1111111111111111111111111111111111111111");
        let barred = address!("0x2222222222222222222222222222222222222222");
        let memo = B256::repeat_byte(0x33);
        let queued = |sender: Address, payload: SymmetricPayload| crate::abi::QueuedDeposit {
            depositType: crate::abi::DepositType::SymmetricDeposit,
            depositData: crate::abi::SymmetricDeposit {
                token: Address::ZERO,
                sender,
                amount: 1,
                tempoRefundRecipient: sender,
                payload,
            }
            .abi_encode()
            .into(),
            rejected: false,
        };
        let code =
            |recipient| payload(&service.issue(recipient, memo, 1, B256::ZERO).unwrap().codes[0]);
        let garbage = SymmetricPayload {
            c0: B256::repeat_byte(1),
            c1: B256::repeat_byte(2),
            tag: B256::repeat_byte(3),
        };
        let mut prepared = crate::PreparedL1Block {
            header: Default::default(),
            queued_deposits: vec![
                queued(admitted, code(admitted)),
                queued(admitted, code(barred)),
                queued(admitted, garbage),
            ],
            decryptions: vec![],
            recipients: vec![],
            symmetric_openings: vec![SymmetricOpening::default(); 3],
            enabled_tokens: vec![],
            follows_checkpoint_blocks: false,
        };

        let counts = prepared
            .open_symmetric_deposits(&service, |sender, recipient| {
                sender == admitted && recipient == admitted
            })
            .unwrap();

        assert_eq!(
            counts,
            SymmetricOpeningCounts {
                opened: 1,
                unopened: 1,
                withheld: 1
            }
        );
        let openings = &prepared.symmetric_openings;
        assert!(openings[0].opened);
        assert_eq!((openings[0].recipient, openings[0].memo), (admitted, memo));
        assert_eq!(openings[1], SymmetricOpening::default(), "withheld");
        assert_eq!(openings[2], SymmetricOpening::default(), "unopened");
    }
}
