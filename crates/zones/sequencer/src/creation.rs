//! Tempo headers and portal proofs around the block that created a Zone (TIP-1210).

use std::{collections::BTreeMap, path::Path, time::Duration};

use alloy_consensus::{BlockHeader as _, Sealable as _};
use alloy_eips::BlockNumberOrTag;
use alloy_primitives::{Address, B256, Bytes, keccak256};
use alloy_provider::Provider;
use eyre::{Context as _, OptionExt as _, ensure};
use serde::{Deserialize, Serialize};
use tempo_alloy::TempoNetwork;
use tempo_chainspec::spec::TempoHardforks as _;
use tempo_precompiles::zone_factory::{ZonePortalStorage, portal_address};
use tempo_primitives::TempoHeader;
use zone_chainspec::ZoneChainSpec;
use zone_evm::genesis::GenesisProfile;
use zone_spf::{TempoStateWitness, prove_portal_creation};

/// Name of the [`ZoneCreationProofs`] file kept next to a Zone's `genesis.json`.
pub const ZONE_CREATION_PROOFS_FILE_NAME: &str = "zone-creation-proofs.json";

/// How often [`wait_until_finalized`] polls the finalized Tempo head.
const FINALITY_POLL_INTERVAL: Duration = Duration::from_millis(500);

/// Tempo headers `B - 1` and `B`, where `B` is the block whose `createZone` initialized a Zone's
/// portal, with the proof nodes of the portal's `initialized` slot at both blocks and of its
/// `enabled_tokens[0]` at `B`.
///
/// These are the inputs of the Zone's canonical genesis. Operators keep them next to
/// `genesis.json` until batch 1 settles, because Tempo RPCs stop serving the proofs.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ZoneCreationProofs {
    /// Header `B - 1`, the Tempo checkpoint committed in Zone block 0 (`H_init`).
    pub initial_tempo_header: TempoHeader,
    /// Header `B`, which created the portal.
    pub creation_tempo_header: TempoHeader,
    /// Deduplicated account and storage proof nodes rooted at both headers' state roots.
    pub node_pool: Vec<Bytes>,
}

impl ZoneCreationProofs {
    /// Fetches the headers and portal proofs of Zone `zone_id` from a Tempo RPC, where
    /// `initial_tempo_block_number` is `B - 1`.
    ///
    /// Fails if `B` is not finalized, if the RPC returns headers that don't hash to its block
    /// hashes or don't chain, or if it no longer serves proofs at either block. The proofs
    /// themselves are checked by [`Self::verify`].
    pub async fn fetch(
        provider: &impl Provider<TempoNetwork>,
        zone_id: u32,
        initial_tempo_block_number: u64,
    ) -> eyre::Result<Self> {
        let creation_block_number = initial_tempo_block_number
            .checked_add(1)
            .ok_or_eyre("Tempo anchor block number overflows")?;

        let portal = portal_address(zone_id);
        let (initialized, initial_token) = portal_slots(portal);
        let mut node_pool = BTreeMap::new();
        let mut headers = Vec::with_capacity(2);
        for (number, slots) in [
            (initial_tempo_block_number, vec![initialized]),
            (creation_block_number, vec![initialized, initial_token]),
        ] {
            let response = provider
                .get_header_by_number(number.into())
                .await
                .wrap_err_with(|| format!("fetch Tempo header {number}"))?
                .ok_or_eyre(format!("Tempo header {number} not found"))?;
            let hash = response.hash;
            let header = response.inner.inner;
            ensure!(
                header.number() == number && header.hash_slow() == hash,
                "Tempo RPC returned an inconsistent header for block {number}"
            );
            let proof = provider
                .get_proof(portal, slots)
                .number(number)
                .await
                .wrap_err_with(|| format!("fetch portal {portal} proof at Tempo block {number}"))?;
            for node in proof
                .account_proof
                .into_iter()
                .chain(proof.storage_proof.into_iter().flat_map(|slot| slot.proof))
            {
                node_pool.entry(keccak256(&node)).or_insert(node);
            }
            headers.push(header);
        }
        let [initial_tempo_header, creation_tempo_header] =
            <[TempoHeader; 2]>::try_from(headers).expect("one header per fetched block");
        ensure!(
            creation_tempo_header.parent_hash() == initial_tempo_header.hash_slow(),
            "Tempo block {creation_block_number} is not the child of block {initial_tempo_block_number}"
        );
        let creation_proofs = Self {
            initial_tempo_header,
            creation_tempo_header,
            node_pool: node_pool.into_values().collect(),
        };
        creation_proofs.ensure_finalized(provider).await?;
        Ok(creation_proofs)
    }

    /// Checks against a Tempo RPC that the creation header `B` is finalized and canonical. The
    /// initial header is then canonical too, if [`Self::verify`] accepts these proofs.
    pub async fn ensure_finalized(
        &self,
        provider: &impl Provider<TempoNetwork>,
    ) -> eyre::Result<()> {
        let number = self.creation_tempo_header.number();
        let finalized = provider
            .get_header_by_number(BlockNumberOrTag::Finalized)
            .await
            .wrap_err("fetch finalized Tempo header")?
            .ok_or_eyre("Tempo RPC returned no finalized header")?
            .number();
        ensure!(
            number <= finalized,
            "Zone creation block {number} is not finalized (finalized: {finalized})"
        );
        let canonical_hash = provider
            .get_header_by_number(number.into())
            .await
            .wrap_err_with(|| format!("fetch Tempo header {number}"))?
            .ok_or_eyre(format!("Tempo header {number} not found"))?
            .hash;
        ensure!(
            canonical_hash == self.creation_tempo_header.hash_slow(),
            "Zone creation header {number} is not the canonical Tempo block {canonical_hash}"
        );
        Ok(())
    }

    /// Adds these proof nodes to `tempo_state_witness`, the Tempo state witness of a batch
    /// starting at Zone block 1, for the SPF genesis check. The node pool stays deduplicated and
    /// ordered by node hash.
    ///
    /// Fails if the witness's genesis checkpoint is not the initial header `B - 1`.
    pub fn extend_witness(&self, tempo_state_witness: &mut TempoStateWitness) -> eyre::Result<()> {
        ensure!(
            keccak256(&tempo_state_witness.initial_tempo_header_rlp)
                == self.initial_tempo_header.hash_slow(),
            "Zone creation proofs start at Tempo block {}, not at the witness's genesis checkpoint",
            self.initial_tempo_header.number()
        );
        tempo_state_witness.node_pool = std::mem::take(&mut tempo_state_witness.node_pool)
            .into_iter()
            .chain(self.node_pool.iter().cloned())
            .map(|node| (keccak256(&node), node))
            .collect::<BTreeMap<_, _>>()
            .into_values()
            .collect();
        Ok(())
    }

    /// Reads a file written by [`Self::save`].
    pub fn load(path: &Path) -> eyre::Result<Self> {
        let json = std::fs::read(path)
            .wrap_err_with(|| format!("read Zone creation proofs {}", path.display()))?;
        serde_json::from_slice(&json)
            .wrap_err_with(|| format!("parse Zone creation proofs {}", path.display()))
    }

    /// Writes these proofs to `path` as JSON, replacing any existing file.
    pub fn save(&self, path: &Path) -> eyre::Result<()> {
        let mut json =
            serde_json::to_string_pretty(self).wrap_err("encode Zone creation proofs")?;
        json.push('\n');
        std::fs::write(path, json)
            .wrap_err_with(|| format!("write Zone creation proofs {}", path.display()))
    }

    /// Verifies that the portal of Zone `zone_id` is uninitialized at `B - 1` and initialized at
    /// its child `B`, and returns its `enabled_tokens[0]` at `B`, the Zone's initial token.
    pub fn verify(&self, zone_id: u32) -> Result<Address, CreationProofError> {
        if self.creation_tempo_header.parent_hash() != self.initial_tempo_header.hash_slow()
            || Some(self.creation_tempo_header.number())
                != self.initial_tempo_header.number().checked_add(1)
        {
            return Err(CreationProofError::NotChild);
        }

        Ok(prove_portal_creation(
            portal_address(zone_id),
            TempoStateWitness {
                initial_tempo_header_rlp: alloy_rlp::encode(&self.initial_tempo_header).into(),
                node_pool: self.node_pool.clone(),
            },
            &alloy_rlp::encode(&self.creation_tempo_header).into(),
        )?)
    }

    /// Checks that `genesis_header` is the canonical genesis of Zone `zone_id`, whose Tempo fork
    /// schedule is `chain_spec`. Zones created before T16 keep their genesis and always pass,
    /// without verifying the proofs.
    pub fn ensure_canonical_genesis(
        &self,
        zone_id: u32,
        chain_spec: &ZoneChainSpec,
        genesis_header: &TempoHeader,
    ) -> Result<(), GenesisCheckError> {
        let creation_fork = chain_spec.tempo_hardfork_at(self.creation_tempo_header.timestamp());
        if !creation_fork.is_t16() {
            return Ok(());
        }
        let initial_token = self.verify(zone_id)?;
        let expected = GenesisProfile::allowed(creation_fork)
            .iter()
            .map(|profile| {
                profile
                    .canonical_genesis(&self.initial_tempo_header, initial_token)
                    .header
                    .hash_slow()
            })
            .collect::<Vec<_>>();
        let actual = genesis_header.hash_slow();
        if !expected.contains(&actual) {
            return Err(GenesisCheckError::NonCanonicalGenesis { expected, actual });
        }
        Ok(())
    }
}

/// Waits until Tempo block `block_number` is finalized, polling the finalized head of `provider`.
///
/// Fails if the block is not finalized within `timeout`, or if the provider fails.
pub async fn wait_until_finalized(
    provider: &impl Provider<TempoNetwork>,
    block_number: u64,
    timeout: Duration,
) -> eyre::Result<()> {
    tokio::time::timeout(timeout, async {
        loop {
            let finalized = provider
                .get_header_by_number(BlockNumberOrTag::Finalized)
                .await
                .wrap_err("fetch finalized Tempo header")?
                .ok_or_eyre("Tempo RPC returned no finalized header")?
                .number();
            if block_number <= finalized {
                return Ok(());
            }
            tokio::time::sleep(FINALITY_POLL_INTERVAL).await;
        }
    })
    .await
    .wrap_err_with(|| format!("Tempo block {block_number} was not finalized within {timeout:?}"))?
}

/// Why [`ZoneCreationProofs`] don't prove a Zone's creation.
#[derive(Debug, thiserror::Error)]
pub enum CreationProofError {
    /// The creation header is not the child of the initial header.
    #[error("Tempo creation header is not the child of the initial header")]
    NotChild,
    /// The proofs don't show the portal created in the creation header, as the SPF checks it.
    #[error(transparent)]
    Unproven(#[from] zone_spf::Error),
}

/// Why a Zone's local genesis fails the sequencer genesis check.
#[derive(Debug, thiserror::Error)]
pub enum GenesisCheckError {
    /// The saved or fetched creation proofs don't prove the Zone's creation.
    #[error(transparent)]
    CreationProofs(#[from] CreationProofError),
    /// The local genesis is not the canonical genesis of any allowed profile.
    #[error("local Zone genesis {actual} is not canonical; expected {expected:?}")]
    NonCanonicalGenesis {
        /// Canonical genesis hashes of the profiles allowed for the creation fork.
        expected: Vec<B256>,
        /// Hash of the local genesis header.
        actual: B256,
    },
}

/// Returns the storage keys of `portal`'s `initialized` slot and of `enabled_tokens[0]`.
pub(crate) fn portal_slots(portal: Address) -> (B256, B256) {
    let portal = ZonePortalStorage::new(portal);
    (
        portal.initialized.slot().into(),
        portal.enabled_tokens[0].slot().into(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_utils::{
        CREATION_TIMESTAMP, INITIAL_TOKEN, ZONE_ID, chain_spec, creation_proofs, header_response,
        initialized_word, valid_creation_proofs,
    };
    use alloy_primitives::U256;
    use alloy_provider::ProviderBuilder;
    use alloy_rpc_types_eth::EIP1186AccountProofResponse;
    use alloy_transport::mock::Asserter;

    fn provider(asserter: &Asserter) -> impl Provider<TempoNetwork> {
        ProviderBuilder::new_with_network::<TempoNetwork>().connect_mocked_client(asserter.clone())
    }

    /// Returns a header with the number of `header` but another hash.
    fn sibling(header: &TempoHeader) -> TempoHeader {
        let mut sibling = header.clone();
        sibling.inner.extra_data = Bytes::from_static(b"sibling");
        sibling
    }

    #[tokio::test]
    async fn ensure_finalized_rejects_an_unfinalized_creation_block() {
        let proofs = valid_creation_proofs();
        let asserter = Asserter::new();
        asserter.push_success(&Some(header_response(&proofs.initial_tempo_header)));
        let error = proofs
            .ensure_finalized(&provider(&asserter))
            .await
            .unwrap_err();
        assert_eq!(
            error.to_string(),
            "Zone creation block 11 is not finalized (finalized: 10)"
        );
        assert!(asserter.read_q().is_empty());
    }

    #[tokio::test]
    async fn ensure_finalized_rejects_a_non_canonical_creation_header() {
        let proofs = valid_creation_proofs();
        let canonical = sibling(&proofs.creation_tempo_header);
        let asserter = Asserter::new();
        asserter.push_success(&Some(header_response(&proofs.creation_tempo_header)));
        asserter.push_success(&Some(header_response(&canonical)));
        let error = proofs
            .ensure_finalized(&provider(&asserter))
            .await
            .unwrap_err();
        assert_eq!(
            error.to_string(),
            format!(
                "Zone creation header 11 is not the canonical Tempo block {}",
                canonical.hash_slow()
            )
        );
        assert!(asserter.read_q().is_empty());
    }

    #[tokio::test(start_paused = true)]
    async fn wait_until_finalized_polls_until_the_block_is_finalized() {
        let proofs = valid_creation_proofs();
        let asserter = Asserter::new();
        asserter.push_success(&Some(header_response(&proofs.initial_tempo_header)));
        asserter.push_success(&Some(header_response(&proofs.creation_tempo_header)));
        wait_until_finalized(&provider(&asserter), 11, Duration::from_secs(60))
            .await
            .unwrap();
        assert!(asserter.read_q().is_empty());
    }

    #[tokio::test(start_paused = true)]
    async fn wait_until_finalized_times_out() {
        let proofs = valid_creation_proofs();
        let asserter = Asserter::new();
        // Polled at 0ms and 500ms; the 750ms timeout ends the next sleep.
        for _ in 0..2 {
            asserter.push_success(&Some(header_response(&proofs.initial_tempo_header)));
        }
        let error = wait_until_finalized(&provider(&asserter), 11, Duration::from_millis(750))
            .await
            .unwrap_err();
        assert_eq!(
            error.to_string(),
            "Tempo block 11 was not finalized within 750ms"
        );
        assert!(asserter.read_q().is_empty());
    }

    #[test]
    fn extend_witness_merges_deduplicated_nodes_in_hash_order() {
        let proofs = valid_creation_proofs();
        let block_node = Bytes::from_static(&[0xc1, 0x80]);
        let mut tempo_state_witness = TempoStateWitness {
            initial_tempo_header_rlp: alloy_rlp::encode(&proofs.initial_tempo_header).into(),
            node_pool: vec![block_node.clone(), proofs.node_pool[0].clone()],
        };
        proofs.extend_witness(&mut tempo_state_witness).unwrap();
        let expected = proofs
            .node_pool
            .iter()
            .chain([&block_node])
            .map(|node| (keccak256(node), node.clone()))
            .collect::<BTreeMap<_, _>>();
        assert_eq!(
            tempo_state_witness.node_pool,
            expected.into_values().collect::<Vec<_>>()
        );

        let mut other_checkpoint = TempoStateWitness {
            initial_tempo_header_rlp: alloy_rlp::encode(&proofs.creation_tempo_header).into(),
            node_pool: Vec::new(),
        };
        let error = proofs.extend_witness(&mut other_checkpoint).unwrap_err();
        assert_eq!(
            error.to_string(),
            "Zone creation proofs start at Tempo block 10, not at the witness's genesis checkpoint"
        );
        assert!(other_checkpoint.node_pool.is_empty());
    }

    #[tokio::test]
    async fn fetch_rejects_a_header_that_does_not_hash_to_its_block_hash() {
        let proofs = valid_creation_proofs();
        let mut response = header_response(&proofs.initial_tempo_header);
        response.hash = B256::repeat_byte(1);
        let asserter = Asserter::new();
        asserter.push_success(&Some(response));
        let error = ZoneCreationProofs::fetch(&provider(&asserter), ZONE_ID, 10)
            .await
            .unwrap_err();
        assert_eq!(
            error.to_string(),
            "Tempo RPC returned an inconsistent header for block 10"
        );
        assert!(asserter.read_q().is_empty());
    }

    #[tokio::test]
    async fn fetch_rejects_a_creation_header_that_is_not_the_child() {
        let proofs = valid_creation_proofs();
        let mut creation = proofs.creation_tempo_header.clone();
        creation.inner.parent_hash = B256::repeat_byte(1);
        let asserter = Asserter::new();
        asserter.push_success(&Some(header_response(&proofs.initial_tempo_header)));
        asserter.push_success(&EIP1186AccountProofResponse::default());
        asserter.push_success(&Some(header_response(&creation)));
        asserter.push_success(&EIP1186AccountProofResponse::default());
        let error = ZoneCreationProofs::fetch(&provider(&asserter), ZONE_ID, 10)
            .await
            .unwrap_err();
        assert_eq!(
            error.to_string(),
            "Tempo block 11 is not the child of block 10"
        );
        assert!(asserter.read_q().is_empty());
    }

    #[test]
    fn verify_returns_the_initial_token() {
        assert_eq!(
            valid_creation_proofs().verify(ZONE_ID).unwrap(),
            INITIAL_TOKEN
        );
    }

    #[test]
    fn verify_rejects_a_creation_header_that_is_not_the_child() {
        let mut proofs = valid_creation_proofs();
        proofs.creation_tempo_header.inner.number = 12;
        assert!(matches!(
            proofs.verify(ZONE_ID),
            Err(CreationProofError::NotChild)
        ));

        let mut proofs = valid_creation_proofs();
        proofs.creation_tempo_header.inner.parent_hash = B256::repeat_byte(1);
        assert!(matches!(
            proofs.verify(ZONE_ID),
            Err(CreationProofError::NotChild)
        ));
    }

    #[test]
    fn verify_rejects_a_portal_initialized_before_or_uninitialized_after() {
        for proofs in [
            creation_proofs(Some(initialized_word()), initialized_word()),
            // A nonzero word without the flag at its offset is still uninitialized.
            creation_proofs(None, U256::from(ZONE_ID)),
        ] {
            assert!(matches!(
                proofs.verify(ZONE_ID),
                Err(CreationProofError::Unproven(
                    zone_spf::Error::InvalidPortalCreationTransition
                ))
            ));
        }
        // The portal's packed neighbours don't count as initialization at `B - 1`.
        assert_eq!(
            creation_proofs(Some(U256::from(ZONE_ID)), initialized_word())
                .verify(ZONE_ID)
                .unwrap(),
            INITIAL_TOKEN
        );
    }

    #[test]
    fn verify_rejects_missing_proof_nodes() {
        let mut proofs = valid_creation_proofs();
        proofs.node_pool.clear();
        assert!(matches!(
            proofs.verify(ZONE_ID),
            Err(CreationProofError::Unproven(
                zone_spf::Error::MissingTempoStorage { .. }
            ))
        ));
        // Another Zone's portal is absent from these proofs.
        assert!(matches!(
            valid_creation_proofs().verify(ZONE_ID + 1),
            Err(CreationProofError::Unproven(
                zone_spf::Error::InvalidPortalCreationTransition
            ))
        ));
    }

    #[test]
    fn genesis_check_accepts_only_the_canonical_genesis_from_t16() {
        let proofs = valid_creation_proofs();
        let canonical = GenesisProfile::T16
            .canonical_genesis(&proofs.initial_tempo_header, INITIAL_TOKEN)
            .header;
        let t16 = chain_spec(CREATION_TIMESTAMP);
        proofs
            .ensure_canonical_genesis(ZONE_ID, &t16, &canonical)
            .unwrap();

        let mut forged = canonical.clone();
        forged.inner.gas_limit += 1;
        match proofs.ensure_canonical_genesis(ZONE_ID, &t16, &forged) {
            Err(GenesisCheckError::NonCanonicalGenesis { expected, actual }) => {
                assert_eq!(expected, vec![canonical.hash_slow()]);
                assert_eq!(actual, forged.hash_slow());
            }
            result => panic!("expected NonCanonicalGenesis, got {result:?}"),
        }

        // A Zone created before T16 keeps its genesis.
        proofs
            .ensure_canonical_genesis(ZONE_ID, &chain_spec(CREATION_TIMESTAMP + 1), &forged)
            .unwrap();
    }

    #[test]
    fn genesis_check_requires_valid_creation_proofs_only_from_t16() {
        let proofs = creation_proofs(None, U256::ZERO);
        let canonical = GenesisProfile::T16
            .canonical_genesis(&proofs.initial_tempo_header, INITIAL_TOKEN)
            .header;
        assert!(matches!(
            proofs.ensure_canonical_genesis(ZONE_ID, &chain_spec(0), &canonical),
            Err(GenesisCheckError::CreationProofs(
                CreationProofError::Unproven(zone_spf::Error::InvalidPortalCreationTransition)
            ))
        ));

        // A Zone created before T16 passes without its proofs being verified.
        proofs
            .ensure_canonical_genesis(ZONE_ID, &chain_spec(CREATION_TIMESTAMP + 1), &canonical)
            .unwrap();
    }

    #[test]
    fn saved_proofs_round_trip_strictly() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join(ZONE_CREATION_PROOFS_FILE_NAME);
        let proofs = valid_creation_proofs();
        proofs.save(&path).unwrap();
        assert_eq!(ZoneCreationProofs::load(&path).unwrap(), proofs);

        let mut json = serde_json::to_value(&proofs).unwrap();
        json["extra"] = serde_json::json!(1);
        std::fs::write(&path, json.to_string()).unwrap();
        assert!(ZoneCreationProofs::load(&path).is_err());
    }
}
