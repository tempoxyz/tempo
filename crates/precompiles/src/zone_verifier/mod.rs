//! TIP-1098 native Nitro-backed Zone verifier.

mod attestation;
pub mod dispatch;

use alloy::{
    primitives::{Address, B256, Bytes, U256, hex, keccak256},
    sol_types::{SolStruct, SolValue},
};
use tempo_chainspec::hardfork::TempoHardfork;
pub use tempo_chainspec::zone_verifier::{APPROVED_PCRS, ImageDigest, PcrPolicy, Pcrs};
use tempo_confidential_space_attestation::CONFIDENTIAL_SPACE_ROOT_DER;
pub use tempo_contracts::precompiles::IZoneVerifier;
use tempo_contracts::precompiles::{
    NITRO_CONFIDENTIAL_SPACE_VERIFIER_CONFIG_V1 as MODE_NITRO_CONFIDENTIAL_SPACE_V1,
    NITRO_VERIFIER_CONFIG_V1 as MODE_NITRO_V1, NO_PROOF_FALLBACK_VERIFIER as MODE_NO_PROOF,
    NitroBatchAttestation, ZONE_VERIFIER_ADDRESS,
};
use tempo_nitro_attestation::AWS_NITRO_ROOT_DER;
use tempo_precompiles_macros::contract;

use self::attestation::{verify_attestation_with_root, verify_confidential_space_with_root};
use crate::{error::Result, zone_factory::portal_address};

const MAX_FUTURE_SKEW_MILLIS: u64 = 300_000;

/// First hardfork accepting [`MODE_NITRO_CONFIDENTIAL_SPACE_V1`]. Unscheduled: no hardfork
/// enables it yet.
const CONFIDENTIAL_SPACE_FORK: Option<TempoHardfork> = None;

/// Whether [`MODE_NITRO_CONFIDENTIAL_SPACE_V1`] is accepted at `spec` when it activates at `fork`.
fn confidential_space_active(spec: TempoHardfork, fork: Option<TempoHardfork>) -> bool {
    fork.is_some_and(|fork| spec >= fork)
}

/// Roots and measurements a proof is checked against.
struct Policy<'a> {
    nitro_root: &'a [u8],
    pcrs: Option<Pcrs>,
    confidential_space_root: &'a [u8],
    confidential_space_image: Option<ImageDigest>,
    /// First hardfork accepting [`MODE_NITRO_CONFIDENTIAL_SPACE_V1`].
    confidential_space_fork: Option<TempoHardfork>,
}

#[contract(addr = ZONE_VERIFIER_ADDRESS)]
pub struct ZoneVerifier {}

impl ZoneVerifier {
    /// Verifies against the chain's PCRs and Confidential Space image.
    pub fn verify(&self, portal: Address, call: IZoneVerifier::verifyCall) -> Result<bool> {
        let spec = self.storage.spec();
        let policy = self.storage.zone_verifier_pcrs();
        self.verify_with_policy(
            portal,
            call,
            Policy {
                nitro_root: AWS_NITRO_ROOT_DER,
                pcrs: policy.at(spec),
                confidential_space_root: CONFIDENTIAL_SPACE_ROOT_DER,
                confidential_space_image: policy.confidential_space_at(spec),
                confidential_space_fork: CONFIDENTIAL_SPACE_FORK,
            },
        )
    }

    fn verify_with_policy(
        &self,
        portal: Address,
        call: IZoneVerifier::verifyCall,
        policy: Policy<'_>,
    ) -> Result<bool> {
        // The zone ID binds the portal domain only when the caller is its canonical portal.
        if portal != portal_address(call.zoneId) {
            return Ok(false);
        }

        let (nitro_document, confidential_space) = match call.verifierConfig.as_ref() {
            MODE_NITRO_V1 if !call.proof.is_empty() => (call.proof.clone(), None),
            MODE_NITRO_CONFIDENTIAL_SPACE_V1
                if confidential_space_active(
                    self.storage.spec(),
                    policy.confidential_space_fork,
                ) && !call.proof.is_empty() =>
            {
                // Check policy before charging gas, so chains without an approved image keep
                // the pre-fork cost of an unknown mode.
                let Some(image) = policy.confidential_space_image else {
                    return Ok(false);
                };
                let Some((nitro, token)) = decode_dual_proof(&call.proof) else {
                    return Ok(false);
                };
                (nitro, Some((token, image)))
            }
            // Allow temporary rollout fallback. A later hardfork will remove `NoProof` mode.
            mode => return Ok(matches!(mode, MODE_NO_PROOF) && call.proof.is_empty()),
        };

        let block_timestamp = self.storage.timestamp().saturating_to::<u64>();
        let Some(attestation) =
            verify_attestation_with_root(&nitro_document, block_timestamp, policy.nitro_root)?
        else {
            return Ok(false);
        };

        let Some(approved_pcrs) = policy.pcrs else {
            return Ok(false);
        };
        if !approved_pcrs.iter().enumerate().all(|(index, expected)| {
            attestation
                .pcrs
                .iter()
                .find(|pcr| usize::from(pcr.index) == index)
                .is_some_and(|pcr| pcr.value.as_slice() == expected)
        }) {
            return Ok(false);
        }

        let max_timestamp = block_timestamp
            .saturating_mul(1_000)
            .saturating_add(MAX_FUTURE_SKEW_MILLIS);
        if attestation.timestamp > max_timestamp || attestation.user_data.len() != 32 {
            return Ok(false);
        }

        let commitment = batch_commitment(self.storage.chain_id(), &call);
        if attestation.user_data.as_slice() != commitment.as_slice() {
            return Ok(false);
        }

        // The second attestation must come from the approved Confidential Space image and bind the
        // same batch commitment, as its only `eat_nonce`.
        let Some((token, image)) = confidential_space else {
            return Ok(true);
        };
        let Some(attestation) = verify_confidential_space_with_root(
            &token,
            block_timestamp,
            policy.confidential_space_root,
        )?
        else {
            return Ok(false);
        };
        let image_matches = attestation
            .image_digest
            .strip_prefix("sha256:")
            .and_then(|digest| hex::decode_to_array::<_, 32>(digest).ok())
            .is_some_and(|digest| digest == image);
        Ok(image_matches
            && matches!(attestation.nonces.as_slice(), [nonce] if *nonce == hex::encode(commitment)))
    }
}

/// Decodes `abi.encode(bytes nitroDocument, bytes confidentialSpaceToken)`, accepting only its
/// canonical encoding.
fn decode_dual_proof(proof: &[u8]) -> Option<(Bytes, Bytes)> {
    let decoded = <(Bytes, Bytes)>::abi_decode_params(proof).ok()?;
    (decoded.abi_encode_params() == proof).then_some(decoded)
}

fn batch_commitment(chain_id: u64, call: &IZoneVerifier::verifyCall) -> B256 {
    NitroBatchAttestation {
        parentChainId: U256::from(chain_id),
        verifier: ZONE_VERIFIER_ADDRESS,
        zoneId: call.zoneId,
        tempoBlockNumber: call.tempoBlockNumber,
        anchorBlockNumber: call.anchorBlockNumber,
        anchorBlockHash: call.anchorBlockHash,
        expectedWithdrawalBatchIndex: call.expectedWithdrawalBatchIndex,
        nextZoneHeight: call.nextZoneHeight,
        prevBlockHash: call.blockTransition.prevBlockHash,
        nextBlockHash: call.blockTransition.nextBlockHash,
        prevProcessedHash: call.depositQueueTransition.prevProcessedHash,
        nextProcessedHash: call.depositQueueTransition.nextProcessedHash,
        prevDepositNumber: call.depositQueueTransition.prevDepositNumber,
        nextDepositNumber: call.depositQueueTransition.nextDepositNumber,
        prevProcessedTokenCount: call.tokenEnablementTransition.prevProcessedTokenCount,
        nextProcessedTokenCount: call.tokenEnablementTransition.nextProcessedTokenCount,
        withdrawalQueueHash: call.withdrawalQueueHash,
        verifierConfigHash: keccak256(&call.verifierConfig),
    }
    .eip712_hash_struct()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        storage::{StorageCtx, hashmap::HashMapStorageProvider},
        test_util::with_storage,
    };
    use alloy::{
        primitives::{Bytes, b256},
        sol_types::SolCall,
    };
    use tempo_chainspec::hardfork::TempoHardfork;
    use tempo_contracts::zones::{
        BlockTransition, DepositQueueTransition, TokenEnablementTransition,
    };
    use test_case::test_case;

    const BLOCK_TIMESTAMP: u64 = attestation::tests::BLOCK_TIMESTAMP;
    const IMAGE: ImageDigest = [0xab; 32];
    /// Activation fork the dual-mode tests assume; production leaves it unscheduled.
    const TEST_FORK: TempoHardfork = TempoHardfork::T15;

    fn nitro_policy(root: &[u8], pcrs: Option<Pcrs>) -> Policy<'_> {
        Policy {
            nitro_root: root,
            pcrs,
            confidential_space_root: CONFIDENTIAL_SPACE_ROOT_DER,
            confidential_space_image: None,
            confidential_space_fork: Some(TEST_FORK),
        }
    }

    /// A dual-mode call with both attestations over its commitment.
    fn dual_call(
        token: impl FnOnce(&str) -> Vec<u8>,
    ) -> (IZoneVerifier::verifyCall, Vec<u8>, Pcrs, Vec<u8>) {
        let mut call = call();
        call.verifierConfig = Bytes::from_static(MODE_NITRO_CONFIDENTIAL_SPACE_V1);
        let commitment = batch_commitment(1, &call);
        let (nitro, root, pcrs) = attestation::tests::fixture(commitment.as_ref());
        let token = token(&hex::encode(commitment));
        call.proof = (Bytes::from(nitro.clone()), Bytes::from(token))
            .abi_encode_params()
            .into();
        (call, root, pcrs, nitro)
    }

    fn dual_policy(root: &[u8], pcrs: Pcrs) -> Policy<'_> {
        Policy {
            nitro_root: root,
            pcrs: Some(pcrs),
            confidential_space_root: attestation::tests::CONFIDENTIAL_SPACE_TEST_ROOT,
            confidential_space_image: Some(IMAGE),
            confidential_space_fork: Some(TEST_FORK),
        }
    }

    fn verify_at(
        hardfork: TempoHardfork,
        call: IZoneVerifier::verifyCall,
        policy: Policy<'_>,
    ) -> bool {
        let mut storage = HashMapStorageProvider::new_with_spec(1, hardfork);
        storage.set_timestamp(U256::from(BLOCK_TIMESTAMP));
        StorageCtx::enter(&mut storage, || {
            ZoneVerifier::new()
                .verify_with_policy(portal_address(call.zoneId), call, policy)
                .unwrap()
        })
    }

    fn token(nonce: &str) -> Vec<u8> {
        attestation::tests::confidential_space_token(serde_json::json!(nonce), &IMAGE)
    }

    #[test]
    fn dual_mode_requires_both_attestations_of_the_same_batch() {
        let (call, root, pcrs, nitro) = dual_call(token);
        assert!(verify_at(TEST_FORK, call.clone(), dual_policy(&root, pcrs)));

        // Not before its fork, and not without an approved image.
        let before = TempoHardfork::VARIANTS[TEST_FORK.variant_index() as usize - 1];
        assert!(!verify_at(before, call.clone(), dual_policy(&root, pcrs)));
        let mut no_image = dual_policy(&root, pcrs);
        no_image.confidential_space_image = None;
        assert!(!verify_at(TEST_FORK, call.clone(), no_image));

        // The Nitro document alone is not enough.
        let mut nitro_only = call.clone();
        nitro_only.proof = nitro.clone().into();
        assert!(!verify_at(TEST_FORK, nitro_only, dual_policy(&root, pcrs)));
        let mut empty_token = call.clone();
        empty_token.proof = (Bytes::from(nitro), Bytes::new())
            .abi_encode_params()
            .into();
        assert!(!verify_at(TEST_FORK, empty_token, dual_policy(&root, pcrs)));

        // A trailing byte makes the proof non-canonical.
        let mut padded = call.clone();
        let mut proof = padded.proof.to_vec();
        proof.push(0);
        padded.proof = proof.into();
        assert!(!verify_at(TEST_FORK, padded, dual_policy(&root, pcrs)));

        // Both attestations bind the batch and the verifier config.
        let mut altered = call.clone();
        altered.anchorBlockNumber += 1;
        assert!(!verify_at(TEST_FORK, altered, dual_policy(&root, pcrs)));
        let mut nitro_mode = call;
        nitro_mode.verifierConfig = Bytes::from_static(MODE_NITRO_V1);
        assert!(!verify_at(TEST_FORK, nitro_mode, dual_policy(&root, pcrs)));
    }

    #[test]
    fn dual_mode_rejects_wrong_token_binding_or_image() {
        type Token = Box<dyn FnOnce(&str) -> Vec<u8>>;
        let other_batch = hex::encode(B256::repeat_byte(7));
        let cases: [(&str, Token); 5] = [
            ("other nonce", Box::new(move |_| token(&other_batch))),
            (
                "uppercase nonce",
                Box::new(|nonce| token(&nonce.to_uppercase())),
            ),
            ("0x nonce", Box::new(|nonce| token(&format!("0x{nonce}")))),
            (
                "extra nonce",
                Box::new(|nonce| {
                    attestation::tests::confidential_space_token(
                        serde_json::json!([nonce, "extra"]),
                        &IMAGE,
                    )
                }),
            ),
            (
                "other image",
                Box::new(|nonce| {
                    attestation::tests::confidential_space_token(
                        serde_json::json!(nonce),
                        &[0xcd; 32],
                    )
                }),
            ),
        ];
        for (case, token) in cases {
            let (call, root, pcrs, _) = dual_call(token);
            assert!(
                !verify_at(TEST_FORK, call, dual_policy(&root, pcrs)),
                "accepted {case}"
            );
        }

        // Google's production root does not accept the test chain.
        let (call, root, pcrs, _) = dual_call(token);
        let mut production_root = dual_policy(&root, pcrs);
        production_root.confidential_space_root = CONFIDENTIAL_SPACE_ROOT_DER;
        assert!(!verify_at(TEST_FORK, call, production_root));
    }

    #[test]
    fn dual_mode_is_unscheduled() {
        assert_eq!(CONFIDENTIAL_SPACE_FORK, None);
        let (call, root, pcrs, _) = dual_call(token);
        let mut production_fork = dual_policy(&root, pcrs);
        production_fork.confidential_space_fork = CONFIDENTIAL_SPACE_FORK;
        let latest = *TempoHardfork::VARIANTS.last().unwrap();
        assert!(!verify_at(latest, call, production_fork));
    }

    #[test]
    fn nitro_mode_is_unchanged_after_confidential_space_fork() {
        let mut call = call();
        let (proof, root, pcrs) = attestation::tests::fixture(batch_commitment(1, &call).as_ref());
        call.proof = proof.into();
        assert!(verify_at(TEST_FORK, call, nitro_policy(&root, Some(pcrs))));
    }

    fn call() -> IZoneVerifier::verifyCall {
        IZoneVerifier::verifyCall {
            zoneId: 12,
            tempoBlockNumber: 9,
            anchorBlockNumber: 10,
            anchorBlockHash: B256::with_last_byte(11),
            expectedWithdrawalBatchIndex: 13,
            nextZoneHeight: U256::from(14),
            blockTransition: BlockTransition {
                prevBlockHash: B256::with_last_byte(1),
                nextBlockHash: B256::with_last_byte(2),
            },
            depositQueueTransition: DepositQueueTransition {
                prevProcessedHash: B256::with_last_byte(3),
                nextProcessedHash: B256::with_last_byte(4),
                prevDepositNumber: 5,
                nextDepositNumber: 6,
            },
            tokenEnablementTransition: TokenEnablementTransition {
                prevProcessedTokenCount: 7,
                nextProcessedTokenCount: 8,
            },
            withdrawalQueueHash: B256::with_last_byte(9),
            verifierConfig: Bytes::from_static(MODE_NITRO_V1),
            proof: Bytes::new(),
        }
    }

    #[test]
    fn batch_commitment_type_hash_is_stable() {
        assert_eq!(
            IZoneVerifier::verifyCall::SELECTOR,
            [0xeb, 0xb2, 0xdd, 0xc9]
        );
        assert_eq!(
            keccak256(NitroBatchAttestation::eip712_encode_type().as_bytes()),
            b256!("b6f39555cba9bf38842c669ea0c90bca6aad793881d75a0034e33352fbecb25e")
        );
        assert_eq!(
            batch_commitment(42_431, &call()),
            b256!("1a703e80dd395e4720d1c88c877ed9f7d77c03052a985133b25cbf3e2b745b9d")
        );
    }

    #[test]
    fn batch_commitment_binds_all_fields() {
        let original = call();
        let expected = batch_commitment(1, &original);
        assert_ne!(batch_commitment(2, &original), expected);

        let mutations: [fn(&mut IZoneVerifier::verifyCall); 16] = [
            |call| call.zoneId += 1,
            |call| call.tempoBlockNumber += 1,
            |call| call.anchorBlockNumber += 1,
            |call| call.anchorBlockHash[0] ^= 1,
            |call| call.expectedWithdrawalBatchIndex += 1,
            |call| call.nextZoneHeight += U256::ONE,
            |call| call.blockTransition.prevBlockHash[0] ^= 1,
            |call| call.blockTransition.nextBlockHash[0] ^= 1,
            |call| call.depositQueueTransition.prevProcessedHash[0] ^= 1,
            |call| call.depositQueueTransition.nextProcessedHash[0] ^= 1,
            |call| call.depositQueueTransition.prevDepositNumber += 1,
            |call| call.depositQueueTransition.nextDepositNumber += 1,
            |call| call.tokenEnablementTransition.prevProcessedTokenCount += 1,
            |call| call.tokenEnablementTransition.nextProcessedTokenCount += 1,
            |call| call.withdrawalQueueHash[0] ^= 1,
            |call| call.verifierConfig = Bytes::from_static(&[2]),
        ];
        for (index, mutate) in mutations.iter().enumerate() {
            let mut changed = original.clone();
            mutate(&mut changed);
            assert_ne!(
                batch_commitment(1, &changed),
                expected,
                "field mutation {index} was not bound"
            );
        }
    }

    #[test]
    fn valid_attestation_binds_every_zone_input() {
        let mut call = call();
        let portal = portal_address(call.zoneId);
        let commitment = batch_commitment(1, &call);
        let (proof, root, pcrs) = attestation::tests::fixture(commitment.as_ref());
        call.proof = proof.into();

        let mut storage = HashMapStorageProvider::new_with_spec(1, TempoHardfork::T13);
        storage.set_timestamp(U256::from(BLOCK_TIMESTAMP));
        StorageCtx::enter(&mut storage, || {
            let verifier = ZoneVerifier::new();
            assert!(
                verifier
                    .verify_with_policy(portal, call.clone(), nitro_policy(&root, Some(pcrs)))
                    .unwrap()
            );

            for caller in [Address::repeat_byte(0x77), portal_address(call.zoneId + 1)] {
                assert!(
                    !verifier
                        .verify_with_policy(caller, call.clone(), nitro_policy(&root, Some(pcrs)))
                        .unwrap()
                );
            }

            let mut other_zone = call.clone();
            other_zone.zoneId += 1;
            assert!(
                !verifier
                    .verify_with_policy(
                        portal_address(other_zone.zoneId),
                        other_zone,
                        nitro_policy(&root, Some(pcrs)),
                    )
                    .unwrap()
            );

            let mut altered = call.clone();
            altered.anchorBlockNumber += 1;
            assert!(
                !verifier
                    .verify_with_policy(portal, altered, nitro_policy(&root, Some(pcrs)))
                    .unwrap()
            );
            // Reusing the same proof must not let a quorum store a height different
            // from the executed header, including values that alias after u64 truncation.
            for height in [
                call.nextZoneHeight + U256::ONE,
                call.nextZoneHeight + (U256::ONE << 64),
                U256::MAX,
            ] {
                let mut altered = call.clone();
                altered.nextZoneHeight = height;
                assert!(
                    !verifier
                        .verify_with_policy(portal, altered, nitro_policy(&root, Some(pcrs)))
                        .unwrap(),
                    "accepted a proof for a different Zone height: {height}"
                );
            }
            assert!(
                !verifier
                    .verify_with_policy(portal, call, nitro_policy(&root, None))
                    .unwrap()
            );
        });
    }

    #[test]
    fn no_proof_requires_canonical_portal_and_empty_proof() {
        with_storage(TempoHardfork::T13, || {
            let verifier = ZoneVerifier::new();
            let mut candidate = call();
            candidate.verifierConfig = Bytes::from_static(MODE_NO_PROOF);
            let portal = portal_address(candidate.zoneId);
            assert!(verifier.verify(portal, candidate.clone()).unwrap());
            assert!(!verifier.verify(Address::ZERO, candidate.clone()).unwrap());
            candidate.proof = Bytes::from_static(&[1]);
            assert!(!verifier.verify(portal, candidate.clone()).unwrap());
            candidate.proof = Bytes::new();
            for config in [&[][..], &[0], &[1, 2], &[3]] {
                candidate.verifierConfig = Bytes::copy_from_slice(config);
                assert!(!verifier.verify(portal, candidate.clone()).unwrap());
            }
        });
    }

    #[test_case(MAX_FUTURE_SKEW_MILLIS => true)]
    #[test_case(MAX_FUTURE_SKEW_MILLIS + 1 => false)]
    fn future_skew_boundary_is_inclusive(skew: u64) -> bool {
        let call = call();
        let portal = portal_address(call.zoneId);
        let commitment = batch_commitment(1, &call);
        let mut storage = HashMapStorageProvider::new_with_spec(1, TempoHardfork::T13);
        storage.set_timestamp(U256::from(BLOCK_TIMESTAMP));
        StorageCtx::enter(&mut storage, || {
            let (proof, root, pcrs) =
                attestation::tests::fixture_at(commitment.as_ref(), BLOCK_TIMESTAMP * 1_000 + skew);
            let mut candidate = call.clone();
            candidate.proof = proof.into();
            ZoneVerifier::new()
                .verify_with_policy(portal, candidate, nitro_policy(&root, Some(pcrs)))
                .unwrap()
        })
    }

    #[test]
    fn observer_policy_works_before_t13_without_changing_consensus() {
        let mut call = call();
        let portal = portal_address(call.zoneId);
        let (proof, root, pcrs) = attestation::tests::fixture(batch_commitment(1, &call).as_ref());
        call.proof = proof.into();
        let mut storage = HashMapStorageProvider::new_with_spec(1, TempoHardfork::T12);
        storage.set_timestamp(U256::from(BLOCK_TIMESTAMP));
        StorageCtx::enter(&mut storage, || {
            let verifier = ZoneVerifier::new();
            assert!(
                verifier
                    .verify_with_policy(portal, call.clone(), nitro_policy(&root, Some(pcrs)))
                    .unwrap()
            );
            assert!(
                !verifier
                    .verify_with_policy(
                        portal,
                        call.clone(),
                        nitro_policy(&root, APPROVED_PCRS.at(TempoHardfork::T12))
                    )
                    .unwrap()
            );
            assert!(!verifier.verify(portal, call).unwrap());
        });
    }

    #[test]
    fn compiled_pcrs_cover_t13() {
        assert!(APPROVED_PCRS.at(TempoHardfork::T13).is_some());
    }
}
