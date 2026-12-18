//! TIP-1098 native Nitro-backed Zone verifier.

mod attestation;
pub mod dispatch;

use alloy::{
    primitives::{Address, B256, U256, keccak256},
    sol_types::SolStruct,
};
pub use tempo_chainspec::zone_verifier::{APPROVED_PCRS, PcrPolicy, Pcrs};
pub use tempo_contracts::precompiles::IZoneVerifier;
use tempo_contracts::precompiles::{
    NITRO_VERIFIER_CONFIG_V1 as MODE_NITRO_V1, NO_PROOF_FALLBACK_VERIFIER as MODE_NO_PROOF,
    NitroBatchAttestation, NitroGenesisAttestation, ZONE_VERIFIER_ADDRESS,
};
use tempo_nitro_attestation::AWS_NITRO_ROOT_DER;
use tempo_precompiles_macros::contract;

use self::attestation::verify_attestation_with_root;
use crate::{error::Result, zone_factory::portal_address};

const MAX_FUTURE_SKEW_MILLIS: u64 = 300_000;

#[contract(addr = ZONE_VERIFIER_ADDRESS)]
pub struct ZoneVerifier {}

impl ZoneVerifier {
    /// Verifies against the chain's PCRs.
    pub fn verify(&self, portal: Address, call: IZoneVerifier::verifyCall) -> Result<bool> {
        let pcrs = self.storage.zone_verifier_pcrs().at(self.storage.spec());
        self.verify_with_policy(portal, call, AWS_NITRO_ROOT_DER, pcrs)
    }

    /// Verifies a TIP-1210 history proof against the chain's PCRs.
    ///
    /// Returns `true` only if `portal` is the canonical portal of `call.zoneId` and `call.proof`
    /// is a Nitro attestation, under the active fork's PCRs, whose `user_data` is the EIP-712
    /// struct hash of the call's [`NitroGenesisAttestation`]. There is no `NoProof` fallback: an
    /// empty or malformed proof returns `false`.
    pub fn verify_genesis(
        &self,
        portal: Address,
        call: IZoneVerifier::verifyGenesisCall,
    ) -> Result<bool> {
        let pcrs = self.storage.zone_verifier_pcrs().at(self.storage.spec());
        self.verify_genesis_with_policy(portal, call, AWS_NITRO_ROOT_DER, pcrs)
    }

    fn verify_with_policy(
        &self,
        portal: Address,
        call: IZoneVerifier::verifyCall,
        root_der: &[u8],
        approved_pcrs: Option<Pcrs>,
    ) -> Result<bool> {
        // The zone ID binds the portal domain only when the caller is its canonical portal.
        if portal != portal_address(call.zoneId) {
            return Ok(false);
        }

        match call.verifierConfig.as_ref() {
            MODE_NITRO_V1 if !call.proof.is_empty() => {}
            // Allow temporary rollout fallback. A later hardfork will remove `NoProof` mode.
            mode => return Ok(matches!(mode, MODE_NO_PROOF) && call.proof.is_empty()),
        }

        let commitment = batch_commitment(self.storage.chain_id(), &call);
        self.attests(&call.proof, commitment, root_der, approved_pcrs)
    }

    fn verify_genesis_with_policy(
        &self,
        portal: Address,
        call: IZoneVerifier::verifyGenesisCall,
        root_der: &[u8],
        approved_pcrs: Option<Pcrs>,
    ) -> Result<bool> {
        if portal != portal_address(call.zoneId) {
            return Ok(false);
        }

        let commitment = genesis_commitment(self.storage.chain_id(), &call);
        self.attests(&call.proof, commitment, root_der, approved_pcrs)
    }

    /// Whether `proof` is a Nitro attestation under `approved_pcrs`, not too far in the future,
    /// whose `user_data` is `commitment`.
    fn attests(
        &self,
        proof: &[u8],
        commitment: B256,
        root_der: &[u8],
        approved_pcrs: Option<Pcrs>,
    ) -> Result<bool> {
        let block_timestamp = self.storage.timestamp().saturating_to::<u64>();
        let Some(attestation) = verify_attestation_with_root(proof, block_timestamp, root_der)?
        else {
            return Ok(false);
        };

        let Some(approved_pcrs) = approved_pcrs else {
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

        Ok(attestation.user_data.as_slice() == commitment.as_slice())
    }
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

fn genesis_commitment(chain_id: u64, call: &IZoneVerifier::verifyGenesisCall) -> B256 {
    NitroGenesisAttestation {
        parentChainId: U256::from(chain_id),
        verifier: ZONE_VERIFIER_ADDRESS,
        zoneId: call.zoneId,
        anchorBlockNumber: call.anchorBlockNumber,
        anchorBlockHash: call.anchorBlockHash,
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
                    .verify_with_policy(portal, call.clone(), &root, Some(pcrs))
                    .unwrap()
            );

            for caller in [Address::repeat_byte(0x77), portal_address(call.zoneId + 1)] {
                assert!(
                    !verifier
                        .verify_with_policy(caller, call.clone(), &root, Some(pcrs))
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
                        &root,
                        Some(pcrs),
                    )
                    .unwrap()
            );

            let mut altered = call.clone();
            altered.anchorBlockNumber += 1;
            assert!(
                !verifier
                    .verify_with_policy(portal, altered, &root, Some(pcrs))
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
                        .verify_with_policy(portal, altered, &root, Some(pcrs))
                        .unwrap(),
                    "accepted a proof for a different Zone height: {height}"
                );
            }
            assert!(
                !verifier
                    .verify_with_policy(portal, call, &root, None)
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
                .verify_with_policy(portal, candidate, &root, Some(pcrs))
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
                    .verify_with_policy(portal, call.clone(), &root, Some(pcrs))
                    .unwrap()
            );
            assert!(
                !verifier
                    .verify_with_policy(
                        portal,
                        call.clone(),
                        &root,
                        APPROVED_PCRS.at(TempoHardfork::T12)
                    )
                    .unwrap()
            );
            assert!(!verifier.verify(portal, call).unwrap());
        });
    }

    fn genesis_call() -> IZoneVerifier::verifyGenesisCall {
        IZoneVerifier::verifyGenesisCall {
            zoneId: 12,
            anchorBlockNumber: 10,
            anchorBlockHash: B256::with_last_byte(11),
            proof: Bytes::new(),
        }
    }

    #[test]
    fn genesis_commitment_type_is_stable() {
        assert_eq!(
            IZoneVerifier::verifyGenesisCall::SELECTOR,
            [0xa1, 0xb8, 0x26, 0x3f]
        );
        assert_eq!(
            NitroGenesisAttestation::eip712_encode_type(),
            "NitroGenesisAttestation(uint256 parentChainId,address verifier,uint32 zoneId,\
             uint64 anchorBlockNumber,bytes32 anchorBlockHash)"
        );
        assert_eq!(
            genesis_commitment(42_431, &genesis_call()),
            b256!("d1b60eef7e4af7733a42b8a23e6c1dcd55549ab380474e893c3dc216352a3bc2")
        );
    }

    #[test]
    fn genesis_commitment_binds_all_fields() {
        let original = genesis_call();
        let expected = genesis_commitment(1, &original);
        assert_ne!(genesis_commitment(2, &original), expected);

        let mutations: [fn(&mut IZoneVerifier::verifyGenesisCall); 3] = [
            |call| call.zoneId += 1,
            |call| call.anchorBlockNumber += 1,
            |call| call.anchorBlockHash[0] ^= 1,
        ];
        for (index, mutate) in mutations.iter().enumerate() {
            let mut changed = original.clone();
            mutate(&mut changed);
            assert_ne!(
                genesis_commitment(1, &changed),
                expected,
                "field mutation {index} was not bound"
            );
        }
    }

    #[test]
    fn valid_genesis_attestation_binds_every_input() {
        let mut call = genesis_call();
        let portal = portal_address(call.zoneId);
        let (proof, root, pcrs) =
            attestation::tests::fixture(genesis_commitment(1, &call).as_ref());
        call.proof = proof.into();

        let mut storage = HashMapStorageProvider::new_with_spec(1, TempoHardfork::T16);
        storage.set_timestamp(U256::from(BLOCK_TIMESTAMP));
        StorageCtx::enter(&mut storage, || {
            let verifier = ZoneVerifier::new();
            let verify = |portal, call: &IZoneVerifier::verifyGenesisCall, pcrs| {
                verifier
                    .verify_genesis_with_policy(portal, call.clone(), &root, pcrs)
                    .unwrap()
            };
            assert!(verify(portal, &call, Some(pcrs)));

            for caller in [Address::repeat_byte(0x77), portal_address(call.zoneId + 1)] {
                assert!(!verify(caller, &call, Some(pcrs)));
            }

            let mut other_zone = call.clone();
            other_zone.zoneId += 1;
            assert!(!verify(
                portal_address(other_zone.zoneId),
                &other_zone,
                Some(pcrs)
            ));

            let mut altered = call.clone();
            altered.anchorBlockNumber += 1;
            assert!(!verify(portal, &altered, Some(pcrs)));
            let mut altered = call.clone();
            altered.anchorBlockHash[0] ^= 1;
            assert!(!verify(portal, &altered, Some(pcrs)));

            for index in 0..pcrs.len() {
                let mut wrong = pcrs;
                wrong[index][0] ^= 1;
                assert!(
                    !verify(portal, &call, Some(wrong)),
                    "accepted a proof under a different PCR{index}"
                );
            }
            assert!(!verify(portal, &call, None));
            // The test image's PCRs are not the chain's.
            assert!(!verifier.verify_genesis(portal, call.clone()).unwrap());
        });
    }

    #[test]
    fn genesis_rejects_batch_attestations_and_empty_proofs() {
        let batch = call();
        let mut candidate = genesis_call();
        assert_eq!(candidate.zoneId, batch.zoneId);
        let portal = portal_address(candidate.zoneId);
        let (proof, root, pcrs) = attestation::tests::fixture(batch_commitment(1, &batch).as_ref());

        let mut storage = HashMapStorageProvider::new_with_spec(1, TempoHardfork::T16);
        storage.set_timestamp(U256::from(BLOCK_TIMESTAMP));
        StorageCtx::enter(&mut storage, || {
            let verifier = ZoneVerifier::new();
            candidate.proof = proof.into();
            assert!(
                !verifier
                    .verify_genesis_with_policy(portal, candidate.clone(), &root, Some(pcrs))
                    .unwrap()
            );

            // Unlike `verify`, there is no proofless fallback.
            candidate.proof = Bytes::new();
            assert!(
                !verifier
                    .verify_genesis_with_policy(portal, candidate.clone(), &root, Some(pcrs))
                    .unwrap()
            );
            assert!(!verifier.verify_genesis(portal, candidate).unwrap());
        });
    }

    #[test]
    fn compiled_pcrs_cover_t13() {
        assert!(APPROVED_PCRS.at(TempoHardfork::T13).is_some());
    }
}
