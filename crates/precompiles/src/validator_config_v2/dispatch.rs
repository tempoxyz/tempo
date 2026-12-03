//! ABI dispatch for the [`ValidatorConfigV2`] precompile (T2+).

use super::*;
use crate::{Precompile, charge_input_cost, dispatch, mutate, view};
use alloy::primitives::Address;
use evm2::precompiles::PrecompileResult;
use tempo_contracts::precompiles::IValidatorConfigV2;

impl Precompile for ValidatorConfigV2 {
    fn call(&mut self, calldata: &[u8], msg_sender: Address) -> PrecompileResult {
        if let Some(err) = charge_input_cost(&mut self.storage, calldata) {
            return err;
        }

        // Pre-T2: behave like an empty contract (call succeeds, no execution)
        if !self.storage.spec().is_t2() {
            return Ok(self.storage.success_output(Default::default()));
        }

        dispatch!(
            calldata,
            |call| match call {
                IValidatorConfigV2::IValidatorConfigV2Calls {
                    owner(call) => view(call, |_| self.owner()),
                    getActiveValidators(call) => view(call, |_| self.get_active_validators()),
                    getInitializedAtHeight(call) => view(call, |_| self.get_initialized_at_height()),
                    validatorCount(call) => view(call, |_| self.validator_count()),
                    validatorByIndex(call) => view(call, |c| self.validator_by_index(c.index)),
                    validatorByAddress(call) => view(call, |c| self.validator_by_address(c.validatorAddress)),
                    validatorByPublicKey(call) => view(call, |c| self.validator_by_public_key(c.publicKey)),
                    getNextNetworkIdentityRotationEpoch(call) => view(call, |_| self.get_next_network_identity_rotation_epoch()),
                    isInitialized(call) => view(call, |_| self.is_initialized()),
                    #[schedule(since = T15)]
                    pqPublicKey(call) => view(call, |c| self.pq_public_key(c.publicKey)),

                    addValidator(call) => mutate(call, msg_sender, |sender, c| self.add_validator(sender, c)),
                    deactivateValidator(call) => mutate(call, msg_sender, |sender, c| self.deactivate_validator(sender, c)),
                    rotateValidator(call) => mutate(call, msg_sender, |sender, c| self.rotate_validator(sender, c)),
                    setFeeRecipient(call) => mutate(call, msg_sender, |sender, c| self.set_fee_recipient(sender, c)),
                    setIpAddresses(call) => mutate(call, msg_sender, |sender, c| self.set_ip_addresses(sender, c)),
                    transferValidatorOwnership(call) => mutate(call, msg_sender, |sender, c| {
                        self.transfer_validator_ownership(sender, c)
                    }),
                    transferOwnership(call) => mutate(call, msg_sender, |sender, c| self.transfer_ownership(sender, c)),
                    setNetworkIdentityRotationEpoch(call) => mutate(call, msg_sender, |sender, c| {
                        self.set_network_identity_rotation_epoch(sender, c)
                    }),
                    #[schedule(since = T15)]
                    setPqPublicKey(call) => mutate(call, msg_sender, |sender, c| self.set_pq_public_key(sender, c)),
                    #[schedule(until = T15)]
                    migrateValidator(call) => mutate(call, msg_sender, |sender, c| self.migrate_validator(sender, c)),
                    #[schedule(until = T15)]
                    initializeIfMigrated(call) => mutate(call, msg_sender, |sender, _| self.initialize_if_migrated(sender))
                }
            }
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        expect_precompile_revert,
        storage::{StorageCtx, hashmap::HashMapStorageProvider},
        test_util::{assert_full_coverage, check_selector_coverage, revert_bytes},
    };
    use alloy::{
        primitives::{Address, FixedBytes},
        sol_types::{SolCall, SolError, SolValue},
    };
    use commonware_codec::Encode;
    use commonware_cryptography::{Signer, ed25519::PrivateKey};
    use tempo_chainspec::hardfork::TempoHardfork;
    use tempo_contracts::precompiles::{
        IValidatorConfigV2, IValidatorConfigV2::IValidatorConfigV2Calls, UnknownFunctionSelector,
        ValidatorConfigV2Error,
    };

    #[test]
    fn test_pre_t2_returns_empty_success() -> eyre::Result<()> {
        let owner = Address::random();

        // Pre-T2 (T1): calling the precompile should succeed with empty output
        let mut storage = HashMapStorageProvider::new_with_spec(1, TempoHardfork::T1);
        StorageCtx::enter(&mut storage, || -> eyre::Result<()> {
            let mut vc = ValidatorConfigV2::new();
            vc.initialize(owner)?;

            // Any call should succeed with empty bytes
            let owner_call = IValidatorConfigV2::ownerCall {};
            let calldata = owner_call.abi_encode();
            let result = vc.call(&calldata, owner)?;

            assert!(
                result.bytes().is_empty(),
                "Pre-T2 call should return empty bytes"
            );

            Ok(())
        })?;

        // Pre-T2 (T0): same behavior
        let mut storage = HashMapStorageProvider::new_with_spec(1, TempoHardfork::T0);
        StorageCtx::enter(&mut storage, || -> eyre::Result<()> {
            let mut vc = ValidatorConfigV2::new();
            vc.initialize(owner)?;

            let calldata = IValidatorConfigV2::ownerCall {}.abi_encode();
            let result = vc.call(&calldata, owner)?;

            assert!(result.bytes().is_empty());

            // Even empty calldata should succeed
            let result = vc.call(&[], owner)?;
            assert!(result.bytes().is_empty());

            Ok(())
        })?;

        Ok(())
    }

    #[test]
    fn test_t2_dispatch_works() -> eyre::Result<()> {
        let owner = Address::random();

        let mut storage = HashMapStorageProvider::new_with_spec(1, TempoHardfork::T2);
        StorageCtx::enter(&mut storage, || -> eyre::Result<()> {
            let mut vc = ValidatorConfigV2::new();
            vc.initialize(owner)?;

            // owner() should work in T2
            let calldata = IValidatorConfigV2::ownerCall {}.abi_encode();
            let result = vc.call(&calldata, owner)?;

            let decoded = Address::abi_decode(result.bytes())?;
            assert_eq!(decoded, owner);

            Ok(())
        })
    }

    #[test]
    fn test_add_validator_dispatch() -> eyre::Result<()> {
        let mut storage = HashMapStorageProvider::new_with_spec(1, TempoHardfork::T2);
        let owner = Address::random();
        let validator_addr = Address::random();
        StorageCtx::enter(&mut storage, || {
            let mut vc = ValidatorConfigV2::new();
            vc.initialize(owner)?;

            // Generate real Ed25519 key pair
            let seed = rand_08::random::<u64>();
            let private_key = PrivateKey::from_seed(seed);
            let public_key_obj = private_key.public_key();

            // Build message (remove lines with "TEMPO" prefix)
            let mut msg_data = Vec::new();
            msg_data.extend_from_slice(&1u64.to_be_bytes());
            msg_data.extend_from_slice(
                tempo_contracts::precompiles::VALIDATOR_CONFIG_V2_ADDRESS.as_slice(),
            );
            msg_data.extend_from_slice(validator_addr.as_slice());
            msg_data.push(u8::try_from("192.168.1.1:8000".len()).unwrap());
            msg_data.extend_from_slice(b"192.168.1.1:8000");
            msg_data.push(u8::try_from("192.168.1.1".len()).unwrap());
            msg_data.extend_from_slice(b"192.168.1.1");
            msg_data.extend_from_slice(validator_addr.as_slice());
            let message = alloy::primitives::keccak256(&msg_data);

            // Sign with namespace
            let signature = private_key.sign(VALIDATOR_NS_ADD, message.as_slice());

            // Encode public key
            let pubkey_bytes = public_key_obj.encode();
            let mut pubkey_array = [0u8; 32];
            pubkey_array.copy_from_slice(&pubkey_bytes);
            let public_key = FixedBytes::<32>::from(pubkey_array);

            let add_call = IValidatorConfigV2::addValidatorCall {
                validatorAddress: validator_addr,
                publicKey: public_key,
                ingress: "192.168.1.1:8000".to_string(),
                egress: "192.168.1.1".to_string(),
                feeRecipient: validator_addr,
                signature: signature.encode().into(),
            };
            let calldata = add_call.abi_encode();

            vc.call(&calldata, owner)?;
            assert_eq!(vc.validator_count()?, 1);
            let v = vc.validator_by_index(0)?;
            assert_eq!(v.validatorAddress, validator_addr);
            assert_eq!(v.publicKey, public_key);

            Ok(())
        })
    }

    #[test]
    fn test_unauthorized_add_validator_dispatch() -> eyre::Result<()> {
        let mut storage = HashMapStorageProvider::new_with_spec(1, TempoHardfork::T2);
        let owner = Address::random();
        let non_owner = Address::random();
        let validator_addr = Address::random();
        StorageCtx::enter(&mut storage, || {
            let mut vc = ValidatorConfigV2::new();
            vc.initialize(owner)?;

            let add_call = IValidatorConfigV2::addValidatorCall {
                validatorAddress: validator_addr,
                publicKey: FixedBytes::<32>::repeat_byte(0x42),
                ingress: "192.168.1.1:8000".to_string(),
                egress: "192.168.1.1".to_string(),
                feeRecipient: validator_addr,
                signature: vec![0u8; 64].into(),
            };
            let calldata = add_call.abi_encode();

            let result = vc.call(&calldata, non_owner);
            expect_precompile_revert(&result, ValidatorConfigV2Error::unauthorized());

            Ok(())
        })
    }

    #[test]
    fn test_selector_coverage() -> eyre::Result<()> {
        let mut storage = HashMapStorageProvider::new_with_spec(1, TempoHardfork::T2);
        StorageCtx::enter(&mut storage, || {
            let mut vc = ValidatorConfigV2::new();

            let pq_selectors = [
                IValidatorConfigV2::pqPublicKeyCall::SELECTOR,
                IValidatorConfigV2::setPqPublicKeyCall::SELECTOR,
            ];
            let selectors: Vec<_> = IValidatorConfigV2Calls::SELECTORS
                .iter()
                .copied()
                .filter(|selector| !pq_selectors.contains(selector))
                .collect();
            let unsupported = check_selector_coverage(
                &mut vc,
                &selectors,
                "IValidatorConfigV2",
                IValidatorConfigV2Calls::name_by_selector,
            );

            assert_full_coverage([unsupported]);

            Ok::<_, eyre::Report>(())
        })?;

        // The post-quantum key registry is dispatched from T15.
        let mut storage = HashMapStorageProvider::new_with_spec(1, TempoHardfork::T15);
        StorageCtx::enter(&mut storage, || {
            let mut vc = ValidatorConfigV2::new();
            let unsupported = check_selector_coverage(
                &mut vc,
                &[
                    IValidatorConfigV2::pqPublicKeyCall::SELECTOR,
                    IValidatorConfigV2::setPqPublicKeyCall::SELECTOR,
                ],
                "IValidatorConfigV2",
                IValidatorConfigV2Calls::name_by_selector,
            );
            assert_full_coverage([unsupported]);
            Ok(())
        })
    }

    #[test]
    fn test_pq_public_key_selectors_unknown_before_t15() -> eyre::Result<()> {
        let mut storage = HashMapStorageProvider::new_with_spec(1, TempoHardfork::T14);
        StorageCtx::enter(&mut storage, || -> eyre::Result<()> {
            let mut vc = ValidatorConfigV2::new();
            let calldata = IValidatorConfigV2::pqPublicKeyCall {
                publicKey: FixedBytes::<32>::repeat_byte(1),
            }
            .abi_encode();
            let result = vc.call(&calldata, Address::random());
            let decoded = UnknownFunctionSelector::abi_decode(revert_bytes(&result))?;
            assert_eq!(
                decoded.selector.as_slice(),
                IValidatorConfigV2::pqPublicKeyCall::SELECTOR
            );
            Ok(())
        })
    }

    #[test]
    fn test_t15_disables_migration() -> eyre::Result<()> {
        let sender = Address::random();
        let migrate = IValidatorConfigV2::migrateValidatorCall { idx: 0 }.abi_encode();
        let finalize = IValidatorConfigV2::initializeIfMigratedCall {}.abi_encode();

        // T14: migration calls reach the migration logic (V1 is empty here)
        let mut storage = HashMapStorageProvider::new_with_spec(1, TempoHardfork::T14);
        StorageCtx::enter(&mut storage, || -> eyre::Result<()> {
            let mut vc = ValidatorConfigV2::new();
            for calldata in [&migrate, &finalize] {
                let result = vc.call(calldata, sender);
                expect_precompile_revert(
                    &result,
                    ValidatorConfigV2Error::empty_v_1_validator_set(),
                );
            }
            Ok(())
        })?;

        // T15: both selectors are gone
        let mut storage = HashMapStorageProvider::new_with_spec(1, TempoHardfork::T15);
        StorageCtx::enter(&mut storage, || -> eyre::Result<()> {
            let mut vc = ValidatorConfigV2::new();
            for (calldata, selector) in [
                (&migrate, IValidatorConfigV2::migrateValidatorCall::SELECTOR),
                (
                    &finalize,
                    IValidatorConfigV2::initializeIfMigratedCall::SELECTOR,
                ),
            ] {
                let result = vc.call(calldata, sender);
                let decoded = UnknownFunctionSelector::abi_decode(revert_bytes(&result))?;
                assert_eq!(decoded.selector.0, selector);
            }
            Ok(())
        })
    }
}
