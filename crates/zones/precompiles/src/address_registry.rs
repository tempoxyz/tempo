//! TIP-1094 zone address registry precompile.
//!
//! Assigns sequential 4-byte master IDs to recipients, each with an optional creator that may also
//! derive its addresses. Bindings are immutable and have no public getter: only the native inbox
//! reads recipients, through `recipient_of`, and only the issuance service reads creators, through
//! `creator_of`.

use alloy_primitives::{Address, B256, FixedBytes};
use alloy_sol_types::{SolCall, SolEvent};
use evm2::precompiles::PrecompileResult;
use tempo_chainspec::hardfork::TempoHardfork;
use tempo_contracts::zones::{
    IZoneAddressRegistry, ZONE_ADDRESS_REGISTRY_ADDRESS, ZVDA_MASTER_REQUEST_DOMAIN,
    ZoneAddressRegistryError,
};
use tempo_precompiles::{
    charge_input_cost, dispatch,
    storage::{Handler, Mapping, StorageCtx},
};
use tempo_precompiles_macros::contract;
use tempo_primitives::TempoAddressExt;

use crate::{
    ZoneResult,
    execution::CallRules,
    storage::{L1State, L1StorageReader},
};

/// Exclusive upper bound of the 4-byte master ID space; also the exhausted counter value.
pub const MASTER_ID_SPACE: u64 = 1 << 32;

// Covers up to four new slots (recipient, creator, request, and the initial counter) at
// 250,000 gas each, plus cold access, hashing, and the registration event.
const REGISTER_MASTER_FIXED_GAS: u64 = 1_015_000;

/// Fixed-price execution rules for the Zone registry.
pub(crate) struct ZoneAddressRegistryRules;

impl CallRules for ZoneAddressRegistryRules {
    fn fixed_gas(&self, selector: Option<[u8; 4]>) -> Option<u64> {
        (selector == Some(IZoneAddressRegistry::registerMasterCall::SELECTOR))
            .then_some(REGISTER_MASTER_FIXED_GAS)
    }
}

/// Zone-side TIP-1094 registry. Deployed at the T15 boundary.
#[contract(addr = ZONE_ADDRESS_REGISTRY_ADDRESS)]
pub struct ZoneAddressRegistry {
    /// Master ID (as a big-endian `u32`) to its recipient.
    recipients: Mapping<u32, Address>,
    /// Request hash to its master ID plus one; zero means unrecorded.
    registrations: Mapping<B256, u64>,
    /// The next master ID to assign.
    next_master_id: u64,
    /// Master ID (as a big-endian `u32`) to its creator; zero when it has none. Not read by
    /// execution, only by the issuance service.
    creators: Mapping<u32, Address>,
}

impl ZoneAddressRegistry {
    pub(crate) fn call<P: L1StorageReader>(
        &mut self,
        l1: &L1State<P>,
        calldata: &[u8],
        msg_sender: Address,
    ) -> PrecompileResult {
        if let Some(err) = charge_input_cost(&mut self.storage, calldata) {
            return err;
        }
        let zone_id = zone_id(l1.portal());

        dispatch!(
            calldata,
            |call| match call {
                IZoneAddressRegistry::IZoneAddressRegistryCalls {
                    registerMaster(call) => crate::dispatch::mutate(call, msg_sender, |_, call| {
                        self.register_master(zone_id, call.recipient, call.creator, call.salt)
                    }),
                }
            },
        )
    }

    /// TIP-1094 `registerMaster`: idempotent per `(zone, recipient, creator, salt)`, sequential
    /// otherwise. A zero `creator` means none, and so does a `creator` equal to `recipient`: it is
    /// stored and emitted as zero but stays part of the request hash.
    pub fn register_master(
        &mut self,
        zone_id: u32,
        recipient: Address,
        creator: Address,
        salt: B256,
    ) -> ZoneResult<FixedBytes<4>> {
        // The registry exists only from T15, so deposit addresses are always invalid masters.
        if !recipient.is_valid_master(TempoHardfork::T15) {
            return Err(ZoneAddressRegistryError::invalid_master_address().into());
        }

        let request_hash = request_hash(zone_id, recipient, creator, salt)?;
        let existing = self.registrations[request_hash].read()?;
        if existing != 0 {
            return Ok(master_id_bytes(existing - 1));
        }

        let next = self.next_master_id.read()?;
        if next >= MASTER_ID_SPACE {
            return Err(ZoneAddressRegistryError::master_id_space_exhausted().into());
        }

        let master_id = master_id_bytes(next);
        // A recipient naming itself gains nothing, so it binds no creator.
        let creator = if creator == recipient {
            Address::ZERO
        } else {
            creator
        };
        self.recipients[next as u32].write(recipient)?;
        if !creator.is_zero() {
            self.creators[next as u32].write(creator)?;
        }
        // The +1 offset lets the record of the last ID (0xFFFFFFFF) be distinguished from absence.
        self.registrations[request_hash].write(next + 1)?;
        self.next_master_id.write(next + 1)?;
        self.storage.emit_event(
            self.address,
            IZoneAddressRegistry::MasterRegistered {
                recipient,
                masterId: master_id,
                creator,
                requestHash: request_hash,
            }
            .encode_log_data(),
        )?;
        Ok(master_id)
    }

    /// The recipient bound to `master_id`, or zero when unregistered.
    pub fn recipient_of(&self, master_id: FixedBytes<4>) -> tempo_precompiles::Result<Address> {
        self.recipients[u32::from_be_bytes(master_id.0)].read()
    }

    /// The creator named when `master_id` was registered, or zero when it has none or is
    /// unregistered.
    pub fn creator_of(&self, master_id: FixedBytes<4>) -> tempo_precompiles::Result<Address> {
        self.creators[u32::from_be_bytes(master_id.0)].read()
    }
}

/// The zone ID encoded in the portal address; zero in no-L1 development mode.
pub fn zone_id(portal: Address) -> u32 {
    portal
        .zone_portal_id()
        .and_then(|id| u32::try_from(id).ok())
        .unwrap_or_default()
}

fn master_id_bytes(id: u64) -> FixedBytes<4> {
    FixedBytes::from((id as u32).to_be_bytes())
}

/// `keccak256(abi.encodePacked("TEMPO-ZVDA-MASTER-v1", bytes4(zoneId), recipient, creator, salt))`.
fn request_hash(
    zone_id: u32,
    recipient: Address,
    creator: Address,
    salt: B256,
) -> tempo_precompiles::Result<B256> {
    StorageCtx::default().keccak256(
        &[
            ZVDA_MASTER_REQUEST_DOMAIN,
            &zone_id.to_be_bytes(),
            recipient.as_slice(),
            creator.as_slice(),
            salt.as_slice(),
        ]
        .concat(),
    )
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::test_utils::{
        MockL1Reader, PrecompileStatus, call_precompile, test_context_with_hardfork,
        test_precompiles,
    };
    use evm2::precompiles::PrecompileHalt;
    use tempo_chainspec::hardfork::TempoHardfork;
    use tempo_precompiles::storage::{StorageCtx, hashmap::HashMapStorageProvider};
    use test_case::test_case;

    fn with_registry<R>(f: impl FnOnce(&mut ZoneAddressRegistry) -> R) -> R {
        let mut storage = HashMapStorageProvider::new_with_spec(1, TempoHardfork::T15);
        StorageCtx::enter(&mut storage, || f(&mut ZoneAddressRegistry::new()))
    }

    #[test]
    fn assigns_sequential_ids_and_is_idempotent() -> eyre::Result<()> {
        with_registry(|registry| {
            let acme = Address::repeat_byte(0xac);
            let bob = Address::repeat_byte(0xb0);
            let first = registry.register_master(7, acme, Address::ZERO, B256::repeat_byte(1))?;
            let second = registry.register_master(7, bob, Address::ZERO, B256::repeat_byte(1))?;
            let third = registry.register_master(7, acme, Address::ZERO, B256::repeat_byte(2))?;
            assert_eq!(first, FixedBytes::from([0, 0, 0, 0]));
            assert_eq!(second, FixedBytes::from([0, 0, 0, 1]));
            assert_eq!(third, FixedBytes::from([0, 0, 0, 2]));

            // A copied request returns the same ID without advancing the counter.
            assert_eq!(
                registry.register_master(7, acme, Address::ZERO, B256::repeat_byte(1))?,
                first
            );
            assert_eq!(registry.recipient_of(first)?, acme);
            assert_eq!(registry.recipient_of(second)?, bob);
            assert_eq!(registry.recipient_of(third)?, acme);
            assert_eq!(
                registry.recipient_of(FixedBytes::from([0, 0, 0, 3]))?,
                Address::ZERO
            );
            Ok(())
        })
    }

    #[test_case(Address::ZERO)]
    #[test_case(Address::repeat_byte(0xc0))]
    fn register_master_charges_the_same_for_allocation_and_retry(
        creator: Address,
    ) -> eyre::Result<()> {
        let mut ctx = test_context_with_hardfork(TempoHardfork::T15);
        let mut precompiles =
            test_precompiles(&ctx, L1State::new(MockL1Reader::default(), Address::ZERO));
        let calldata = IZoneAddressRegistry::registerMasterCall {
            recipient: Address::repeat_byte(0xb0),
            creator,
            salt: B256::repeat_byte(1),
        }
        .abi_encode();
        let fixed_gas = REGISTER_MASTER_FIXED_GAS
            + tempo_precompiles::input_cost(TempoHardfork::T15, calldata.len())?;
        let mut call = |gas| {
            call_precompile(
                &mut ctx,
                &mut precompiles,
                Address::repeat_byte(0xca),
                &calldata,
                gas,
                false,
                ZONE_ADDRESS_REGISTRY_ADDRESS,
                ZONE_ADDRESS_REGISTRY_ADDRESS,
            )
        };

        // Check admission both before the first allocation and after the tuple exists.
        assert_eq!(
            call(fixed_gas - 1)?.status,
            PrecompileStatus::Halt(PrecompileHalt::OutOfGas)
        );
        let allocation = call(fixed_gas)?;
        assert_eq!(
            call(fixed_gas - 1)?.status,
            PrecompileStatus::Halt(PrecompileHalt::OutOfGas)
        );
        let retry = call(fixed_gas)?;
        assert_eq!(retry, allocation);
        assert_eq!(allocation.status, PrecompileStatus::Success);
        assert_eq!(allocation.gas_used, fixed_gas);
        assert_eq!(allocation.state_gas_used, 0);
        assert_eq!(allocation.gas_refunded, 0);
        assert_eq!(
            IZoneAddressRegistry::registerMasterCall::abi_decode_returns(&allocation.bytes)?,
            FixedBytes::<4>::ZERO
        );
        Ok(())
    }

    #[test]
    fn rejects_invalid_recipients() {
        with_registry(|registry| {
            for recipient in [
                Address::ZERO,
                Address::new_tip20(1),
                Address::new_virtual(FixedBytes::ZERO, FixedBytes::ZERO),
                tempo_contracts::zones::ZoneDepositAddress {
                    zone_id: 7,
                    version: 1,
                    ciphertext: FixedBytes::ZERO,
                }
                .encode(),
            ] {
                assert!(matches!(
                    registry.register_master(7, recipient, Address::ZERO, B256::ZERO),
                    Err(crate::ZonePrecompileError::AddressRegistry(
                        ZoneAddressRegistryError::InvalidMasterAddress(_)
                    ))
                ));
            }
        });
    }

    #[test]
    fn exhaustion_keeps_the_last_id_and_retries_idempotent() -> eyre::Result<()> {
        with_registry(|registry| {
            let last = MASTER_ID_SPACE - 1;
            registry.next_master_id.write(last)?;
            let recipient = Address::repeat_byte(0x11);
            let id = registry.register_master(7, recipient, Address::ZERO, B256::ZERO)?;
            assert_eq!(id, FixedBytes::from([0xff; 4]));
            assert!(matches!(
                registry.register_master(7, recipient, Address::ZERO, B256::repeat_byte(9)),
                Err(crate::ZonePrecompileError::AddressRegistry(
                    ZoneAddressRegistryError::MasterIdSpaceExhausted(_)
                ))
            ));
            // The request record of the last ID is 0x100000000 and still resolves after exhaustion.
            assert_eq!(
                registry.register_master(7, recipient, Address::ZERO, B256::ZERO)?,
                id
            );
            Ok(())
        })
    }

    #[test]
    fn request_hash_binds_zone_recipient_and_creator() -> eyre::Result<()> {
        with_registry(|_| {
            let salt = B256::repeat_byte(3);
            let base = request_hash(7, Address::repeat_byte(1), Address::ZERO, salt)?;
            assert_ne!(
                base,
                request_hash(8, Address::repeat_byte(1), Address::ZERO, salt)?
            );
            assert_ne!(
                base,
                request_hash(7, Address::repeat_byte(2), Address::ZERO, salt)?
            );
            assert_ne!(
                base,
                request_hash(7, Address::repeat_byte(1), Address::repeat_byte(9), salt)?
            );
            Ok(())
        })
    }

    #[test]
    fn creator_is_bound_and_part_of_the_request() -> eyre::Result<()> {
        with_registry(|registry| {
            let recipient = Address::repeat_byte(0xb0);
            let creator = Address::repeat_byte(0xc0);
            let salt = B256::repeat_byte(1);

            let plain = registry.register_master(7, recipient, Address::ZERO, salt)?;
            let created = registry.register_master(7, recipient, creator, salt)?;
            // Same recipient and salt with a different creator is a new request.
            assert_ne!(plain, created);
            assert_eq!(registry.creator_of(plain)?, Address::ZERO);
            assert_eq!(registry.creator_of(created)?, creator);
            assert_eq!(registry.recipient_of(created)?, recipient);

            // A copied request returns the same ID and cannot change the creator.
            assert_eq!(
                registry.register_master(7, recipient, creator, salt)?,
                created
            );
            assert_eq!(registry.creator_of(created)?, creator);
            assert_eq!(registry.next_master_id.read()?, 2);
            Ok(())
        })
    }

    #[test]
    fn self_named_creator_binds_no_creator() -> eyre::Result<()> {
        let mut storage = HashMapStorageProvider::new_with_spec(1, TempoHardfork::T15);
        let recipient = Address::repeat_byte(0xb0);
        let salt = B256::repeat_byte(5);
        let (plain, own, hash) = StorageCtx::enter(&mut storage, || -> eyre::Result<_> {
            let mut registry = ZoneAddressRegistry::new();
            let plain = registry.register_master(7, recipient, Address::ZERO, salt)?;
            let own = registry.register_master(7, recipient, recipient, salt)?;
            // Still a distinct request, retried idempotently, with no creator bound.
            assert_ne!(plain, own);
            assert_eq!(
                registry.register_master(7, recipient, recipient, salt)?,
                own
            );
            assert_eq!(registry.creator_of(own)?, Address::ZERO);
            Ok((plain, own, request_hash(7, recipient, recipient, salt)?))
        })?;
        let events = storage.get_events(ZONE_ADDRESS_REGISTRY_ADDRESS);
        assert_eq!(events.len(), 2, "{plain} and {own} each emit once");
        assert_eq!(
            events[1],
            IZoneAddressRegistry::MasterRegistered {
                recipient,
                masterId: own,
                creator: Address::ZERO,
                requestHash: hash,
            }
            .encode_log_data()
        );
        Ok(())
    }

    #[test]
    fn registration_event_names_creator_and_request_hash() -> eyre::Result<()> {
        let mut storage = HashMapStorageProvider::new_with_spec(1, TempoHardfork::T15);
        let recipient = Address::repeat_byte(0xb0);
        let creator = Address::repeat_byte(0xc0);
        let salt = B256::repeat_byte(4);
        let (id, hash) = StorageCtx::enter(&mut storage, || -> eyre::Result<_> {
            let mut registry = ZoneAddressRegistry::new();
            let id = registry.register_master(7, recipient, creator, salt)?;
            // An exact retry emits nothing.
            registry.register_master(7, recipient, creator, salt)?;
            Ok((id, request_hash(7, recipient, creator, salt)?))
        })?;
        assert_eq!(
            storage.get_events(ZONE_ADDRESS_REGISTRY_ADDRESS),
            &vec![
                IZoneAddressRegistry::MasterRegistered {
                    recipient,
                    masterId: id,
                    creator,
                    requestHash: hash,
                }
                .encode_log_data()
            ]
        );
        Ok(())
    }
}
