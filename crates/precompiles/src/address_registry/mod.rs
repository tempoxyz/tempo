//! [TIP-1022] virtual address registry precompile. Enabled on `TempoHardfork::T3`.
//!
//! Provides on-chain registration of virtual-address masters and resolution of
//! [TIP-1022] virtual addresses back to their registered master EOA/contract.
//!
//! [TIP-1022]: <https://docs.tempo.xyz/protocol/tip1022>

pub mod dispatch;

use crate::{
    ADDRESS_REGISTRY_ADDRESS,
    error::Result,
    storage::{Handler, Mapping},
};
use alloy::{
    primitives::{Address, FixedBytes, keccak256},
    sol_types::SolValue,
};
use tempo_chainspec::hardfork::TempoHardfork;
pub use tempo_contracts::precompiles::{
    AddrRegistryError, AddrRegistryEvent, IAddressRegistry, STABLECOIN_DEX_ADDRESS,
    TIP_FEE_MANAGER_ADDRESS, TIP20_CHANNEL_RESERVE_ADDRESS, ZONE_OUTBOX_ADDRESS,
};
use tempo_precompiles_macros::{Storable, contract};
pub use tempo_primitives::{MasterId, TempoAddressExt, UserTag};

/// TIP-1035 Implicit Approval List.
///
/// Precompiles on this list are authorized to call
/// [`crate::tip20::TIP20Token::system_transfer_from`], pulling TIP-20 tokens from a user without a
/// prior `approve()`. The list is gated on `TempoHardfork::T5`; before activation it is empty.
pub const IMPLICIT_APPROVAL_LIST: &[Address] = &[
    TIP_FEE_MANAGER_ADDRESS,
    STABLECOIN_DEX_ADDRESS,
    TIP20_CHANNEL_RESERVE_ADDRESS,
];

/// [TIP-1144] additions to the Implicit Approval List, active from `TempoHardfork::T16`.
///
/// [TIP-1144]: <https://docs.tempo.xyz/protocol/tip1144>
pub const T16_IMPLICIT_APPROVAL_LIST: &[Address] = &[ZONE_OUTBOX_ADDRESS];

/// Returns `true` iff `addr` is on the Implicit Approval List for the given hardfork.
///
/// Before `TempoHardfork::T5` (TIP-1035 activation), returns `false` for all addresses. From
/// `TempoHardfork::T16`, the list also includes [`T16_IMPLICIT_APPROVAL_LIST`].
pub fn is_implicitly_approved(addr: Address, hardfork: TempoHardfork) -> bool {
    if !hardfork.is_t5() {
        return false;
    }
    IMPLICIT_APPROVAL_LIST.contains(&addr)
        || (hardfork.is_t16() && T16_IMPLICIT_APPROVAL_LIST.contains(&addr))
}

/// [TIP-1022] virtual address registry contract.
///
/// Maps a 4-byte [`MasterId`] to its registered master address and metadata.
/// Registration requires a 32-bit proof-of-work to prevent squatting.
///
/// The struct fields define the on-chain storage layout; the `#[contract]` macro generates the
/// storage handlers which provide an ergonomic way to interact with the EVM state.
///
/// [TIP-1022]: <https://docs.tempo.xyz/protocol/tip1022>
#[contract(addr = ADDRESS_REGISTRY_ADDRESS)]
pub struct AddressRegistry {
    /// Maps `masterId → RegistryData` (master address + metadata).
    data: Mapping<MasterId, RegistryData>,
}

/// Storage record for a registered master. Packed into a single 32-byte slot.
#[derive(Debug, Clone, Default, Storable)]
struct RegistryData {
    /// The EOA or contract that owns this `masterId`.
    master_address: Address,
    /// Reserved bytes for future use.
    reserved: FixedBytes<11>,
    /// Master type discriminator (currently unused, always `0`).
    ty: u8,
}

impl RegistryData {
    /// Returns the master address, or `None` if the slot is empty (`address(0)`).
    fn master_address(&self) -> Option<Address> {
        match self.master_address {
            Address::ZERO => None,
            master => Some(master),
        }
    }
}

impl AddressRegistry {
    /// Initializes the registry contract by setting its bytecode marker.
    pub fn initialize(&mut self) -> Result<()> {
        self.__initialize()
    }

    // ────────────────── Registration ──────────────────

    /// Registers `msg_sender` as a virtual-address master.
    ///
    /// The registration hash is `keccak256(abi.encodePacked(msg.sender, salt))`.
    /// The first 4 bytes MUST be zero (32-bit proof-of-work). `masterId` is bytes `[4:8]`.
    ///
    /// # Errors
    /// - `InvalidMasterAddress` — `msg_sender` is zero, a virtual address, or a TIP-20 token
    /// - `ProofOfWorkFailed` — the first 4 bytes of the registration hash are not zero
    /// - `MasterIdCollision` — the derived `masterId` is already registered
    pub fn register_virtual_master(
        &mut self,
        msg_sender: Address,
        call: IAddressRegistry::registerVirtualMasterCall,
    ) -> Result<MasterId> {
        if !msg_sender.is_valid_master(self.storage.spec()) {
            return Err(AddrRegistryError::invalid_master_address().into());
        }

        // Compute registration hash: keccak256(abi.encodePacked(msg.sender, salt))
        let registration_hash = keccak256((msg_sender, call.salt).abi_encode_packed());

        // 32-bit PoW: first 4 bytes must be zero
        if registration_hash[0..4] != [0u8; 4] {
            return Err(AddrRegistryError::proof_of_work_failed().into());
        }

        // masterId = bytes [4:8]
        let master_id = MasterId::from_slice(&registration_hash[4..8]);

        // Ensure no collisions
        if let Some(master) = self.data[master_id].read()?.master_address() {
            return Err(AddrRegistryError::master_id_collision(master).into());
        }

        self.write_master(master_id, msg_sender)
    }

    /// Registers `master` under `master_id` without the proof of work or any other check, so
    /// test and fuzz fixtures can pick their master IDs. Overwrites an existing registration.
    #[cfg(any(test, feature = "test-utils"))]
    pub fn register_virtual_master_unchecked(
        &mut self,
        master_id: MasterId,
        master: Address,
    ) -> Result<MasterId> {
        self.write_master(master_id, master)
    }

    /// Stores `master` under `master_id`, emits `MasterRegistered` and returns `master_id`.
    fn write_master(&mut self, master_id: MasterId, master: Address) -> Result<MasterId> {
        self.data[master_id].write(RegistryData {
            master_address: master,
            reserved: FixedBytes::ZERO,
            ty: 0,
        })?;
        self.emit_event(AddrRegistryEvent::master_registered(master_id, master))?;
        Ok(master_id)
    }

    // ────────────────── View Functions ──────────────────

    /// Returns the registered master address for `master_id`, or `None` if unregistered.
    pub fn get_master(&self, master_id: MasterId) -> Result<Option<Address>> {
        Ok(self.data[master_id].read()?.master_address())
    }

    /// Resolves a transfer recipient using virtual address semantics.
    ///
    /// Non-virtual addresses are returned unchanged.
    /// Virtual addresses are resolved to their registered master.
    ///
    /// # Errors
    /// - `VirtualAddressUnregistered` — `to` is a virtual address whose `masterId` is not registered
    pub fn resolve_recipient(&self, to: Address) -> Result<Address> {
        // Explicit check because it isn't exclusively a view function.
        // It is also used by `tip20::Recipient`.
        if !self.storage.spec().is_t3() {
            return Ok(to);
        }

        match to.decode_virtual() {
            None => Ok(to),
            Some((master_id, _)) => self
                .get_master(master_id)?
                .ok_or(AddrRegistryError::virtual_address_unregistered().into()),
        }
    }

    /// Resolves a virtual address to its registered master.
    ///
    /// Returns `address(0)` if the address is not virtual or the [`MasterId`] is unregistered.
    pub fn resolve_virtual_address(&self, addr: Address) -> Result<Address> {
        match addr.decode_virtual() {
            None => Ok(Address::ZERO),
            Some((master_id, _)) => Ok(self.get_master(master_id)?.unwrap_or(Address::ZERO)),
        }
    }

    /// Returns `true` iff `addr` is on the TIP-1035 [`IMPLICIT_APPROVAL_LIST`] for the active
    /// hardfork. Returns `false` for all addresses before `TempoHardfork::T5`.
    pub fn is_implicitly_approved(&self, addr: Address) -> bool {
        is_implicitly_approved(addr, self.storage.spec())
    }
}

#[cfg(test)]
mod tests {

    use super::*;
    use crate::{
        error::TempoPrecompileError,
        storage::{StorageCtx, hashmap::HashMapStorageProvider},
        test_util::{VIRTUAL_MASTER, VIRTUAL_SALT, with_storage},
    };
    use alloy_primitives::fixed_bytes;

    use tempo_chainspec::hardfork::TempoHardfork;

    #[test]
    fn test_is_implicitly_approved_pre_t5_returns_false() -> eyre::Result<()> {
        with_storage(TempoHardfork::T4, || {
            let registry = AddressRegistry::new();
            assert!(!registry.is_implicitly_approved(TIP_FEE_MANAGER_ADDRESS));
            assert!(!registry.is_implicitly_approved(STABLECOIN_DEX_ADDRESS));
            assert!(!registry.is_implicitly_approved(TIP20_CHANNEL_RESERVE_ADDRESS));
            assert!(!registry.is_implicitly_approved(Address::random()));
            Ok(())
        })
    }

    #[test]
    fn test_is_implicitly_approved_t5_lists_initial_set() -> eyre::Result<()> {
        with_storage(TempoHardfork::T5, || {
            let registry = AddressRegistry::new();
            assert!(registry.is_implicitly_approved(TIP_FEE_MANAGER_ADDRESS));
            assert!(registry.is_implicitly_approved(STABLECOIN_DEX_ADDRESS));
            assert!(registry.is_implicitly_approved(TIP20_CHANNEL_RESERVE_ADDRESS));
            assert!(!registry.is_implicitly_approved(ZONE_OUTBOX_ADDRESS));
            assert!(!registry.is_implicitly_approved(Address::random()));
            Ok(())
        })
    }

    #[test]
    fn test_is_implicitly_approved_zone_outbox_gated_on_t16() -> eyre::Result<()> {
        for (hardfork, outbox_listed) in [
            (TempoHardfork::T12, false),
            (TempoHardfork::T13, false),
            (TempoHardfork::T14, false),
            (TempoHardfork::T15, false),
            (TempoHardfork::T16, true),
        ] {
            let mut storage = HashMapStorageProvider::new_with_spec(1, hardfork);
            StorageCtx::enter(&mut storage, || {
                let registry = AddressRegistry::new();
                assert_eq!(
                    registry.is_implicitly_approved(ZONE_OUTBOX_ADDRESS),
                    outbox_listed
                );
                assert!(registry.is_implicitly_approved(TIP_FEE_MANAGER_ADDRESS));
                assert!(registry.is_implicitly_approved(STABLECOIN_DEX_ADDRESS));
                assert!(registry.is_implicitly_approved(TIP20_CHANNEL_RESERVE_ADDRESS));
                eyre::Ok(())
            })?;
        }
        Ok(())
    }

    #[test]
    fn test_register_virtual_master() -> eyre::Result<()> {
        let mut storage = HashMapStorageProvider::new_with_spec(1, TempoHardfork::T2);
        let (master, salt) = (VIRTUAL_MASTER, VIRTUAL_SALT.into());

        StorageCtx::enter(&mut storage, || {
            let mut registry = AddressRegistry::new();

            let master_id = registry.register_virtual_master(
                master,
                IAddressRegistry::registerVirtualMasterCall { salt },
            )?;

            assert_eq!(registry.get_master(master_id)?, Some(master));

            Ok(())
        })
    }

    #[test]
    fn test_register_rejects_bad_pow() -> eyre::Result<()> {
        let mut storage = HashMapStorageProvider::new_with_spec(1, TempoHardfork::T2);
        let master = Address::random();
        let bad_salt = FixedBytes::<32>::ZERO;

        StorageCtx::enter(&mut storage, || {
            let mut registry = AddressRegistry::new();

            let result = registry.register_virtual_master(
                master,
                IAddressRegistry::registerVirtualMasterCall { salt: bad_salt },
            );
            assert_eq!(
                result,
                Err(AddrRegistryError::proof_of_work_failed().into())
            );

            Ok(())
        })
    }

    #[test]
    fn test_register_rejects_zero_address() -> eyre::Result<()> {
        with_storage(TempoHardfork::T2, || {
            let mut registry = AddressRegistry::new();

            let result = registry.register_virtual_master(
                Address::ZERO,
                IAddressRegistry::registerVirtualMasterCall {
                    salt: FixedBytes::ZERO,
                },
            );
            assert_eq!(
                result,
                Err(AddrRegistryError::invalid_master_address().into())
            );

            Ok(())
        })
    }

    #[test]
    fn test_register_rejects_virtual_address_as_master() -> eyre::Result<()> {
        with_storage(TempoHardfork::T2, || {
            let mut registry = AddressRegistry::new();

            let result = registry.register_virtual_master(
                Address::new_virtual(MasterId::ZERO, UserTag::ZERO),
                IAddressRegistry::registerVirtualMasterCall {
                    salt: FixedBytes::ZERO,
                },
            );
            assert_eq!(
                result,
                Err(AddrRegistryError::invalid_master_address().into())
            );

            Ok(())
        })
    }

    #[test]
    fn test_register_rejects_tip20_address_as_master() -> eyre::Result<()> {
        let mut storage = HashMapStorageProvider::new_with_spec(1, TempoHardfork::T2);
        let tip20_addr = crate::PATH_USD_ADDRESS;

        StorageCtx::enter(&mut storage, || {
            let mut registry = AddressRegistry::new();

            let result = registry.register_virtual_master(
                tip20_addr,
                IAddressRegistry::registerVirtualMasterCall {
                    salt: FixedBytes::ZERO,
                },
            );
            assert_eq!(
                result,
                Err(AddrRegistryError::invalid_master_address().into())
            );

            Ok(())
        })
    }

    #[test]
    fn test_register_duplicate_reverts_with_collision() -> eyre::Result<()> {
        let mut storage = HashMapStorageProvider::new_with_spec(1, TempoHardfork::T2);
        let (master, salt) = (VIRTUAL_MASTER, VIRTUAL_SALT.into());

        StorageCtx::enter(&mut storage, || {
            let mut registry = AddressRegistry::new();

            // First registration succeeds
            registry.register_virtual_master(
                master,
                IAddressRegistry::registerVirtualMasterCall { salt },
            )?;

            // Second registration with same (address, salt) reverts
            let result = registry.register_virtual_master(
                master,
                IAddressRegistry::registerVirtualMasterCall { salt },
            );
            assert!(matches!(
                result.unwrap_err(),
                TempoPrecompileError::AddrRegistryError(AddrRegistryError::MasterIdCollision(_))
            ));

            Ok(())
        })
    }

    #[test]
    fn test_is_virtual_address() {
        assert!(!Address::random().is_virtual());
        assert!(Address::new_virtual(MasterId::random(), UserTag::random()).is_virtual());
    }

    #[test]
    fn test_decode_virtual_address() {
        let mid = MasterId::random();
        let tag = UserTag::random();
        let addr = Address::new_virtual(mid, tag);

        let (master_id, user_tag) = addr.decode_virtual().unwrap();
        assert_eq!(master_id, mid);
        assert_eq!(user_tag, tag);

        assert!(Address::random().decode_virtual().is_none());
    }

    #[test]
    fn test_resolve_recipient_non_virtual() -> eyre::Result<()> {
        let mut storage = HashMapStorageProvider::new_with_spec(1, TempoHardfork::T2);
        let normal_addr = Address::random();

        StorageCtx::enter(&mut storage, || {
            let registry = AddressRegistry::new();

            let resolved = registry.resolve_recipient(normal_addr)?;
            assert_eq!(resolved, normal_addr);

            Ok(())
        })
    }

    #[test]
    fn test_resolve_recipient_virtual_unregistered_reverts() -> eyre::Result<()> {
        let mut storage = HashMapStorageProvider::new_with_spec(1, TempoHardfork::T3);
        let virtual_addr = Address::new_virtual(MasterId::ZERO, UserTag::ZERO);

        StorageCtx::enter(&mut storage, || {
            let registry = AddressRegistry::new();

            let result = registry.resolve_recipient(virtual_addr);
            assert_eq!(
                result,
                Err(AddrRegistryError::virtual_address_unregistered().into())
            );

            Ok(())
        })
    }

    #[test]
    fn test_resolve_recipient_virtual_registered() -> eyre::Result<()> {
        let mut storage = HashMapStorageProvider::new_with_spec(1, TempoHardfork::T3);
        let (master, salt) = (VIRTUAL_MASTER, VIRTUAL_SALT.into());

        StorageCtx::enter(&mut storage, || {
            let mut registry = AddressRegistry::new();

            let master_id = registry.register_virtual_master(
                master,
                IAddressRegistry::registerVirtualMasterCall { salt },
            )?;

            let virtual_addr = Address::new_virtual(master_id, fixed_bytes!("010203040506"));

            let resolved = registry.resolve_recipient(virtual_addr)?;
            assert_eq!(resolved, master);

            Ok(())
        })
    }

    #[test]
    fn test_resolve_virtual_address_view() -> eyre::Result<()> {
        let mut storage = HashMapStorageProvider::new_with_spec(1, TempoHardfork::T3);
        let (master, salt) = (VIRTUAL_MASTER, VIRTUAL_SALT.into());

        StorageCtx::enter(&mut storage, || {
            let mut registry = AddressRegistry::new();

            // Non-virtual → zero
            assert_eq!(
                registry.resolve_virtual_address(Address::random())?,
                Address::ZERO
            );

            // Unregistered virtual → zero
            let unregistered = Address::new_virtual(MasterId::ZERO, UserTag::ZERO);
            assert_eq!(
                registry.resolve_virtual_address(unregistered)?,
                Address::ZERO
            );

            // Registered virtual → master
            let master_id = registry.register_virtual_master(
                master,
                IAddressRegistry::registerVirtualMasterCall { salt },
            )?;
            let virtual_addr = Address::new_virtual(master_id, fixed_bytes!("aabbccddeeff"));
            assert_eq!(registry.resolve_virtual_address(virtual_addr)?, master);

            Ok(())
        })
    }

    #[test]
    fn test_resolve_recipient_pre_t3_returns_literal() -> eyre::Result<()> {
        let mut storage = HashMapStorageProvider::new_with_spec(1, TempoHardfork::T2);
        let virtual_addr = Address::new_virtual(MasterId::ZERO, UserTag::ZERO);

        StorageCtx::enter(&mut storage, || {
            let registry = AddressRegistry::new();
            assert_eq!(registry.resolve_recipient(virtual_addr)?, virtual_addr);
            Ok(())
        })
    }

    #[test]
    fn test_is_valid_master_address() {
        assert!(!Address::ZERO.is_valid_master(TempoHardfork::T15));
        assert!(
            !Address::new_virtual(MasterId::ZERO, UserTag::ZERO)
                .is_valid_master(TempoHardfork::T15)
        );
        assert!(!crate::PATH_USD_ADDRESS.is_valid_master(TempoHardfork::T15));
        assert!(Address::repeat_byte(0x42).is_valid_master(TempoHardfork::T15));
    }
}
