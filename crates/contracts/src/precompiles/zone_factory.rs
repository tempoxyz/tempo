use crate::zones::{
    T13_ZONE_MESSENGER_RUNTIME, T13_ZONE_PORTAL_RUNTIME, T13_ZONE_VERIFIER_RUNTIME,
    T14_ZONE_PORTAL_RUNTIME, T15_ZONE_PORTAL_RUNTIME, T16_ZONE_PORTAL_RUNTIME,
    T16_ZONE_VERIFIER_RUNTIME, ZONE_MESSENGER_RUNTIME, ZONE_PORTAL_RUNTIME, ZONE_VERIFIER_RUNTIME,
};
use alloy_primitives::{Address, Bytes, FixedBytes, U256, address, fixed_bytes};

pub use crate::zones::ZonePortal::{
    Capability as ZonePortalCapability, Role as ZonePortalRole, ZonePortalEvents as ZonePortalEvent,
};
pub use IZoneFactory::{
    IZoneFactoryErrors as ZoneFactoryError, IZoneFactoryEvents as ZoneFactoryEvent,
};

/// Maximum number of sequencers in a Zone's active sequencer set.
pub const MAX_SEQUENCERS: usize = 8;

/// Prefix of protocol-managed ZonePortal addresses.
pub const ZONE_PORTAL_PREFIX: FixedBytes<12> = fixed_bytes!("5AD000000000000000000000");

/// Native TIP-1091 ZoneFactory precompile address.
pub const ZONE_FACTORY_ADDRESS: Address = address!("0x5AF2000000000000000000000000000000000000");

/// Initial ZoneFactory owner installed by the T10 activation.
pub const INITIAL_FACTORY_OWNER: Address = address!("0xaF571FD4B3AD43a5807A5E58bFb25ea1aB327A14");

/// Protocol-managed shared ZonePortal implementation address.
pub const ZONE_PORTAL_IMPL_ADDRESS: Address =
    address!("0x5AD1000000000000000000000000000000000000");

/// Protocol-managed Zone verifier address.
pub const ZONE_VERIFIER_ADDRESS: Address = address!("0x5A56000000000000000000000000000000000000");

/// Protocol-managed shared ZoneMessenger address.
pub const ZONE_MESSENGER_ADDRESS: Address = address!("0x5A4D000000000000000000000000000000000000");

/// One account installed as part of the native ZoneFactory state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InitialZoneFactoryAccount {
    /// Account address.
    pub address: Address,
    /// Runtime bytecode.
    pub code: Bytes,
    /// Optional initial storage slot and value.
    pub storage: Option<(U256, U256)>,
}

/// Returns the initial packed ZoneFactory configuration for the given owner.
pub fn initial_zone_factory_config(owner: Address) -> U256 {
    U256::ONE | (U256::from_be_slice(owner.as_slice()) << u32::BITS)
}

/// Returns the complete native ZoneFactory state for the given owner.
pub fn initial_zone_factory_state(owner: Address) -> [InitialZoneFactoryAccount; 4] {
    [
        InitialZoneFactoryAccount {
            address: ZONE_FACTORY_ADDRESS,
            code: Bytes::from_static(&[0xef]),
            storage: Some((U256::ZERO, initial_zone_factory_config(owner))),
        },
        InitialZoneFactoryAccount {
            address: ZONE_PORTAL_IMPL_ADDRESS,
            code: ZONE_PORTAL_RUNTIME,
            storage: None,
        },
        InitialZoneFactoryAccount {
            address: ZONE_VERIFIER_ADDRESS,
            code: ZONE_VERIFIER_RUNTIME,
            storage: None,
        },
        InitialZoneFactoryAccount {
            address: ZONE_MESSENGER_ADDRESS,
            code: ZONE_MESSENGER_RUNTIME,
            storage: None,
        },
    ]
}

/// Returns the native ZoneFactory state with the T13 shared runtimes.
pub fn t13_zone_factory_state(owner: Address) -> [InitialZoneFactoryAccount; 4] {
    let [factory, _, _, _] = initial_zone_factory_state(owner);
    [
        factory,
        InitialZoneFactoryAccount {
            address: ZONE_PORTAL_IMPL_ADDRESS,
            code: T13_ZONE_PORTAL_RUNTIME,
            storage: None,
        },
        InitialZoneFactoryAccount {
            address: ZONE_VERIFIER_ADDRESS,
            code: T13_ZONE_VERIFIER_RUNTIME,
            storage: None,
        },
        InitialZoneFactoryAccount {
            address: ZONE_MESSENGER_ADDRESS,
            code: T13_ZONE_MESSENGER_RUNTIME,
            storage: None,
        },
    ]
}

/// Returns the native ZoneFactory state with the T14 shared runtimes.
///
/// Accounts are ordered as factory, portal implementation, verifier, and messenger.
pub fn t14_zone_factory_state(owner: Address) -> [InitialZoneFactoryAccount; 4] {
    let [factory, mut portal, verifier, messenger] = t13_zone_factory_state(owner);
    portal.code = T14_ZONE_PORTAL_RUNTIME;
    [factory, portal, verifier, messenger]
}

/// Returns the native ZoneFactory state with the T15 shared runtimes.
///
/// T15 replaces only the portal runtime; the verifier and messenger keep their T13 code. The T15
/// portal keeps T14's pause-gated refund claims.
pub fn t15_zone_factory_state(owner: Address) -> [InitialZoneFactoryAccount; 4] {
    let [factory, _, verifier, messenger] = t13_zone_factory_state(owner);
    [
        factory,
        InitialZoneFactoryAccount {
            address: ZONE_PORTAL_IMPL_ADDRESS,
            code: T15_ZONE_PORTAL_RUNTIME,
            storage: None,
        },
        verifier,
        messenger,
    ]
}

/// Returns the native ZoneFactory state with the T16 shared runtimes.
///
/// T16 replaces the portal and verifier runtimes with TIP-1210's `genesisVerified` bit and
/// `verifyGenesis`; the messenger keeps its T13 code. Calls to the verifier run the native
/// precompile from T13, so its runtime only mirrors the Solidity reference.
pub fn t16_zone_factory_state(owner: Address) -> [InitialZoneFactoryAccount; 4] {
    let [factory, mut portal, mut verifier, messenger] = t15_zone_factory_state(owner);
    portal.code = T16_ZONE_PORTAL_RUNTIME;
    verifier.code = T16_ZONE_VERIFIER_RUNTIME;
    [factory, portal, verifier, messenger]
}

crate::sol! {
    /// Zone metadata recorded by the native factory.
    #[derive(Debug, PartialEq, Eq)]
    struct ZoneInfo {
        uint32 zoneId;
        address portal;
        bool accessMode;
        bool gatewayMode;
        address admin;
        address[] sequencers;
        uint8 threshold;
        address verifier;
        string rpcUrl;
    }

    /// Native ZoneFactory ABI from TIP-1091.
    #[derive(Debug, PartialEq, Eq)]
    #[sol(abi)]
    interface IZoneFactory {
        struct CreateZoneParams {
            address initialToken;
            bool accessMode;
            bool gatewayMode;
            address[] allowedAccounts;
            address[] zoneGateways;
            address admin;
            address[] sequencers;
            uint8 threshold;
            string rpcUrl;
        }

        event OwnershipTransferred(address indexed previousOwner, address indexed newOwner);

        event ZoneCreated(
            uint32 indexed zoneId,
            address indexed portal,
            address initialToken,
            bool accessMode,
            bool gatewayMode,
            address admin,
            address[] sequencers,
            uint8 threshold,
            address verifier
        );

        error InvalidToken();
        error TokenTransferPolicyNotSet();
        error InvalidClosedLoopConfig();
        error NotOwner();
        error InvalidAdmin();
        error InvalidSequencerSet();
        error AlreadyInitialized();
        error TokenMetadataTooLong();

        function owner() external view returns (address);
        function transferOwnership(address newOwner) external;
        function createZone(CreateZoneParams calldata params)
            external
            returns (uint32 zoneId, address portal);
        function nextZoneId() external view returns (uint32);
        function zones(uint32 id) external view returns (ZoneInfo memory info);
        function isZonePortal(address portal) external view returns (bool);
    }
}
