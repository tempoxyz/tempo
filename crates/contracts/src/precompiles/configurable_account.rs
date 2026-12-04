pub use IConfigurableAccount::{
    IConfigurableAccountErrors as ConfigurableAccountError,
    IConfigurableAccountEvents as ConfigurableAccountEvent,
};

sol! {
    /// Configurable account precompile.
    #[derive(Debug, PartialEq, Eq)]
    #[sol(abi)]
    interface IConfigurableAccount {
        struct ConfigurableAccountOwner {
            address owner;
            uint8 weight;
        }

        struct ConfigurableAccountConfig {
            bytes32 salt;
            uint64 version;
            uint8 threshold;
            ConfigurableAccountOwner[] owners;
        }

        struct ConfigurableAccountOwnerV1 {
            bytes32 ownerId;
            uint8 weight;
        }

        event ConfigurableAccountConfigUpdated(
            address indexed account,
            bytes32 salt,
            uint64 version,
            uint8 threshold,
            ConfigurableAccountOwner[] owners
        );

        event ConfigurableAccountConfigV1Updated(
            address indexed account,
            bytes32 indexed commitment,
            bytes32 salt,
            uint64 version,
            uint8 threshold,
            ConfigurableAccountOwnerV1[] owners
        );

        event AccountUpgraded(
            address indexed account,
            bytes32 indexed commitment,
            bytes32 salt,
            uint8 threshold,
            ConfigurableAccountOwner[] owners
        );

        event AccountV1Upgraded(
            address indexed account,
            bytes32 indexed commitment,
            bytes32 salt,
            uint8 threshold,
            ConfigurableAccountOwnerV1[] owners
        );

        function deriveAccount(bytes32 salt, uint8 threshold, ConfigurableAccountOwner[] calldata owners)
            external
            pure
            returns (address account);
        /// Derives the address of a TIP-1190 `configV1` account from its initial configuration.
        function deriveAccountV1(bytes32 salt, uint8 threshold, ConfigurableAccountOwnerV1[] calldata owners)
            external
            pure
            returns (address account);
        function getConfigCommitment(address account) external view returns (bytes32 commitment);
        function updateConfig(
            ConfigurableAccountConfig calldata current,
            uint8 threshold,
            ConfigurableAccountOwner[] calldata owners
        ) external;
        /// Migrates `msg.sender` using `threshold` and sorted `owners`, returning the stored hash.
        /// Only a top-level call in a direct primitive-root transaction may invoke it.
        function upgradeAccount(uint8 threshold, ConfigurableAccountOwner[] calldata owners)
            external
            returns (bytes32 commitment);
        /// Replaces `msg.sender`'s configuration, RLP-encoded in `current` (either format), with
        /// the next version of a `configV1` configuration (TIP-1190).
        function updateConfigV1(
            bytes calldata current,
            uint8 threshold,
            ConfigurableAccountOwnerV1[] calldata owners
        ) external;
        /// Migrates `msg.sender` to a `configV1` configuration (TIP-1190), like `upgradeAccount`.
        function upgradeAccountV1(uint8 threshold, ConfigurableAccountOwnerV1[] calldata owners)
            external
            returns (bytes32 commitment);

        error InvalidAccount();
        error InvalidConfig();
        error InvalidThreshold();
        error InvalidConfigurableAccountOwner();
        error InvalidWeight();
        error TooManyOwners();
        error DuplicateOwner();
        error InvalidOwnerOrder();
        error UnauthorizedConfigurableAccountCaller();
        error PrimitiveRootRequired();
        error UpgradeMustBeDirectCall();
        error AccountAlreadyConfigurable();
        error AccountHasCode();
        error UnsupportedOnZone();
    }
}

sol! {
    /// Read-only methods executed at every registered configurable account address.
    interface IConfigurableAccountShim {
        /// Returns the ERC-1271 magic value for a valid current-owner witness.
        function isValidSignature(bytes32 hash, bytes calldata signature) external view returns (bytes4);

        /// Accepts ERC-721 safe transfers and safe mints.
        function onERC721Received(address operator, address from, uint256 tokenId, bytes calldata data)
            external view returns (bytes4);
    }
}
