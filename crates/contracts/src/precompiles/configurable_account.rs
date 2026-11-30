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

        /// A TIP-1183 recovery owner: never an owner, it can only install a pre-announced update.
        struct RecoveryOwner {
            address owner;
            uint8 weight;
            uint32 delay;
        }

        /// A TIP-1183 recovery set. The empty set, with `cancelThreshold` 0, clears recovery.
        struct RecoverySet {
            uint8 cancelThreshold;
            RecoveryOwner[] owners;
        }

        event ConfigurableAccountConfigUpdated(
            address indexed account,
            bytes32 salt,
            uint64 version,
            uint8 threshold,
            ConfigurableAccountOwner[] owners
        );

        event AccountUpgraded(
            address indexed account,
            bytes32 indexed commitment,
            bytes32 salt,
            uint8 threshold,
            ConfigurableAccountOwner[] owners
        );

        event RecoverySetUpdated(
            address indexed account,
            uint64 epoch,
            bytes32 commitment,
            uint8 cancelThreshold,
            RecoveryOwner[] owners
        );

        event RecoveryRequested(
            address indexed account,
            address indexed owner,
            bytes32 indexed target,
            uint64 version,
            uint64 epoch,
            uint64 activatesAt,
            uint64 nonce
        );

        event RecoveryCancelled(address indexed account, address indexed owner, uint64 version, uint64 nonce);

        event RecoveryApplied(address indexed account, address indexed owner, bytes32 indexed target, uint64 version);

        function deriveAccount(bytes32 salt, uint8 threshold, ConfigurableAccountOwner[] calldata owners)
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

        /// Replaces `msg.sender`'s recovery set and ends every live request (TIP-1183).
        /// Same authority as `updateConfig`.
        function setRecoverySet(ConfigurableAccountConfig calldata current, RecoverySet calldata recovery) external;
        /// Announces `target` for recovery owner `owner` and starts its delay (TIP-1183).
        function requestRecovery(
            address account,
            ConfigurableAccountConfig calldata current,
            RecoverySet calldata recovery,
            address owner,
            bytes32 target,
            bytes calldata signature
        ) external returns (uint64 activatesAt);
        /// Cancels `owner`'s live request, by the account's own quorum or by owner signatures (TIP-1183).
        function cancelRecovery(
            address account,
            ConfigurableAccountConfig calldata current,
            address owner,
            bytes[] calldata approvals
        ) external;
        /// Installs the target of `owner`'s ready request (TIP-1183).
        function applyRecovery(
            address account,
            ConfigurableAccountConfig calldata current,
            RecoverySet calldata recovery,
            address owner,
            uint8 threshold,
            ConfigurableAccountOwner[] calldata owners,
            bytes[] calldata approvals
        ) external;
        /// Returns the account's recovery commitment, cancel threshold, largest recovery weight and epoch.
        function getRecoverySet(address account)
            external
            view
            returns (bytes32 commitment, uint8 cancelThreshold, uint8 maxWeight, uint64 epoch);
        /// Returns `owner`'s request record. It is live when `version` and `epoch` match the account's
        /// current configuration version and recovery epoch and `activatesAt` is nonzero.
        function getRecoveryRequest(address account, address owner)
            external
            view
            returns (uint64 version, uint64 epoch, uint64 activatesAt, uint64 nonce, bytes32 target);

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
        error InvalidRecoverySet();
        error RecoveryNotConfigured();
        error NotRecoveryOwner();
        error InvalidRecoveryTarget();
        error RecoveryExists();
        error NoRecovery();
        error RecoveryNotReady();
        error RecoveryTargetMismatch();
        error InvalidRecoverySignature();
        error InvalidRecoveryApproval();
        error RecoveryWeightBelowThreshold();
        error RecoveryConstraintViolated();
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
