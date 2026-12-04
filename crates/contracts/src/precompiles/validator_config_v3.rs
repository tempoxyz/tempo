pub use IValidatorConfigV3::{
    IValidatorConfigV3Errors as ValidatorConfigV3Error,
    IValidatorConfigV3Events as ValidatorConfigV3Event,
};

crate::sol! {
    /// Post-quantum Validator Config V3 interface for managing consensus validators with
    /// append-only, delete-once semantics and first-class ML-DSA-65 public keys.
    ///
    /// Each validator registers both an Ed25519 identity key (`publicKey`, 32 bytes) and an
    /// independent FIPS 204 ML-DSA-65 consensus/P2P key (`mlDsaPublicKey`, 1952 bytes).
    /// Both `addValidator` and `rotateValidator` require proof-of-possession signatures from
    /// both keys, and both keys are globally unique across all validators (including deactivated).
    /// Live networks can migrate validators from V2 via `migrateValidator` + `initializeIfMigrated`,
    /// attaching each validator's ML-DSA-65 key with an ML-DSA-65 proof-of-possession signature.
    #[derive(Debug, PartialEq, Eq)]
    #[sol(abi)]
    interface IValidatorConfigV3 {
        /// Validator information
        struct Validator {
            bytes32 publicKey;
            bytes mlDsaPublicKey;
            address validatorAddress;
            string ingress;
            string egress;
            address feeRecipient;
            uint64 index;
            uint64 addedAtHeight;
            uint64 deactivatedAtHeight;
        }

        // =====================================================================
        // View functions
        // =====================================================================

        /// Get only active validators (deactivatedAtHeight == 0)
        function getActiveValidators() external view returns (Validator[] memory validators);

        /// Get the block height at which the contract was initialized
        function getInitializedAtHeight() external view returns (uint64);

        /// Get the contract owner
        function owner() external view returns (address);

        /// Get total count of validators ever added (including deactivated)
        function validatorCount() external view returns (uint64);

        /// Get validator by index
        function validatorByIndex(uint64 index) external view returns (Validator memory);

        /// Get validator by address
        function validatorByAddress(address validatorAddress) external view returns (Validator memory);

        /// Get validator by Ed25519 identity public key
        function validatorByPublicKey(bytes32 publicKey) external view returns (Validator memory);

        /// Get validator by ML-DSA-65 public key
        function validatorByMlDsaPublicKey(bytes calldata mlDsaPublicKey) external view returns (Validator memory);

        /// Get the epoch for next network identity rotation
        function getNextNetworkIdentityRotationEpoch() external view returns (uint64);

        /// Check if V3 has been initialized
        function isInitialized() external view returns (bool);

        // =====================================================================
        // Mutate functions
        // =====================================================================

        /// Add a new validator (owner only) with Ed25519 + ML-DSA-65 proof-of-possession signatures
        function addValidator(
            address validatorAddress,
            bytes32 publicKey,
            bytes calldata mlDsaPublicKey,
            string calldata ingress,
            string calldata egress,
            address feeRecipient,
            bytes calldata signature,
            bytes calldata mlDsaSignature
        ) external returns (uint64 index);

        /// Deactivate a validator (owner or validator)
        function deactivateValidator(uint64 idx) external;

        /// Rotate a validator to new Ed25519 + ML-DSA-65 keys (owner or validator)
        function rotateValidator(
            uint64 idx,
            bytes32 publicKey,
            bytes calldata mlDsaPublicKey,
            string calldata ingress,
            string calldata egress,
            bytes calldata signature,
            bytes calldata mlDsaSignature
        ) external;

        /// Update fee recipient (owner or validator)
        function setFeeRecipient(
            uint64 idx,
            address feeRecipient
        ) external;

        /// Update IP addresses (owner or validator)
        function setIpAddresses(
            uint64 idx,
            string calldata ingress,
            string calldata egress
        ) external;

        /// Transfer validator ownership to new address (owner or validator)
        function transferValidatorOwnership(
            uint64 idx,
            address newAddress
        ) external;

        /// Transfer contract ownership (owner only)
        function transferOwnership(address newOwner) external;

        /// Set the epoch for next network identity rotation (owner only)
        function setNetworkIdentityRotationEpoch(uint64 epoch) external;

        /// Migrate a single active validator from V2 to V3 with its ML-DSA-65 key (owner only)
        function migrateValidator(
            uint64 idx,
            bytes calldata mlDsaPublicKey,
            bytes calldata mlDsaSignature
        ) external;

        /// Initialize V3 after migrating all active V2 validators (owner only)
        function initializeIfMigrated() external;

        // =====================================================================
        // Events
        // =====================================================================

        event ValidatorAdded(
            uint64 indexed index,
            address indexed validatorAddress,
            bytes32 publicKey,
            bytes32 mlDsaPublicKeyHash,
            string ingress,
            string egress,
            address feeRecipient
        );
        event ValidatorDeactivated(uint64 indexed index, address indexed validatorAddress);
        event ValidatorRotated(
            uint64 indexed index,
            uint64 indexed deactivatedIndex,
            address indexed validatorAddress,
            bytes32 oldPublicKey,
            bytes32 newPublicKey,
            bytes32 oldMlDsaPublicKeyHash,
            bytes32 newMlDsaPublicKeyHash,
            string ingress,
            string egress,
            address caller
        );
        event FeeRecipientUpdated(uint64 indexed index, address feeRecipient, address caller);
        event IpAddressesUpdated(uint64 indexed index, string ingress, string egress, address caller);
        event ValidatorOwnershipTransferred(uint64 indexed index, address indexed oldAddress, address indexed newAddress, address caller);
        event OwnershipTransferred(address indexed oldOwner, address indexed newOwner);
        event ValidatorMigrated(uint64 indexed index, address indexed validatorAddress, bytes32 publicKey, bytes32 mlDsaPublicKeyHash);
        event NetworkIdentityRotationEpochSet(uint64 indexed previousEpoch, uint64 indexed nextEpoch);
        event Initialized(uint64 height);

        // =====================================================================
        // Errors
        // =====================================================================

        error AlreadyInitialized();
        error IngressAlreadyExists(string ingress);
        error EmptyV2ValidatorSet();
        error InvalidMigrationIndex();
        error InvalidIp(string input, string reason);
        error InvalidOwner();
        error InvalidPublicKey();
        error InvalidMlDsaPublicKey();
        error InvalidSignature();
        error InvalidSignatureFormat();
        error InvalidMlDsaSignature();
        error InvalidMlDsaSignatureFormat();
        error InvalidValidatorAddress();
        error MigrationNotComplete();
        error NotInitialized();
        error NotIp(string input, string backtrace);
        error NotIpPort(string input, string backtrace);
        error PublicKeyAlreadyExists();
        error MlDsaPublicKeyAlreadyExists();
        error Unauthorized();
        error AddressAlreadyHasValidator();
        error ValidatorAlreadyDeactivated();
        error ValidatorNotFound();
    }
}
