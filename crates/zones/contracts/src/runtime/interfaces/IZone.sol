// SPDX-License-Identifier: MIT
pragma solidity ^0.8.13;

// Protocol-managed ZoneFactory precompile defined by TIP-1091.
address constant ZONE_FACTORY_ADDRESS = 0x5aF2000000000000000000000000000000000000;
bytes12 constant ZONE_PORTAL_PREFIX = 0x5AD000000000000000000000;
address constant ZONE_PORTAL_IMPL_ADDRESS = 0x5AD1000000000000000000000000000000000000;
address constant ZONE_VERIFIER_ADDRESS = 0x5a56000000000000000000000000000000000000;
address constant ZONE_MESSENGER_ADDRESS = 0x5A4d000000000000000000000000000000000000;

/// @notice Mutually exclusive authorization role assigned to a Tempo account.
enum Role {
    None,
    Sequencer,
    Account,
    CallbackGateway,
    PauseGuardian
}

/// @notice Independently abdicated Portal configuration surfaces.
enum Capability {
    PausePortal,
    AccessPolicy
}

/// @title IZoneToken
/// @notice Interface for the zone's zone token (TIP-20 with mint/burn for system)
interface IZoneToken {

    function mint(address to, uint256 amount) external;

    function burn(uint256 amount) external;

    function initialize(
        address admin,
        string calldata name,
        string calldata symbol,
        string calldata currency,
        address quoteToken,
        address policyAdmin
    )
        external;

    function ISSUER_ROLE() external view returns (bytes32);

    function grantRole(bytes32 role, address account) external;

    function transfer(address to, uint256 amount) external returns (bool);

    function transferFrom(address from, address to, uint256 amount) external returns (bool);

    function balanceOf(address account) external view returns (uint256);

}

/// @notice Common types for the Zone protocol
struct ZoneInfo {
    uint32 zoneId;
    address portal;
    bool accessMode; // creation-time enforcement flag; query the portal for the current value
    bool gatewayMode; // creation-time enforcement flag; query the portal for the current value
    address admin;
    address[] sequencers;
    uint8 threshold;
    address verifier;
    string rpcUrl;
}

/// @notice Block transition for zone batch proofs
/// @dev Uses block hash instead of state root to commit to full block structure
///      (includes state root, transactions root, receipts root, etc.)
struct BlockTransition {
    bytes32 prevBlockHash;
    bytes32 nextBlockHash;
}

/// @notice Deposit queue transition inputs/outputs for batch proofs
/// @dev The proof reads currentDepositQueueHash from Tempo state to validate
///      that nextProcessedHash equals currentDepositQueueHash.
///      The deposit numbers mirror the hash chain for easy status checking:
///      a deposit with number N is confirmed once lastProcessedDepositNumber >= N.
struct DepositQueueTransition {
    bytes32 prevProcessedHash; // where proof starts (verified against zone state)
    bytes32 nextProcessedHash; // where zone processed up to (proof output)
    uint64 prevDepositNumber; // deposit counter at prevProcessedHash
    uint64 nextDepositNumber; // deposit counter at nextProcessedHash
}

/// @notice Processed prefix transition for the portal's append-only enabled-token array.
struct TokenEnablementTransition {
    uint64 prevProcessedTokenCount;
    uint64 nextProcessedTokenCount;
}

/// @notice Deposit-queue checkpoint stored every `DEPOSITS_PER_BUCKET` entries.
/// @dev Checkpoint `j` covers entry `depositBucketBase + j * DEPOSITS_PER_BUCKET`.
struct DepositBucket {
    /// Queue hash through the checkpoint entry
    bytes32 hash;
}

/// @notice Deposit type discriminator for the unified deposit queue
/// @dev Used in hash chain: keccak256(abi.encode(depositType, depositData, prevHash))
enum DepositType {
    WithdrawalBounceBack, // Internal withdrawal bounce-back entry
    Deposit, // User deposit with hidden recipient and memo
    ZoneVirtual, // TIP-1094 TIP-20 transfer to a zone deposit address (T15)
    SymmetricDeposit, // TIP-1196 deposit with a symmetric encrypted payload (T15)
    Distribution, // TIP-1126 payout to every zone holder of an asset (T17)
    ForcedWithdrawal // TIP-1126 withdrawal of a holder's tokens by the issuer (T17)
}

/// @notice TIP-1196 hidden payload: AES-256-CBC ciphertext of `salt || recipient || memo` and a
///         blinded keccak256 commitment to the recipient and memo.
struct SymmetricPayload {
    bytes32 c0;
    bytes32 c1;
    bytes32 tag;
}

/// @notice TIP-1196 queue entry for a deposit with a symmetric encrypted payload
/// @dev The zone credits only a recipient whose sequencer opening hashes to `payload.tag`.
struct SymmetricDeposit {
    address token; // TIP-20 token being deposited
    address sender; // Depositor
    uint128 amount; // Net of the deposit fee
    address tempoRefundRecipient; // Tempo recipient for a failed-deposit refund
    SymmetricPayload payload;
}

/// @notice TIP-1196 sequencer opening for one SymmetricDeposit, in deposit order
/// @dev `opened == false` bounces the deposit and requires every other field to be zero.
struct SymmetricOpening {
    bool opened;
    uint32 keyVersion; // Proof-covered; not checked by the inbox
    bytes32 blind;
    address recipient;
    bytes32 memo;
}

/// @notice TIP-1094 queue entry for a TIP-20 transfer to a zone deposit address
/// @dev The zone decrypts `destination` to a registered recipient; a failure refunds `originator`.
struct VirtualDeposit {
    address token; // TIP-20 token that was transferred
    address originator; // Debited Tempo account; refunds go here
    uint128 amount; // Net of the deposit fee
    address destination; // The 20-byte zone deposit address
    bool hasMemo; // True only for memo-bearing transfer entrypoints
    bytes32 memo; // Zero when hasMemo is false
}

/// @notice TIP-1126 queue entry for a payout to every zone holder of `asset`
/// @dev The zone cannot refuse it: what it does not hand out goes back to `refundRecipient`.
struct Distribution {
    address asset;
    address payoutToken; // Zero exactly when rate is zero
    uint256 rate; // Payout base units for each asset base unit, scaled by 1e18
    uint256 funding; // Payout tokens the portal pulled from the issuer
    bool cancelAsset; // Whether the zone retires `asset` after the payout
    address refundRecipient; // Receives unused funding and the supply of a cancelled asset
}

/// @notice TIP-1126 queue entry for up to `amount` of the zone balance of `account`
/// @dev The zone cannot refuse it: it pays what `account` holds, up to `amount`, to `to` on Tempo.
struct ForcedWithdrawal {
    address asset;
    address account;
    uint256 amount;
    address to;
}

struct WithdrawalBounceBackDeposit {
    address token; // TIP-20 token being deposited
    address to;
    uint128 amount;
}

/*//////////////////////////////////////////////////////////////
                              DEPOSITS
//////////////////////////////////////////////////////////////*/

/// @notice Deposit payload with recipient and memo encrypted to the sequencer
/// @dev Uses ECIES with secp256k1: ephemeral ECDH + AES-256-GCM
struct DepositPayload {
    bytes32 ephemeralPubkeyX; // Ephemeral public key X coordinate (for ECDH)
    uint8 ephemeralPubkeyYParity; // Y coordinate parity (0x02 or 0x03)
    bytes ciphertext; // AES-256-GCM encrypted (to || memo || padding)
    bytes12 nonce; // GCM nonce
    bytes16 tag; // GCM authentication tag
}

/// @notice User deposit stored in the queue
/// @dev Sender, token, amount, and key index are public; recipient and memo are encrypted.
///      The token identity is public because the portal must escrow the correct token.
///      The keyIndex specifies which encryption key the user used, allowing the prover
///      to look up the correct key for decryption even after key rotations.
struct Deposit {
    address token; // TIP-20 token being deposited (public, for escrow accounting)
    address sender; // Depositor (public, for refunds)
    uint128 amount; // Amount (public, for accounting)
    address tempoRefundRecipient; // Tempo recipient for a failed-deposit refund
    uint256 keyIndex; // Index of encryption key used (specified by depositor)
    DepositPayload encrypted; // Encrypted (to, memo)
}

/// @notice Historical record of an encryption key with its activation block
/// @dev Storage layout per entry (2 slots):
///      slot 0: x (bytes32) — full slot
///      slot 1: yParity (uint8, lowest byte) | activationBlock (uint64, next 8 bytes)
///      WARNING: Do not reorder fields. ZoneInbox._readEncryptionKey() and
///      ZoneInbox._readEncryptionKey() reads these via raw storage slot access.
struct EncryptionKeyEntry {
    bytes32 x; // X coordinate of the public key
    uint8 yParity; // Y coordinate parity (0x02 or 0x03)
    uint64 activationBlock; // Tempo block number when this key became active
}

// Grace period after key rotation during which old keys are still accepted.
// After this period, deposits using the old key are rejected.
// 1 day at 1 second block time = 86400 blocks
uint64 constant ENCRYPTION_KEY_GRACE_PERIOD = 86_400;

/*//////////////////////////////////////////////////////////////
                    UNIFIED DEPOSIT QUEUE TYPES
//////////////////////////////////////////////////////////////*/

/// @notice A deposit entry in the unified queue (for zone-side processing)
/// @dev Used by the sequencer when calling advanceTempo with mixed deposit types.
///      The depositData is ABI-encoded WithdrawalBounceBackDeposit or Deposit depending on type.
struct QueuedDeposit {
    DepositType depositType;
    bytes depositData; // abi.encode(WithdrawalBounceBackDeposit) or abi.encode(Deposit)
    bool rejected;
}

/// @notice Chaum-Pedersen proof for ECDH shared secret derivation
/// @dev Proves knowledge of privSeq such that:
///      - pubSeq = privSeq * G (sequencer's key pair)
///      - sharedSecretPoint = privSeq * ephemeralPub (ECDH computation)
///      Uses Fiat-Shamir heuristic for non-interactive proof.
struct ChaumPedersenProof {
    bytes32 s; // Response: s = r + c * privSeq (mod n)
    bytes32 c; // Challenge: c = hash(G, ephemeralPub, pubSeq, sharedSecretPoint, R1, R2)
}

/// @notice Decryption data provided by the sequencer for deposits
/// @dev Must match 1:1 with user deposits in the queue (in order of appearance).
///      Includes a Chaum-Pedersen proof to verify the shared secret was correctly derived
///      without exposing the sequencer's private key.
///      The sequencer's public key is looked up from the deposit's keyIndex on-chain,
///      so it does not need to be included here.
///      The decrypted (to, memo) are derived on-chain from the AES-GCM decryption and
///      do not need to be supplied by the sequencer.
struct DecryptionData {
    bytes32 sharedSecret; // ECDH shared secret (x-coordinate of privSeq * ephemeralPub)
    uint8 sharedSecretYParity; // Y coordinate parity of the shared secret point (0x02 or 0x03)
    ChaumPedersenProof cpProof; // Proof of correct shared secret derivation
}

/// @notice Token to be activated directly by the ZoneInbox
struct EnabledToken {
    address token;
    string name;
    string symbol;
    string currency;
}

// Default quote token for zone TIP-20 activation.
address constant PATH_USD_ADDRESS = 0x20C0000000000000000000000000000000000000;

// Maximum callback gas a withdrawal may request.
// The processor adds fixed overhead, so this value keeps the outer
// `processWithdrawals` transaction well below a 30M gas L1 block
// limit.
uint64 constant MAX_WITHDRAWAL_CALLBACK_GAS = 10_000_000;

struct Withdrawal {
    address token; // TIP-20 token being withdrawn
    bytes32 senderTag; // keccak256(abi.encodePacked(sender, txHash, fallbackNonce))
    address to; // Tempo recipient
    uint128 amount; // amount to send to recipient (excludes fee)
    bytes32 memo; // user-provided context
    uint64 gasLimit; // max gas for IWithdrawalReceiver callback (0 = no callback)
    uint64 fallbackNonce; // resolves to the zone bounce-back recipient in ZoneOutbox
    bytes callbackData; // calldata for IWithdrawalReceiver (if gasLimit > 0)
    bytes encryptedSender; // optional encrypted (sender, txHash) reveal payload
    uint64 senderOrg; // sender's ZoneIdentity org if revealed (0 = not revealed, org 0 or bounce-back)
}

/// @notice A withdrawal as hashed before T15, without `senderOrg`.
/// @dev Withdrawals in org 0 keep this encoding in the queue hash chain, so withdrawals queued
///      before T15 dequeue unchanged.
struct LegacyWithdrawal {
    address token;
    bytes32 senderTag;
    address to;
    uint128 amount;
    bytes32 memo;
    uint64 gasLimit;
    uint64 fallbackNonce;
    bytes callbackData;
    bytes encryptedSender;
}

struct PendingWithdrawal {
    address token; // TIP-20 token being withdrawn
    address sender; // who initiated the withdrawal on the zone
    bytes32 txHash; // hash of the zone transaction that requested the withdrawal
    address to; // Tempo recipient
    uint128 amount; // amount to send to recipient (excludes fee)
    bytes32 memo; // user-provided context
    uint64 gasLimit; // max gas for IWithdrawalReceiver callback (0 = no callback)
    uint64 fallbackNonce; // resolves to the zone bounce-back recipient in ZoneOutbox
    bytes callbackData; // calldata for IWithdrawalReceiver (if gasLimit > 0)
    bytes revealTo; // optional compressed secp256k1 pubkey for sender reveal encryption; empty from T15
}

/*//////////////////////////////////////////////////////////////
                    ZONE SYSTEM CONTRACTS
//////////////////////////////////////////////////////////////*/

// TempoState predeploy address (0x1c00...0000)
address constant TEMPO_STATE = 0x1C00000000000000000000000000000000000000;

// ZoneInbox system contract address (0x1c00...0001)
address constant ZONE_INBOX = 0x1c00000000000000000000000000000000000001;

// ZoneOutbox system contract address (0x1c00...0002)
address constant ZONE_OUTBOX = 0x1c00000000000000000000000000000000000002;

/*//////////////////////////////////////////////////////////////
                ZONE PORTAL STORAGE SLOT CONSTANTS
//////////////////////////////////////////////////////////////*/

// ZonePortal storage layout:
//   slot 0: admin (address)
//   slot 1: zoneGasRate (uint128) + withdrawalBatchIndex (uint64) [packed]
//   slot 2: blockHash (bytes32)
//   slot 3: currentDepositQueueHash (bytes32)
//   slot 4: depositCount (uint64) + lastProcessedDepositNumber (uint64)
//           + lastSyncedTempoBlockNumber (uint64) + bouncebackGas (uint64) [packed]
//   slot 5: _encryptionKeys (EncryptionKeyEntry[])
//   slot 6: _tokenConfigs (mapping(address => TokenConfig))
//   slot 7: _enabledTokens (address[])
//   slot 8: refunds (mapping(address => mapping(address => uint128)))
//   slot 9: _withdrawalQueue.head
//   slot 10: _withdrawalQueue.tail
//   slot 11: _withdrawalQueue.slots (mapping(uint256 => bytes32))
//   slot 12: rpcUrl (string)
//   slot 13: pendingAdmin (address)
//   slot 14: _withdrawalReentrancyStatus (uint256)
//   slot 15: zoneId (uint32) + messenger (address) [packed]
//   slot 16: verifier (address) + _initialized (bool) + sequencerSetVersion (uint64)
//            + sequencerThreshold (uint8) [packed]
//   slot 17: zoneHeight (uint256)
//   slot 18: _sequencers (address[])
//   slot 19: _reservedSlot19 (available for future use)
//   slot 20: role (mapping(address => Role))
//   slot 21: _isAccessEnforced (bool) + _isGatewayEnforced (bool) [packed]
//   slot 22: maxTempoGasRate (uint128)
//   slot 23: leader (address) + leaderEpoch (uint64) [packed]
//   slot 24: leaderActivationTempoBlock (uint64) + _depositCountBlock (uint64)
//            + _depositsInCurrentBlock (uint64) + _tokenEnableCountBlock (uint64) [packed]
//   slot 25: _tokensEnabledInCurrentBlock (uint64) + pauseExpiry (uint64) [packed]
//   slot 26: tokenEnablementHash (bytes32)
//   slot 27: abdicationEffectiveAt (mapping(Capability => uint64))
//   slot 28: lastProcessedEnabledTokenCount (uint64) + tokenEnablementCursorInitialized (bool)
//            + _identityRegistrar (address) + _identityEnforced (bool) [packed]
//   slot 29: depositBuckets (DepositBucket[])
//   slot 30: depositBucketBase (uint64) + nextDepositBucketToPrune (uint64) [packed]
//   slot 31: _withdrawalLimits (mapping(address => WithdrawalLimit))
//   slot 32: _queuedWithdrawals (mapping(address => QueuedWithdrawals))
//   slot 33: _issuerActions (mapping(address => IssuerActions))
//   slot 34: _issuerPayees (mapping(address => mapping(address => IssuerPayee)))
//
// These constants are the single source of truth for cross-domain reads.
// ZoneInbox and ZoneOutbox use them to read portal state via
// TempoState.readTempoStorageSlot(). If the portal layout changes,
// update these constants and the vm.load regression tests will catch mismatches.
bytes32 constant PORTAL_ADMIN_SLOT = bytes32(uint256(0));
bytes32 constant PORTAL_CURRENT_DEPOSIT_QUEUE_HASH_SLOT = bytes32(uint256(3));
bytes32 constant PORTAL_ENCRYPTION_KEYS_SLOT = bytes32(uint256(5));
bytes32 constant PORTAL_TOKEN_CONFIGS_SLOT = bytes32(uint256(6));
bytes32 constant PORTAL_ENABLED_TOKENS_SLOT = bytes32(uint256(7));
bytes32 constant PORTAL_TOKEN_ENABLEMENT_HASH_SLOT = bytes32(uint256(26));
bytes32 constant PORTAL_PENDING_ADMIN_SLOT = bytes32(uint256(13));
bytes32 constant PORTAL_ROLE_SLOT = bytes32(uint256(20));
bytes32 constant PORTAL_ENFORCEMENT_MODES_SLOT = bytes32(uint256(PORTAL_ROLE_SLOT) + 1);
bytes32 constant PORTAL_MAX_TEMPO_GAS_RATE_SLOT =
    bytes32(uint256(PORTAL_ENFORCEMENT_MODES_SLOT) + 1);
bytes32 constant PORTAL_ACCESS_MODE_SLOT = PORTAL_ENFORCEMENT_MODES_SLOT;
bytes32 constant PORTAL_GATEWAY_MODE_SLOT = PORTAL_ENFORCEMENT_MODES_SLOT;
bytes32 constant PORTAL_LEADER_SLOT = bytes32(uint256(PORTAL_MAX_TEMPO_GAS_RATE_SLOT) + 1);
bytes32 constant PORTAL_PAUSE_SLOT = bytes32(uint256(25));
bytes32 constant PORTAL_LEADER_ACTIVATION_TEMPO_BLOCK_SLOT =
    bytes32(uint256(PORTAL_LEADER_SLOT) + 1);

/// @title IVerifier
/// @notice Interface for zone proof/attestation verification
interface IVerifier {

    /// @notice Verify a batch proof
    /// @dev The proof validates:
    ///      1. Valid state transition from prevBlockHash to nextBlockHash
    ///      2. Zone committed to tempoBlockNumber (via TempoState)
    ///      3. If anchorBlockNumber == tempoBlockNumber: zone's hash matches anchorBlockHash
    ///      4. If anchorBlockNumber > tempoBlockNumber: ancestry chain from tempoBlockNumber to anchorBlockNumber
    ///      5. ZoneOutbox.lastBatch().withdrawalBatchIndex == expectedWithdrawalBatchIndex
    ///      6. ZoneOutbox.lastBatch().withdrawalQueueHash matches withdrawalQueueHash
    ///      7. Deposit processing is correct (validated via Tempo state read inside proof)
    ///      8. The final executed Zone block number equals nextZoneHeight
    /// @param zoneId Unique identifier of the zone whose batch is being verified
    /// @param tempoBlockNumber Block zone committed to (from TempoState)
    /// @param anchorBlockNumber Block whose hash is verified (tempoBlockNumber or recent block)
    /// @param anchorBlockHash Hash of anchorBlockNumber (from EIP-2935)
    /// @param expectedWithdrawalBatchIndex Expected batch index (portal.withdrawalBatchIndex + 1)
    /// @param nextZoneHeight Number of the final executed Zone block
    /// @param blockTransition Zone block hash transition
    /// @param depositQueueTransition Deposit queue processing transition
    /// @param withdrawalQueueHash Withdrawal queue hash chain for this batch (0 if none)
    /// @param verifierConfig Opaque payload for verifier (TEE attestation envelope, etc.)
    /// @param proof Validity proof or TEE attestation
    function verify(
        uint32 zoneId,
        uint64 tempoBlockNumber,
        uint64 anchorBlockNumber,
        bytes32 anchorBlockHash,
        uint64 expectedWithdrawalBatchIndex,
        uint256 nextZoneHeight,
        BlockTransition calldata blockTransition,
        DepositQueueTransition calldata depositQueueTransition,
        TokenEnablementTransition calldata tokenEnablementTransition,
        bytes32 withdrawalQueueHash,
        bytes calldata verifierConfig,
        bytes calldata proof
    )
        external
        view
        returns (bool);

}

/// @title IZoneFactory
/// @notice Interface for creating zones
interface IZoneFactory {

    event OwnershipTransferred(address indexed previousOwner, address indexed newOwner);

    struct CreateZoneParams {
        address initialToken; // first TIP-20 to enable (admin can enable more later)
        bool accessMode; // whether to initially enforce the account allowlist
        bool gatewayMode; // whether to initially enforce callback gateway registration
        address[] allowedAccounts; // initial account allowlist (retained while access is open)
        address[] zoneGateways; // initial withdrawal-and-call implementations
        address admin;
        address[] sequencers;
        uint8 threshold;
        string rpcUrl;
    }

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
    error NotOwner();
    error InvalidAdmin();
    error InvalidSequencerSet();
    error InvalidClosedLoopConfig();
    error AlreadyInitialized();
    error TokenMetadataTooLong();

    /// @notice Returns the account authorized to create zones.
    function owner() external view returns (address);

    /// @notice Transfers zone-creation authority to `newOwner`.
    function transferOwnership(address newOwner) external;

    /// @notice Creates a new zone and deploys its portal contract.
    /// @param params The initial token, admin, sequencer set, threshold, and RPC URL.
    /// @return zoneId The newly assigned zone ID.
    /// @return portal The deployed portal address for the new zone.
    function createZone(CreateZoneParams calldata params)
        external
        returns (uint32 zoneId, address portal);

    /// @notice Returns the next zone ID that will be assigned.
    function nextZoneId() external view returns (uint32);

    /// @notice Returns the stored metadata for a zone.
    function zones(uint32 id) external view returns (ZoneInfo memory info);

    /// @notice Returns whether an address is a portal deployed by this factory.
    /// @param portal The portal address to check.
    /// @return isPortal True if `portal` was created by this factory.
    function isZonePortal(address portal) external view returns (bool);

}

/// @notice Per-token configuration in the portal's token registry
/// @dev enabled is permanent (write-once true); depositsActive can be toggled by admin.
///      Once enabled, withdrawals can never be disabled (non-custodial guarantee).
struct TokenConfig {
    bool enabled; // true once admin enables this token (permanent, irreversible)
    bool depositsActive; // admin can pause/unpause deposits; does not affect withdrawals
}

/// @notice Per-token withdrawal limit enforced by the portal on its payout paths.
/// @dev Capacity refills at maxAmount / period units per second, up to maxAmount. Two slots: the
///      limit, and the capacity that each refill rewrites.
struct WithdrawalLimit {
    uint128 maxAmount; // 0 means no limit; a multiple of period
    uint64 period;
    uint128 available; // capacity as of updatedAt
    uint64 updatedAt; // last refill, Tempo seconds
}

/// @notice A plain withdrawal, deposit bounce-back or TIP-1126 issuer payout waiting in its token
///         queue: what its payout reads. Four slots; zero ones are never written.
struct QueuedWithdrawal {
    address to; // Tempo recipient
    uint64 fallbackNonce; // 0 for a deposit bounce-back or issuer payout
    bool partlyPaid; // the first payment was made and a deposit bounce-back's fee attempted
    bytes32 senderTag; // 0 for a deposit bounce-back or issuer payout
    uint128 remaining; // amount not yet paid
    bytes32 memo; // paid with each installment; an issuer payout's id, 0 for a deposit bounce-back
}

/// @notice Per-token queue of withdrawals waiting for withdrawal-limit capacity.
/// @dev Records between head (inclusive) and tail (exclusive) are unpaid.
struct QueuedWithdrawals {
    uint64 head; // index of the next record to pay
    uint64 tail; // index the next queued record takes
    mapping(uint256 => QueuedWithdrawal) entries;
}

/// @notice TIP-1126 per-asset record of what its issuer did to the zone's holders.
struct IssuerActions {
    bool cancelled; // a distribution retired the asset in this zone; permanent
    uint8 payoutTokenCount; // distinct payout tokens so far, without a cancelling distribution's
    mapping(address payoutToken => bool) isPayoutToken;
}

/// @notice TIP-1126 per-token record of an account that an issuer named as a recipient.
struct IssuerPayee {
    uint128 expected; // most that queued issuer actions can still send; no issuer payout exceeds it
    uint128 owed; // payouts whose transfer failed, paid by claimIssuerPayout
}

/// @title IZonePortal
/// @notice Interface for zone portal on Tempo
interface IZonePortal {

    /// @notice Emitted after a batch is accepted by `submitBatch`.
    /// @dev `withdrawalQueueIndex` is the logical (non-wrapping) withdrawal queue index the
    ///      batch's hash chain was enqueued under, or `NO_QUEUE_INDEX` (`type(uint256).max`)
    ///      when the batch carried no withdrawals. Indexed so off-chain recovery can query
    ///      the event for a specific logical index instead of counting events positionally.
    event BatchSubmitted(
        uint64 indexed withdrawalBatchIndex,
        uint256 indexed withdrawalQueueIndex,
        bytes32 nextProcessedDepositQueueHash,
        bytes32 nextBlockHash,
        bytes32 withdrawalQueueHash,
        uint64 lastProcessedDepositNumber,
        uint64 lastProcessedEnabledTokenCount
    );

    event WithdrawalProcessed(
        address indexed to,
        bytes32 indexed senderTag,
        address token,
        uint128 amount,
        bool callbackSuccess
    );

    event WithdrawalBounceBack(
        bytes32 indexed newCurrentDepositQueueHash,
        uint64 indexed fallbackNonce,
        address token,
        uint128 amount,
        uint64 depositNumber
    );

    /// @notice Emitted when the current admin nominates a new admin (two-step transfer).
    /// @dev A `newAdmin` of address(0) signals cancellation of a pending transfer.
    event AdminTransferStarted(address indexed currentAdmin, address indexed pendingAdmin);
    /// @notice Emitted when a pending admin accepts and the admin role is handed over.
    event AdminTransferred(address indexed previousAdmin, address indexed newAdmin);

    /// @notice Emitted when a deposit is made (recipient/memo not revealed)
    event DepositMade(
        bytes32 indexed newCurrentDepositQueueHash,
        address indexed sender,
        address token,
        uint128 netAmount,
        uint128 fee,
        uint256 keyIndex,
        bytes32 ephemeralPubkeyX,
        uint8 ephemeralPubkeyYParity,
        bytes ciphertext,
        bytes12 nonce,
        bytes16 tag,
        address tempoRefundRecipient,
        uint64 depositNumber
    );

    /// @notice TIP-1094: a TIP-20 transfer to a zone deposit address was queued
    event VirtualDepositMade(
        bytes32 indexed newCurrentDepositQueueHash,
        address indexed originator,
        address token,
        address destination,
        uint128 netAmount,
        uint128 fee,
        uint64 depositNumber,
        bool hasMemo,
        bytes32 memo
    );

    /// @notice TIP-1196: a deposit with a symmetric encrypted payload was queued
    event SymmetricDepositMade(
        bytes32 indexed newCurrentDepositQueueHash,
        address indexed sender,
        address token,
        uint128 netAmount,
        uint128 fee,
        bytes32 c0,
        bytes32 c1,
        bytes32 tag,
        address tempoRefundRecipient,
        uint64 depositNumber
    );

    /// @notice TIP-1094: the admin raised the minimum accepted address key version
    event AddressVersionsRetired(uint8 minimumVersion);

    event DepositBounceBack(
        address indexed tempoRefundRecipient, address token, uint128 amount, uint128 bouncebackFee
    );

    event DepositBounceBackPending(
        address indexed tempoRefundRecipient, address token, uint128 amount, uint128 bouncebackFee
    );

    /// @notice Emitted when a recipient claims a previously-parked bounce-back refund.
    event RefundClaimed(address indexed recipient, address indexed token, uint128 amount);

    /// @notice Emitted when sequencer updates their encryption key
    /// @param x The X coordinate of the new key
    /// @param yParity The Y coordinate parity (0x02 or 0x03)
    /// @param pubkey The address derived from the new key
    /// @param keyIndex The index of this key in the history array
    /// @param activationBlock The Tempo block when this key becomes active
    event SequencerEncryptionKeyUpdated(
        bytes32 x, uint8 yParity, address pubkey, uint256 keyIndex, uint64 activationBlock
    );
    event ZoneGasRateUpdated(uint128 zoneGasRate);
    event MaxTempoGasRateUpdated(uint128 maxTempoGasRate);
    event BouncebackGasUpdated(uint64 bouncebackGas);

    /// @notice Emitted when admin enables a new TIP-20 token for bridging
    event TokenEnabled(address indexed token, string name, string symbol, string currency);

    /// @notice Emitted when admin pauses deposits for a token
    event DepositsPaused(address indexed token);

    /// @notice Emitted when admin resumes deposits for a token
    event DepositsResumed(address indexed token);

    /// @notice Emitted when deposits and withdrawal processing are paused.
    event PortalPaused(address indexed account);

    /// @notice Emitted when the admin resumes deposits and withdrawal processing early.
    event PortalResumed(address indexed account);

    /// @notice Emitted when the admin schedules permanent abdication of a capability.
    event AbdicationScheduled(Capability indexed capability, uint64 effectiveAt);

    /// @notice Emitted when the sequencer updates the zone's operator RPC endpoint
    event RpcUrlUpdated(string rpcUrl);

    /// @notice Emitted when the admin replaces the batch-attestation signer set.
    event SequencerSetUpdated(uint64 indexed nonce, uint8 threshold, address[] sequencers);

    /// @notice Emitted when block-production leadership transitions to a new sequencer.
    /// @dev Zone nodes derive leadership exclusively from finalized observations of this event.
    /// @param previousLeader The leader being replaced (address(0) at initialization).
    /// @param newLeader The individual sequencer address taking over block production.
    /// @param epoch The new monotonic leadership epoch.
    /// @param activationTempoBlock The Tempo block that recorded the transition.
    event LeaderUpdated(
        address indexed previousLeader,
        address indexed newLeader,
        uint64 indexed epoch,
        uint64 activationTempoBlock
    );

    /// @notice Emitted when the independently mutable enforcement flags are initialized or updated.
    event EnforcementModesUpdated(bool accessMode, bool gatewayMode);

    /// @notice Emitted when the ZoneIdentity registrar or enforcement flag changes.
    event IdentityConfigUpdated(address registrar, bool enforced);

    /// @notice Emitted when the admin sets, changes or removes a token's limit.
    event WithdrawalLimitSet(address indexed token, uint128 maxAmount, uint64 period);

    /// @notice Emitted when a main-queue entry is appended to its token queue as a record.
    /// @dev (token, queueIndex) identifies the record. senderTag is the record's: the entry's for a
    ///      plain withdrawal, 0 for a deposit bounce-back or issuer payout.
    event WithdrawalQueued(
        address indexed token,
        uint256 indexed queueIndex,
        address to,
        uint128 amount,
        bytes32 senderTag,
        uint64 fallbackNonce
    );

    /// @notice Emitted each time processQueuedWithdrawals advances a queued record.
    /// @dev paid is the amount that left escrow in this step: 0 when the record bounced back to
    ///      the zone or an issuer payout was parked, and only the bounce-back fee when a deposit
    ///      bounce-back's refund was parked.
    ///      remaining is what the record still waits for, 0 once it is complete.
    event QueuedWithdrawalPaid(
        address indexed token, uint256 indexed queueIndex, uint128 paid, uint128 remaining
    );

    /// @notice TIP-1126: a payout to the zone's holders of `asset` was queued.
    /// @param id Deposit number of the queue entry.
    event DistributionQueued(
        uint256 indexed id,
        address indexed asset,
        address indexed payoutToken,
        address distributor,
        uint256 rate,
        uint256 funding,
        bool cancelAsset,
        address refundRecipient
    );

    /// @notice TIP-1126: an issuer withdrawal from `account` was queued.
    /// @param id Deposit number of the queue entry.
    event ForcedWithdrawalQueued(
        uint256 indexed id,
        address indexed asset,
        address indexed account,
        uint256 amount,
        address to
    );

    /// @notice TIP-1126: part or all of the zone's payout for queue entry `id` was sent or parked.
    /// @dev A payout above the withdrawal limit is sent in installments, so the amounts of one id
    ///      and token add up to the whole payout.
    /// @param paid True if `amount` was sent, false if its transfer failed and it waits for
    ///        claimIssuerPayout.
    event IssuerPayout(
        uint256 indexed id, address indexed token, address indexed to, uint128 amount, bool paid
    );

    /// @notice TIP-1126: `amount` that waited for `to` was sent.
    event IssuerPayoutClaimed(address indexed token, address indexed to, uint128 amount);

    error NotSequencer();
    error NotAdmin();
    error NotPauseAuthority();
    error CapabilityAbdicated(Capability capability);
    error AbdicationAlreadyScheduled(Capability capability);
    error PortalIsPaused();
    error NotFactory();
    error NotSelf();
    error AlreadyInitialized();
    error MustDelegateCall();
    error NotPendingAdmin();
    error InvalidProof();
    error InvalidTempoBlockNumber();
    error CallbackRejected();
    error TransferFailed();
    error ReentrantWithdrawal();
    error EncryptionKeyExpired(uint256 keyIndex, uint64 activationBlock, uint64 supersededAtBlock);
    error InvalidEncryptionKeyIndex(uint256 keyIndex);
    error NoEncryptionKeySet();
    error NoEncryptionKeyAtBlock(uint64 blockNumber);
    error InvalidEphemeralPubkey();
    error InvalidCiphertextLength(uint256 actual, uint256 expected);
    error InvalidProofOfPossession();
    error DepositTooSmall();
    error DepositGasFloorNotMet();
    error TokenEnablementBlockCapacityExceeded(uint64 maximum);
    error TokenMetadataTooLong();
    error GasFeeRateTooHigh();
    error TokenNotEnabled();
    error DepositsNotActive();
    error TokenAlreadyEnabled();
    error TokenTransferPolicyNotSet();
    error TokenEnablementCursorNotInitialized();
    error InvalidBouncebackRecipient();
    error AddressVersionRetired(uint8 version);
    error InvalidVersionRetirement(uint8 minimumVersion);
    error InvalidVirtualDeposit();
    error InvalidDepositTransition();
    error InvalidTokenEnablementTransition();
    error InvalidSequencerSet();
    error SequencerConfigurationUnchanged();
    error InvalidLeader();
    error ActiveLeaderRemoved();
    error LeaderAlreadyUpdatedThisBlock();
    error StaleLeadershipEpoch(uint64 expected, uint64 actual);
    error InvalidQuorumCertificate();
    error InvalidCallbackTarget();
    error CallbackDidNotReturnToZone();
    error AccountNotAllowed(address account);
    error WithdrawalLimitTightened();
    error InvalidWithdrawalLimit();
    error InvalidDistribution();
    error TooManyPayoutTokens();
    error AssetCancelled();
    /// @notice Emitted when an account's portal role is initialized or updated.
    event RoleUpdated(address indexed account, Role prev, Role next);

    function initialize(
        uint32 zoneId,
        address initialToken,
        bool accessMode,
        bool gatewayMode,
        address[] calldata allowedAccounts,
        address[] calldata zoneGateways,
        address messenger,
        address admin,
        address[] calldata sequencers,
        uint8 threshold,
        address verifier,
        string calldata rpcUrl
    )
        external;

    /// @notice Fixed gas value for deposit fee calculation (100,000 gas)
    function FIXED_DEPOSIT_GAS() external view returns (uint64);

    /// @notice Queue entries between consecutive deposit-queue checkpoints.
    function DEPOSITS_PER_BUCKET() external view returns (uint64);

    /// @notice Checkpoints one pruning run may delete.
    function DEPOSIT_BUCKETS_PRUNED_PER_CALL() external view returns (uint64);

    /// @notice Gas a user deposit consumes inside the portal, at least.
    function DEPOSIT_GAS_FLOOR() external view returns (uint256);

    /// @notice Maximum token enablements that may remain outstanding on this portal.
    function MAX_UNPROCESSED_TOKEN_ENABLEMENTS() external view returns (uint64);

    /// @notice Maximum byte length accepted for each bridged token metadata string.
    function MAX_TOKEN_METADATA_BYTES() external view returns (uint256);

    /// @notice Maximum callback gas accepted for withdrawals
    function MAX_WITHDRAWAL_GAS_LIMIT() external view returns (uint64);

    /// @notice Maximum allowed gas fee rate (1e18)
    function MAX_GAS_FEE_RATE() external view returns (uint128);

    function zoneId() external view returns (uint32);

    /// @notice Fixed callback messenger assigned during portal initialization.
    function messenger() external view returns (address);

    /// @notice ZoneIdentity org of the sender of the withdrawal whose callback is running.
    /// @dev Receivers call it on the `sourcePortal` passed to `onWithdrawalReceived`, at any point
    ///      in the callback, including after depositing back. Returns 0 outside a callback, which
    ///      is indistinguishable from org 0: receivers must check that the messenger called them.
    function callbackSenderOrg() external view returns (uint64);

    /// @notice Whether account allowlist enforcement is enabled.
    function isAccessEnforced() external view returns (bool);

    /// @notice Change account allowlist enforcement. Only callable by the admin.
    function setAccessMode(bool enforced) external;

    /// @notice Whether callback gateway registration enforcement is disabled.
    function isGatewayOpen() external view returns (bool);

    /// @notice Change callback gateway enforcement. Only callable by the admin.
    function setGatewayMode(bool enforced) external;

    /// @notice TIP-1094: queue a transfer a canonical TIP-20 already credited to this portal.
    /// @dev Called only by TIP-20 transfer routing; `msg.sender` identifies the token.
    function depositVirtual(
        address originator,
        uint128 grossAmount,
        address destination,
        bool hasMemo,
        bytes32 memo
    )
        external
        returns (bytes32 newCurrentDepositQueueHash);

    /// @notice TIP-1196: deposit with a symmetric encrypted payload (T15+).
    /// @dev Same access, fee, pause, enablement and refund-recipient checks as `deposit`. The
    ///      payload is not checked. Consumes at least DEPOSIT_GAS_FLOOR gas, as `deposit` does.
    function depositSymmetric(
        address token,
        uint128 amount,
        SymmetricPayload calldata payload,
        address tempoRefundRecipient
    )
        external
        returns (bytes32 newCurrentDepositQueueHash);

    /// @notice TIP-1094: lowest address key version still accepted (at least 1).
    function minimumAddressVersion() external view returns (uint8);

    /// @notice TIP-1094: raise the minimum accepted address key version. Only the admin, until
    ///         the AccessPolicy abdication takes effect.
    function retireAddressVersionsBelow(uint8 minimumVersion) external;

    /// @notice Whether the zone enforces ZoneIdentity org edges.
    function isIdentityEnforced() external view returns (bool);

    /// @notice Set the ZoneIdentity registrar and enforcement flag. Only callable by the admin.
    function setIdentityConfig(address registrar, bool enforced) external;

    /// @notice Whether an account has a Portal role.
    function hasRole(address account, Role role) external view returns (bool);

    /// @notice Add or remove an account from closed-loop portal flows.
    function setAllowedAccount(address account, bool allowed) external;

    /// @notice Add or remove a callback gateway.
    function setGateway(address account, bool allowed) external;

    /// @notice Add or remove a pause guardian.
    function setPauseGuardian(address account, bool allowed) external;

    function admin() external view returns (address);

    function pendingAdmin() external view returns (address);

    function zoneGasRate() external view returns (uint128);

    function maxTempoGasRate() external view returns (uint128);

    function bouncebackGas() external view returns (uint64);

    function verifier() external view returns (address);

    function withdrawalBatchIndex() external view returns (uint64);

    function blockHash() external view returns (bytes32);

    function currentDepositQueueHash() external view returns (bytes32);

    function depositCount() external view returns (uint64);

    function lastProcessedDepositNumber() external view returns (uint64);

    /// @notice `depositCount` when checkpoints bootstrapped. Zero before bootstrap.
    function depositBucketBase() external view returns (uint64);

    /// @notice First checkpoint index not yet pruned.
    function nextDepositBucketToPrune() external view returns (uint64);

    /// @notice Checkpoint `index`, zeroed once pruned. Reverts if `index` is out of range.
    function depositBuckets(uint256 index) external view returns (bytes32 hash);

    function lastSyncedTempoBlockNumber() external view returns (uint64);

    function withdrawalQueueHead() external view returns (uint256);

    function withdrawalQueueTail() external view returns (uint256);

    function withdrawalQueueSlot(uint256 queueIndex) external view returns (bytes32);

    /// @notice Configuration nonce for the active sequencer set and threshold.
    function sequencerSetVersion() external view returns (uint64);

    /// @notice Number of distinct registered signatures required for batch settlement.
    function sequencerThreshold() external view returns (uint8);

    /// @notice Highest zone block height accepted with a quorum certificate.
    function zoneHeight() external view returns (uint256);

    /// @notice Whether an account belongs to the active settlement signer set.
    function isSequencer(address account) external view returns (bool);

    /// @notice Number of accounts in the active settlement signer set.
    function sequencerCount() external view returns (uint256);

    /// @notice Return a signer-set member by index.
    function sequencerAt(uint256 index) external view returns (address);

    /// @notice Individual sequencer address of the active block-producing leader.
    function leader() external view returns (address);

    /// @notice Monotonic fencing epoch, incremented exactly once per real leader change.
    function leaderEpoch() external view returns (uint64);

    /// @notice Tempo block number that recorded the most recent leader transition.
    function leaderActivationTempoBlock() external view returns (uint64);

    /// @notice Transfer block-production leadership to another sequencer-set member.
    /// @dev Only callable by the admin or an active sequencer. A call naming the already-active
    ///      leader is a successful no-op so operators can fan the same request out to every node.
    /// @param newLeader The individual sequencer address of the new leader.
    /// @param expectedEpoch The finalized leaderEpoch the caller observed (compare-and-set).
    function setLeader(address newLeader, uint64 expectedEpoch) external;

    /*//////////////////////////////////////////////////////////////
                          TOKEN REGISTRY
    //////////////////////////////////////////////////////////////*/

    /// @notice Check if a token is enabled for bridging (permanent once enabled)
    function isTokenEnabled(address token) external view returns (bool);

    /// @notice Check if deposits are currently active for a token
    function areDepositsActive(address token) external view returns (bool);

    /// @notice Get the token configuration for a specific token
    function tokenConfig(address token) external view returns (TokenConfig memory);

    /// @notice Get the number of enabled tokens
    function enabledTokenCount() external view returns (uint256);

    /// @notice Get the number of enabled tokens confirmed as processed by submitted batches
    function lastProcessedEnabledTokenCount() external view returns (uint64);

    /// @notice Whether the processed enabled-token cursor has been initialized
    function tokenEnablementCursorInitialized() external view returns (bool);

    /// @notice Get an enabled token by index
    function enabledTokenAt(uint256 index) external view returns (address);

    /// @notice Append-only commitment to enabled token addresses and metadata
    function tokenEnablementHash() external view returns (bytes32);

    /// @notice Whether deposits, issuer actions, withdrawal processing, and claims are paused.
    function paused() external view returns (bool);

    /// @notice Timestamp at which the current Portal pause expires.
    function pauseExpiry() external view returns (uint64);

    /// @notice Timestamp at which permanent abdication of a capability takes effect.
    function abdicationEffectiveAt(Capability capability) external view returns (uint64);

    /// @notice Pause deposits, issuer actions, withdrawal processing, and claims for 30 days.
    function pause() external;

    /// @notice Resume deposits, issuer actions, withdrawal processing, and claims before expiry.
    function resume() external;

    /// @notice Schedule permanent abdication of a Portal capability. Only callable by admin.
    function abdicate(Capability capability) external;

    /// @notice Enable another TIP-20 token for bridging. Only callable by admin.
    /// @dev Irreversible: once enabled, a token cannot be disabled.
    /// @notice Enable a token after a Zone batch authenticates the enabled-token cursor.
    function enableToken(address token) external;

    /// @notice Pause deposits for a token. Only callable by admin.
    /// @dev Does not affect withdrawal processing (non-custodial guarantee).
    function pauseDeposits(address token) external;

    /// @notice Resume deposits for a token. Only callable by admin.
    function resumeDeposits(address token) external;

    /// @notice The zone's operator RPC endpoint
    /// @return The stored RPC URL, or empty string if unset
    function rpcUrl() external view returns (string memory);

    /// @notice Update the zone's operator RPC endpoint. Only callable by sequencer.
    /// @param rpcUrl The new RPC URL (may be empty to clear it)
    function setRpcUrl(string calldata rpcUrl) external;

    /// @notice Atomically replace the sequencer set and settlement threshold. Only callable by admin.
    /// @dev Signers must be nonzero and unique; their order has no protocol meaning.
    function setSequencerSet(address[] calldata sequencers, uint8 threshold) external;

    /// @notice Start an admin transfer. Only callable by the current admin.
    /// @param newAdmin The address that will become admin after accepting (address(0) cancels).
    function transferAdmin(address newAdmin) external;

    /// @notice Accept a pending admin transfer. Only callable by the pending admin.
    function acceptAdmin() external;

    /// @notice Get the sequencer's current encryption public key for deposits
    /// @return x The X coordinate of the secp256k1 public key
    /// @return yParity The Y coordinate parity (0x02 or 0x03)
    /// @return pubkey The address derived from the public key
    function sequencerEncryptionKey()
        external
        view
        returns (bytes32 x, uint8 yParity, address pubkey);

    /// @notice Set the sequencer's encryption public key. Only callable by an active sequencer or admin.
    /// @dev Appends to key history. The new key becomes active at the current Tempo block.
    /// @param x The X coordinate of the secp256k1 public key
    /// @param yParity The Y coordinate parity (0x02 or 0x03)
    /// @param popV Recovery id of the proof-of-possession signature
    /// @param popR R component of the proof-of-possession signature
    /// @param popS S component of the proof-of-possession signature
    function setSequencerEncryptionKey(
        bytes32 x,
        uint8 yParity,
        uint8 popV,
        bytes32 popR,
        bytes32 popS
    )
        external;

    /// @notice Get the number of encryption keys in the history
    /// @return The total count of keys (including current)
    function encryptionKeyCount() external view returns (uint256);

    /// @notice Get a historical encryption key by index
    /// @param index The index in the key history (0 = first key)
    /// @return entry The key entry with activation block
    function encryptionKeyAt(uint256 index) external view returns (EncryptionKeyEntry memory entry);

    /// @notice Get the encryption key that was active at a specific Tempo block
    /// @dev Binary search through key history to find the correct key
    /// @param tempoBlockNumber The Tempo block number to query
    /// @return x The X coordinate of the active key
    /// @return yParity The Y coordinate parity
    /// @return keyIndex The index of this key in history
    function encryptionKeyAtBlock(uint64 tempoBlockNumber)
        external
        view
        returns (bytes32 x, uint8 yParity, uint256 keyIndex);

    /// @notice Set zone gas rate. Only callable by admin.
    /// @param _zoneGasRate Zone token units per gas unit on the zone
    function setZoneGasRate(uint128 _zoneGasRate) external;

    /// @notice Set the maximum Tempo gas rate a sequencer may configure on the zone.
    /// @param _maxTempoGasRate Maximum zone token units per gas unit on Tempo
    function setMaxTempoGasRate(uint128 _maxTempoGasRate) external;

    /// @notice Set the gas amount used to price failed-deposit bounce-backs on Tempo.
    /// @dev Only callable by admin.
    /// @param _bouncebackGas Gas amount used in the Tempo-side bounce-back fee calculation
    function setBouncebackGas(uint64 _bouncebackGas) external;

    /// @notice Deposit fee in zone token units: `FIXED_DEPOSIT_GAS * zoneGasRate`.
    function calculateDepositFee() external view returns (uint128 fee);

    /// @notice Calculate the reserved Tempo-side fee for a failed-deposit bounce-back
    function calculateBouncebackFee() external view returns (uint128 fee);

    /// @notice Check if an encryption key is still valid for new deposits
    /// @dev A key is valid if it's the current key OR if it was superseded less than
    ///      ENCRYPTION_KEY_GRACE_PERIOD blocks ago
    /// @param keyIndex The key index to check
    /// @return valid True if the key can be used for new deposits
    /// @return expiresAtBlock Block number when this key expires (0 if current key, never expires)
    function isEncryptionKeyValid(uint256 keyIndex)
        external
        view
        returns (bool valid, uint64 expiresAtBlock);

    /// @notice Alias for `depositEncrypted`.
    /// @dev This entrypoint accepts only encrypted recipient and memo data and emits
    ///      `DepositMade`.
    function deposit(
        address token,
        uint128 amount,
        uint256 keyIndex,
        DepositPayload calldata encrypted,
        address tempoRefundRecipient
    )
        external
        returns (bytes32 newCurrentDepositQueueHash);

    /// @notice Deposit with encrypted recipient and memo
    /// @dev The encrypted payload contains (to, memo) encrypted to the sequencer's key
    ///      at the specified keyIndex. The user must specify which key they encrypted to,
    ///      ensuring correct decryption even if the key rotates before inclusion.
    ///      The token identity is public (not encrypted) since the portal must escrow it.
    /// @param token The TIP-20 token to deposit
    /// @param amount Amount to deposit
    /// @param keyIndex Index of the encryption key used (from encryptionKeyAt)
    /// @param encrypted The encrypted payload (recipient and memo)
    /// @return newCurrentDepositQueueHash The new deposit queue hash
    function depositEncrypted(
        address token,
        uint128 amount,
        uint256 keyIndex,
        DepositPayload calldata encrypted,
        address tempoRefundRecipient
    )
        external
        returns (bytes32 newCurrentDepositQueueHash);

    function processWithdrawals(Withdrawal[] calldata withdrawals, bytes32 remainingQueue) external;

    function deliverWithdrawal(
        address token,
        address target,
        uint128 amount,
        bytes32 senderTag,
        uint64 senderOrg,
        uint64 gasLimit,
        bytes calldata data
    )
        external;

    /// @notice Set, change or remove the outflow limit for `token`.
    /// @dev Only the admin. (0, 0) removes the limit; otherwise period is nonzero and divides
    ///      maxAmount. Once abdication of PausePortal is scheduled, reverts with
    ///      WithdrawalLimitTightened unless the call removes the limit or, for a limited token,
    ///      neither lowers maxAmount nor lengthens period.
    /// @param token Token to limit, enabled or not.
    /// @param maxAmount Capacity in raw token units, refilled over `period`.
    /// @param period Seconds to refill from empty to `maxAmount`.
    function setWithdrawalLimit(address token, uint128 maxAmount, uint64 period) external;

    /// @notice Current limit and capacity for `token`, refilled to the current block.
    /// @return maxAmount Capacity cap, or 0 if the token has no limit.
    /// @return period Refill period in seconds.
    /// @return available Amount that may leave escrow now.
    function withdrawalLimit(address token)
        external
        view
        returns (uint128 maxAmount, uint64 period, uint128 available);

    /// @notice Bounds of `token`'s token queue: records from head up to tail are unpaid.
    function queuedWithdrawals(address token) external view returns (uint64 head, uint64 tail);

    /// @notice The queued record of `token` at `index`, or all zero if none.
    function queuedWithdrawalAt(
        address token,
        uint256 index
    )
        external
        view
        returns (QueuedWithdrawal memory);

    /// @notice Pay `token`'s queued records in order, as capacity allows.
    /// @dev Permissionless. Each payment is the record's remainder, or maxAmount if smaller, and
    ///      is made only when capacity covers it. Stops without reverting at the first record that
    ///      is not completed. While the token is paused or its transfer policy does not authorize
    ///      the portal as sender, it completes records without capacity: plain withdrawals bounce
    ///      back to the zone, deposit bounce-backs are parked in refunds, and issuer payouts are
    ///      parked for claimIssuerPayout.
    /// @param maxEntries Most records to complete.
    /// @return completed Number of records fully paid, bounced back or parked.
    function processQueuedWithdrawals(
        address token,
        uint256 maxEntries
    )
        external
        returns (uint256 completed);

    function refunds(address token, address owner) external view returns (uint128);

    /// @notice Claim the caller's parked refund for a token while the portal is unpaused.
    /// @dev Reverts with PortalIsPaused while the portal is paused. Pays 0 while the token's
    ///      token queue holds a record. Otherwise, for a token with a withdrawal limit, pays at
    ///      most its available capacity and leaves the rest owed.
    /// @return amount Amount paid now.
    function claimRefund(address token) external returns (uint128 amount);

    /// @notice TIP-1126: pay the zone's holders of `asset` (T17+).
    /// @dev Requires CORPORATE_ACTION_ROLE on `asset`, and BURN_AT_ROLE to cancel it. Pulls the
    ///      payout for every token the portal holds from the caller, which must have approved the
    ///      portal. Works while `asset` is paused or its deposits are switched off. An asset takes
    ///      at most four distinct payout tokens, not counting the one it is cancelled for. Deposits
    ///      of a cancelled asset revert with AssetCancelled. Consumes at least DEPOSIT_GAS_FLOOR gas,
    ///      as `deposit` does.
    /// @param asset Token whose holders are paid.
    /// @param payoutToken Token they are paid in; zero exactly when `rate` is zero.
    /// @param rate Base units of `payoutToken` for each base unit of `asset`, scaled by 1e18.
    /// @param cancelAsset Whether to retire `asset` in this zone after the payout.
    /// @param refundRecipient Tempo account for unused funding and the supply of a cancelled asset.
    ///        It must be able to receive each token now, or the call reverts with InvalidRecipient.
    /// @return id Deposit number of the queue entry.
    function distribute(
        address asset,
        address payoutToken,
        uint256 rate,
        bool cancelAsset,
        address refundRecipient
    )
        external
        returns (uint256 id);

    /// @notice TIP-1126: move up to `amount` of the zone balance of `account` to `to` on Tempo
    ///         (T17+).
    /// @dev Requires FORCED_TRANSFER_ROLE on `asset`. `to` must be able to receive `asset` now, or
    ///      the call reverts with InvalidRecipient. The zone first credits `account` with what it
    ///      has not claimed of the distributions on `asset`. That is all it does for a cancelled
    ///      asset, whose policies therefore do not matter for `to`. Consumes at least
    ///      DEPOSIT_GAS_FLOOR gas, as `deposit` does.
    /// @return id Deposit number of the queue entry.
    function forceWithdraw(
        address asset,
        address account,
        uint256 amount,
        address to
    )
        external
        returns (uint256 id);

    /// @notice TIP-1126: whether a distribution retired `asset` in this zone.
    function isAssetCancelled(address asset) external view returns (bool);

    /// @notice TIP-1126: pay what the portal owes `to` in `token` after a payout's transfer failed.
    /// @dev Anyone may call it; the money only ever goes to `to`. Reverts with PortalIsPaused while
    ///      the portal is paused, and with CallbackRejected if `to` cannot receive `token`. Pays 0
    ///      while the token's token queue holds a record. Otherwise, for a token with a withdrawal
    ///      limit, pays at most its available capacity and leaves the rest owed.
    /// @return amount Amount paid now.
    function claimIssuerPayout(address token, address to) external returns (uint128 amount);

    /// @notice TIP-1126: what claimIssuerPayout still owes `to` in `token`.
    function issuerPayouts(address token, address to) external view returns (uint128 amount);

    /// @notice Submit a batch with an n-of-m certificate for its zone tip.
    function submitBatch(
        uint64 tempoBlockNumber,
        uint64 recentTempoBlockNumber,
        BlockTransition calldata blockTransition,
        DepositQueueTransition calldata depositQueueTransition,
        TokenEnablementTransition calldata tokenEnablementTransition,
        bytes32 withdrawalQueueHash,
        bytes calldata verifierConfig,
        bytes calldata proof,
        uint256 zoneHeight,
        bytes[] calldata signatures
    )
        external;

}

/// @title IZoneMessenger
/// @notice Interface for the shared zone messenger on Tempo (handles withdrawal callbacks)
interface IZoneMessenger {

    /// @notice Relay a withdrawal message. Only callable by the registered portal for `zoneId`.
    /// @dev Transfers tokens it received from the portal to target, then executes callback.
    ///      If callback reverts, the entire call reverts (including the transfer).
    /// @param zoneId The source zone ID.
    /// @param token The TIP-20 token to transfer
    /// @param senderTag The authenticated sender commitment from the zone
    /// @param target The Tempo recipient
    /// @param amount Tokens to transfer from portal to target
    /// @param gasLimit Max gas for the callback
    /// @param data Calldata for the target
    function relayMessage(
        uint32 zoneId,
        address token,
        bytes32 senderTag,
        address target,
        uint128 amount,
        uint64 gasLimit,
        bytes calldata data
    )
        external;

}

/// @title IWithdrawalReceiver
/// @notice Interface for contracts that receive withdrawals with callbacks
interface IWithdrawalReceiver {

    function onWithdrawalReceived(
        uint32 zoneId,
        address sourcePortal,
        bytes32 senderTag,
        address token,
        uint128 amount,
        bytes calldata callbackData
    )
        external
        returns (bytes4);

}

/// @notice Withdrawal batch parameters stored in state for proof access
/// @dev Written to storage on each finalizeWithdrawalBatch() call so proofs can read from state root
///      instead of parsing event logs (which are expensive and hard to prove)
struct LastBatch {
    bytes32 withdrawalQueueHash;
    uint64 withdrawalBatchIndex;
}

/// @title ITempoState
/// @notice Interface for zone-side Tempo state verification predeploy
/// @dev Deployed at 0x1c00000000000000000000000000000000000000
///      System-only contract. Only ZoneInbox can call finalizeTempo().
///      Only ZoneInbox and ZoneOutbox can call readTempoStorageSlot(s).
interface ITempoState {

    event TempoBlockFinalized(
        bytes32 indexed blockHash, uint64 indexed blockNumber, bytes32 stateRoot
    );

    error InvalidParentHash();
    error InvalidBlockNumber();
    error InvalidTimestamp();
    error InvalidRlpData();
    error OnlyZoneInbox();

    /// @notice Current finalized Tempo block hash (keccak256 of RLP-encoded header)
    function tempoBlockHash() external view returns (bytes32);

    /// @notice Current finalized Tempo block number
    function tempoBlockNumber() external view returns (uint64);

    /// @notice Finalize a Tempo block header. Only callable by ZoneInbox.
    /// @dev Validates chain continuity and that the Zone timestamp to be at or after the final header.
    ///      Called by ZoneInbox.advanceTempo(). Executor enforces ZoneInbox-only access.
    /// @param headers Consecutive RLP-encoded Tempo headers
    function finalizeTempo(bytes[] calldata headers) external;

    /// @notice Read a storage slot from a Tempo contract
    function readTempoStorageSlot(address account, bytes32 slot) external view returns (bytes32);

    /// @notice Read multiple storage slots from a Tempo contract
    function readTempoStorageSlots(
        address account,
        bytes32[] calldata slots
    )
        external
        view
        returns (bytes32[] memory);

}

/// @title IZoneInbox
/// @notice Interface for zone-side system contract that advances Tempo state and processes deposits
interface IZoneInbox {

    event TempoAdvanced(
        bytes32 indexed tempoBlockHash,
        uint64 indexed tempoBlockNumber,
        uint256 depositsProcessed,
        bytes32 newProcessedDepositQueueHash,
        uint64 lastProcessedDepositNumber,
        uint64 lastProcessedEnabledTokenCount
    );

    /// @notice Emitted when a deposit is processed (decrypted and credited)
    // Revealed after decryption
    event DepositProcessed(
        bytes32 indexed depositHash,
        address indexed sender,
        address indexed to,
        address token,
        uint128 amount,
        bytes32 memo
    );

    /// @notice Emitted when a deposit fails (invalid ciphertext, funds returned to sender)
    event DepositFailed(
        bytes32 indexed depositHash, address indexed sender, address token, uint128 amount
    );

    event DepositRejected(
        bytes32 indexed depositHash,
        address indexed sender,
        DepositType depositType,
        address token,
        uint128 amount,
        address tempoRefundRecipient
    );

    event WithdrawalBounceBackProcessed(
        address indexed zoneFallbackRecipient,
        uint64 indexed fallbackNonce,
        address token,
        uint128 amount
    );

    event WithdrawalBounceBackPending(
        address indexed zoneFallbackRecipient, address token, uint128 amount
    );

    event RefundClaimed(address indexed recipient, address indexed token, uint128 amount);

    /// @notice Emitted when a TIP-20 token is enabled on the zone via advanceTempo
    event TokenEnabled(address indexed token, string name, string symbol, string currency);

    /// @notice TIP-1094: a virtual deposit credited its registered recipient (visible to `to`).
    event VirtualDepositProcessed(
        address indexed to,
        address indexed originator,
        bytes32 indexed depositHash,
        address token,
        uint128 amount,
        uint8 version,
        bytes4 masterId,
        bytes2 userTag,
        bytes32 memo
    );

    /// @notice TIP-1094: a virtual deposit reached its recipient but the mint failed, so it was
    ///         queued as a refund to the originator.
    event VirtualDepositFailed(
        address indexed to,
        address indexed originator,
        bytes32 indexed depositHash,
        address token,
        uint128 amount,
        bytes4 masterId,
        bytes2 userTag
    );

    /// @notice TIP-1094: an address key version was initialized. Carries no key material.
    event VirtualAddressKeyInitialized(uint8 version);

    error InvalidAddressKeyVersion(uint8 version);
    error InvalidTokenEnablementHash();
    error OnlySequencer();
    error InvalidDepositQueueHash();
    error InvalidWithdrawalBounceBack();
    error MissingDecryptionData();
    error ExtraDecryptionData();
    error MissingSymmetricOpening();
    error ExtraSymmetricOpening();
    error InvalidSymmetricOpening();
    error NoRefund();
    error InvalidSharedSecretProof();
    error Unauthorized();

    /// @notice TIP-1094: initialize the next address key version. System-only, from T15.
    function initializeVirtualAddressKey(uint8 version, bytes32 key) external;

    /// @notice Get the number of enabled tokens processed by the Zone Inbox
    function processedEnabledTokenCount() external view returns (uint64);

    /// @notice Authenticate Tempo ancestry without processing portal work.
    function advanceTempoHeaders(bytes[] calldata headers) external;

    /// @notice The Tempo portal address (for reading deposit queue hash)
    function tempoPortal() external view returns (address);

    /// @notice The TempoState predeploy address
    function tempoState() external view returns (ITempoState);

    /// @notice The zone's last processed deposit queue hash
    function processedDepositQueueHash() external view returns (bytes32);

    function processedDepositNumber() external view returns (uint64);

    /// @notice Append-only commitment already applied by the zone
    function processedTokenEnablementHash() external view returns (bytes32);

    function refunds(address token, address owner) external view returns (uint128);

    function claimRefund(address token) external returns (uint128 amount);

    /// @notice Advance Tempo state and process deposits in a single system-only call.
    /// @dev This is the main entry point for the block executor at block start.
    ///      1. Advances the zone's view of Tempo by processing the header
    ///      2. Processes user deposits and internal withdrawal bounce-backs
    ///      3. Requires the resulting hash chain to equal Tempo's currentDepositQueueHash
    ///
    ///      For user deposits, the sequencer provides DecryptionData with the
    ///      ECDH shared secret and proof. ZoneInbox derives (to, memo) onchain.
    ///
    /// @param header RLP-encoded Tempo block header
    /// @param deposits All queued deposits through the current head, oldest first
    /// @param decryptions Decryption data for valid user deposits, in order
    /// @param enabledTokens Tokens to activate directly in the ZoneInbox
    function advanceTempo(
        bytes calldata header,
        QueuedDeposit[] calldata deposits,
        DecryptionData[] calldata decryptions,
        EnabledToken[] calldata enabledTokens
    )
        external;

    /// @notice TIP-1196 (T15+): `advanceTempo` with one SymmetricOpening per SymmetricDeposit
    ///         entry, in deposit order.
    /// @dev An opened entry whose commitment does not match reverts with InvalidSymmetricOpening;
    ///      an unopened entry is bounced to its refund recipient.
    function advanceTempo(
        bytes calldata header,
        QueuedDeposit[] calldata deposits,
        DecryptionData[] calldata decryptions,
        SymmetricOpening[] calldata symmetricOpenings,
        EnabledToken[] calldata enabledTokens
    )
        external;

}

/// @title IZoneOutbox
/// @notice Interface for zone outbox on the zone
interface IZoneOutbox {

    error OnlySequencer();
    error GasLimitTooHigh();
    error OnlyZoneInbox();
    error InvalidWithdrawalCount(uint256 actual, uint256 expected);
    error InvalidEncryptedSenderCount(uint256 actual, uint256 expected);
    error InvalidEncryptedSenderLength(uint256 actual, uint256 expected);
    error InvalidFallbackRecipient();
    error InvalidWithdrawalRecipient();
    error CallbackDataTooLarge();
    error GasFeeRateTooHigh();
    error TransferFailed();
    error InvalidBlockNumber();
    error TooManyWithdrawalsThisBlock();
    error InvalidRevealTo();
    error InvalidCurrentTxHash();
    error ZeroAmountWithdrawal();
    error StaticCallNotAllowed();
    error OrgRevealRequiresCallback();

    /// @notice Maximum callback data size (1KB)
    function MAX_CALLBACK_DATA_SIZE() external view returns (uint256);

    /// @notice Maximum callback gas accepted for withdrawals
    function MAX_WITHDRAWAL_GAS_LIMIT() external view returns (uint64);

    /// @notice Base gas cost for processing a withdrawal on Tempo (excluding callback)
    function WITHDRAWAL_BASE_GAS() external view returns (uint64);

    function REVEAL_TO_KEY_LENGTH() external view returns (uint256);

    function AUTHENTICATED_WITHDRAWAL_CIPHERTEXT_LENGTH() external view returns (uint256);

    event WithdrawalRequested(
        uint64 indexed withdrawalIndex,
        address indexed sender,
        address token,
        address to,
        uint128 amount,
        uint128 fee,
        bytes32 memo,
        uint64 gasLimit,
        uint64 fallbackNonce,
        bytes data,
        bytes revealTo
    );

    /// @notice Emitted after `WithdrawalRequested` when the withdrawal reveals an org other than 0.
    event WithdrawalSenderOrg(uint64 indexed withdrawalIndex, uint64 senderOrg);

    event TempoGasRateUpdated(uint128 tempoGasRate);

    event MaxWithdrawalsPerBlockUpdated(uint32 maxWithdrawalsPerBlock);

    /// @notice Emitted when sequencer finalizes a batch at end of block
    /// @dev Kept for observability. Proof reads from lastBatch storage instead.
    event BatchFinalized(bytes32 indexed withdrawalQueueHash, uint64 withdrawalBatchIndex);

    /// @notice Tempo gas rate (zone token units per gas unit on Tempo)
    /// @dev Fee = (WITHDRAWAL_BASE_GAS + gasLimit) * tempoGasRate
    function tempoGasRate() external view returns (uint128);

    /// @notice Next withdrawal index (monotonically increasing)
    function nextWithdrawalIndex() external view returns (uint64);

    /// @notice Last nonce assigned to a user withdrawal fallback recipient
    function lastFallbackNonce() external view returns (uint64);

    /// @notice Resolve and delete a fallback recipient. Only callable by ZoneInbox.
    function consumeFallbackRecipient(uint64 fallbackNonce)
        external
        returns (address zoneFallbackRecipient);

    /// @notice Last finalized batch parameters (for proof access via state root)
    function lastBatch() external view returns (LastBatch memory);

    /// @notice Number of pending withdrawals
    function pendingWithdrawalsCount() external view returns (uint256);

    /// @notice Pending withdrawals waiting to be finalized
    function getPendingWithdrawals() external view returns (PendingWithdrawal[] memory);

    /// @notice Timestamp of the latest withdrawal batch finalization
    function lastFinalizedTimestamp() external view returns (uint64);

    /// @notice Maximum number of withdrawal requests per zone block (0 = unlimited)
    function maxWithdrawalsPerBlock() external view returns (uint32);

    /// @notice Set Tempo gas rate. Only callable by sequencer.
    /// @dev Sequencer publishes this rate and takes the risk on Tempo gas price fluctuations.
    ///      The rate must not exceed the finalized portal maxTempoGasRate.
    /// @param _tempoGasRate Zone token units per gas unit on Tempo
    function setTempoGasRate(uint128 _tempoGasRate) external;

    /// @notice Set maximum withdrawal requests per zone block. Only callable by sequencer.
    /// @dev Set to 0 for unlimited. Provides rate-limiting in addition to the gas fee mechanism.
    function setMaxWithdrawalsPerBlock(uint32 _maxWithdrawalsPerBlock) external;

    /// @notice Calculate the fee for a withdrawal with the given gasLimit
    /// @dev Fee = (WITHDRAWAL_BASE_GAS + gasLimit) * tempoGasRate
    function calculateWithdrawalFee(uint64 gasLimit) external view returns (uint128);

    /// @notice Request a withdrawal from the zone back to Tempo
    /// @dev Caller must approve outbox to spend amount + fee of the specified token.
    ///      The token must be enabled on the portal. Withdrawals can never be disabled
    ///      for an enabled token (non-custodial guarantee).
    /// @param token The TIP-20 token to withdraw
    function requestWithdrawal(
        address token,
        address to,
        uint128 amount,
        bytes32 memo,
        uint64 gasLimit,
        address zoneFallbackRecipient,
        bytes calldata data,
        bytes calldata revealTo
    )
        external;

    /// @notice `requestWithdrawal` that, with `revealOrg`, also reveals the sender's ZoneIdentity
    ///         org to the callback receiver through `IZonePortal.callbackSenderOrg()`, from T15
    /// @dev Reverts with `OrgRevealRequiresCallback` when `revealOrg` is set and `gasLimit` is zero.
    ///      The org is public on Tempo once revealed. A receiver reads 0 for a sender in org 0, a
    ///      sender that did not reveal its org, and any withdrawal while ZoneIdentity is not enforced.
    function requestWithdrawal(
        address token,
        address to,
        uint128 amount,
        bytes32 memo,
        uint64 gasLimit,
        address zoneFallbackRecipient,
        bytes calldata data,
        bytes calldata revealTo,
        bool revealOrg
    )
        external;

    function enqueueDepositBounceBack(
        address token,
        uint128 amount,
        address tempoRefundRecipient
    )
        external;

    /// @notice Finalize batch at end of block - build withdrawal hash and write to state
    /// @dev Only callable by sequencer. Required per batch. `count` must equal
    ///      the current pending withdrawal count (including 0 for an empty batch).
    ///      Writes withdrawal batch parameters to lastBatch storage for proof access.
    /// @param count The number of pending withdrawals to process
    /// @return withdrawalQueueHash The hash chain (0 if no withdrawals)
    function finalizeWithdrawalBatch(
        uint256 count,
        uint64 blockNumber,
        bytes[] calldata encryptedSenders
    )
        external
        returns (bytes32 withdrawalQueueHash);

}

/// @title IZoneIssuerActions
/// @notice TIP-1126 interface for the zone's record of issuer payouts and cancelled assets (T17+)
/// @dev Deployed at 0x1c00000000000000000000000000000000000006. It holds every payout it owes: a
///      distribution mints what it keeps to this address once, and a claim is a transfer from there.
interface IZoneIssuerActions {

    /// @notice Emitted for every distribution the zone processes.
    /// @dev When the zone could not apply it, `supplyAtRecord` is zero and `refund` is the whole
    ///      funding.
    /// @param id Deposit number of the queue entry.
    event DistributionApplied(
        uint256 indexed id,
        address indexed asset,
        address indexed payoutToken,
        uint256 rate,
        uint256 supplyAtRecord,
        uint256 refund
    );

    /// @notice Emitted for each token a claim pays.
    /// @param payoutToken The token really paid.
    event DistributionClaimed(
        address indexed account, address indexed asset, address indexed payoutToken, uint256 amount
    );

    /// @notice Emitted for every forced withdrawal the zone processes.
    /// @param id Deposit number of the queue entry.
    /// @param debited What `account` lost.
    event ForcedWithdrawalApplied(
        address indexed account, address indexed asset, uint256 indexed id, uint256 debited
    );

    error AssetCancelled();
    error Unauthorized();

    /// @notice Pay the caller everything it is owed for holding `asset`.
    function claimDistributions(address asset) external;

    /// @notice What a claim would pay `account` in `payoutToken` now.
    /// @dev Readable by `account` and by the readers of its organisation.
    function pendingDistribution(
        address asset,
        address payoutToken,
        address account
    )
        external
        view
        returns (uint256);

    /// @notice The distinct tokens a claim for `asset` pays now, oldest first. A payout token that
    /// was cancelled is replaced by the token it was converted to.
    function payoutTokens(address asset) external view returns (address[] memory);

    /// @notice Whether a distribution retired `asset` in this zone.
    function isAssetCancelled(address asset) external view returns (bool);

}
