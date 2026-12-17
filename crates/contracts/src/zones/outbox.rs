//! `ZoneOutbox` — deployed on the Zone L2.

pub use IZoneOutbox::{
    DepositBounceBackRequested, IZoneOutboxErrors as ZoneOutboxError,
    IZoneOutboxEvents as ZoneOutboxEvent, LastBatch, PendingWithdrawal, StaticCallNotAllowed,
};

crate::sol! {
    #[sol(abi)]
    #[derive(Debug, PartialEq, Eq)]
    contract IZoneOutbox {
        struct LastBatch {
            bytes32 withdrawalQueueHash;
            uint64 withdrawalBatchIndex;
        }

        struct PendingWithdrawal {
            address token;
            address sender;
            /// The requesting transaction's hash. For a deposit bounce-back enqueued from T16, its
            /// deposit's `depositHash`, which becomes the withdrawal's `senderTag`.
            bytes32 txHash;
            address to;
            uint128 amount;
            bytes32 memo;
            uint64 gasLimit;
            uint64 fallbackNonce;
            bytes callbackData;
            bytes revealTo;
        }

        // -- Events --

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

        /// Emitted after `WithdrawalRequested` when the withdrawal reveals an org other than 0.
        event WithdrawalSenderOrg(uint64 indexed withdrawalIndex, uint64 senderOrg);

        /// Emitted from T16 after a deposit bounce-back's `WithdrawalRequested`, with the
        /// `depositHash` of the deposit it refunds, which is also its `senderTag`.
        event DepositBounceBackRequested(uint64 indexed withdrawalIndex, bytes32 depositHash);

        event BatchFinalized(bytes32 indexed withdrawalQueueHash, uint64 withdrawalBatchIndex);
        event TempoGasRateUpdated(uint128 tempoGasRate);
        event MaxWithdrawalsPerBlockUpdated(uint32 maxWithdrawalsPerBlock);

        // -- Errors --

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

        // -- View functions --

        function tempoGasRate() external view returns (uint128);
        function maxWithdrawalsPerBlock() external view returns (uint32);
        function lastBatch() external view returns (LastBatch memory);
        function lastFinalizedTimestamp() external view returns (uint64);
        function nextWithdrawalIndex() external view returns (uint64);
        function lastFallbackNonce() external view returns (uint64);
        function pendingWithdrawalsCount() external view returns (uint256);
        function getPendingWithdrawals() external view returns (PendingWithdrawal[] memory);
        function consumeFallbackRecipient(uint64 fallbackNonce) external returns (address recipient);
        function calculateWithdrawalFee(uint64 gasLimit) external view returns (uint128 fee);
        function MAX_CALLBACK_DATA_SIZE() external view returns (uint256);
        function MAX_WITHDRAWAL_GAS_LIMIT() external view returns (uint64);
        function WITHDRAWAL_BASE_GAS() external view returns (uint64);
        function REVEAL_TO_KEY_LENGTH() external view returns (uint256);
        function AUTHENTICATED_WITHDRAWAL_CIPHERTEXT_LENGTH() external view returns (uint256);

        // -- State-changing functions --

        function setTempoGasRate(uint128 _tempoGasRate) external;
        function setMaxWithdrawalsPerBlock(uint32 _maxWithdrawalsPerBlock) external;
        function requestWithdrawal(
            address token,
            address to,
            uint128 amount,
            bytes32 memo,
            uint64 gasLimit,
            address zoneFallbackRecipient,
            bytes calldata data,
            bytes calldata revealTo
        ) external;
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
        ) external;
        function enqueueDepositBounceBack(
            address token,
            uint128 amount,
            address tempoRefundRecipient
        ) external;
        /// `enqueueDepositBounceBack` that tags the bounce-back with its deposit's
        /// `depositHash`. Active from T16.
        function enqueueDepositBounceBack(
            address token,
            uint128 amount,
            address tempoRefundRecipient,
            bytes32 depositHash
        ) external;
        function finalizeWithdrawalBatch(uint256 count, uint64 blockNumber, bytes[] calldata encryptedSenders) external returns (bytes32 withdrawalQueueHash);
    }
}

impl From<IZoneOutbox::enqueueDepositBounceBack_1Call>
    for IZoneOutbox::enqueueDepositBounceBack_0Call
{
    fn from(call: IZoneOutbox::enqueueDepositBounceBack_1Call) -> Self {
        Self {
            token: call.token,
            amount: call.amount,
            tempoRefundRecipient: call.tempoRefundRecipient,
        }
    }
}

impl From<IZoneOutbox::requestWithdrawal_1Call> for IZoneOutbox::requestWithdrawal_0Call {
    fn from(call: IZoneOutbox::requestWithdrawal_1Call) -> Self {
        Self {
            token: call.token,
            to: call.to,
            amount: call.amount,
            memo: call.memo,
            gasLimit: call.gasLimit,
            zoneFallbackRecipient: call.zoneFallbackRecipient,
            data: call.data,
            revealTo: call.revealTo,
        }
    }
}
