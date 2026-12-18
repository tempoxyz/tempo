//! `IZoneInbox` — Zone L2 system contract interface (0x1c00...0001).

pub use IZoneInbox::{
    ChaumPedersenProof, DecryptionData, DepositFailed_0 as LegacyDepositFailed,
    DepositFailed_1 as DepositFailed, DepositFailureReason, DepositType, EnabledToken,
    IZoneInboxErrors as ZoneInboxError, IZoneInboxEvents as ZoneInboxEvent, QueuedDeposit,
    SymmetricDeposit, SymmetricOpening, SymmetricPayload, TempoAdvanced_0 as LegacyTempoAdvanced,
    TempoAdvanced_1 as TempoAdvanced, VirtualDeposit, WithdrawalBounceBackDeposit,
    WithdrawalBounceBackPending_0 as LegacyWithdrawalBounceBackPending,
    WithdrawalBounceBackPending_1 as WithdrawalBounceBackPending,
    WithdrawalBounceBackProcessed_0 as LegacyWithdrawalBounceBackProcessed,
    WithdrawalBounceBackProcessed_1 as WithdrawalBounceBackProcessed,
};

use alloy_primitives::{Address, B256, keccak256};
use alloy_sol_types::SolValue;

crate::sol! {
    #[sol(abi)]
    #[derive(Debug, PartialEq, Eq)]
    contract IZoneInbox {
        // -- Shared types --

        struct WithdrawalBounceBackDeposit {
            address token;
            address to;
            uint128 amount;
        }

        /// A TIP-20 token enabled on L1 for bridging to the zone.
        struct EnabledToken {
            address token;
            string name;
            string symbol;
            string currency;
        }

        /// Entry types for the unified deposit queue.
        enum DepositType {
            /// Internal withdrawal bounce-back entry.
            WithdrawalBounceBack,
            /// User deposit with an encrypted recipient and memo.
            Deposit,
            /// TIP-1094 transfer to a zone deposit address. Active from T15.
            ZoneVirtual,
            /// TIP-1196 deposit with a symmetric encrypted payload. Active from T15.
            SymmetricDeposit,
        }

        /// TIP-1196 hidden payload: AES-256-CBC ciphertext of `salt || recipient || memo` and a
        /// blinded keccak256 commitment to the recipient and memo.
        struct SymmetricPayload {
            bytes32 c0;
            bytes32 c1;
            bytes32 tag;
        }

        /// TIP-1196 queue payload for a deposit with a symmetric encrypted payload.
        struct SymmetricDeposit {
            address token;
            address sender;
            /// Net of the portal deposit fee.
            uint128 amount;
            address tempoRefundRecipient;
            SymmetricPayload payload;
        }

        /// TIP-1196 sequencer opening for one `SymmetricDeposit`, in deposit order.
        /// `opened == false` bounces the deposit and requires every other field to be zero.
        #[derive(Default)]
        struct SymmetricOpening {
            bool opened;
            /// Proof-covered; not checked by the inbox.
            uint32 keyVersion;
            bytes32 blind;
            address recipient;
            bytes32 memo;
        }

        /// Why an encrypted deposit failed and was bounced back.
        enum DepositFailureReason {
            /// The payload did not decrypt.
            InvalidCiphertext,
            /// The recipient's org does not accept the sender.
            IdentityRejected,
            /// The mint to the recipient reverted.
            MintFailed,
        }

        /// TIP-1094 queue payload for a TIP-20 transfer to a zone deposit address.
        struct VirtualDeposit {
            address token;
            /// The Tempo account debited by the transfer; refunds go here.
            address originator;
            /// Net of the portal deposit fee.
            uint128 amount;
            /// The 20-byte zone deposit address the transfer was sent to.
            address destination;
            bool hasMemo;
            /// Zero when `hasMemo` is false.
            bytes32 memo;
        }

        /// A user deposit or internal withdrawal bounce-back passed to `advanceTempo`.
        struct QueuedDeposit {
            DepositType depositType;
            bytes depositData;
            bool rejected;
        }

        /// Chaum-Pedersen proof for ECDH shared secret derivation.
        struct ChaumPedersenProof {
            bytes32 s;
            bytes32 c;
        }

        /// Decryption data provided by the sequencer for user deposits.
        struct DecryptionData {
            bytes32 sharedSecret;
            uint8 sharedSecretYParity;
            ChaumPedersenProof cpProof;
        }

        // -- Events --

        event TempoAdvanced(
            bytes32 indexed tempoBlockHash,
            uint64 indexed tempoBlockNumber,
            uint256 depositsProcessed,
            bytes32 newProcessedDepositQueueHash,
            uint64 lastProcessedDepositNumber
        );

        /// T13 Tempo advancement event with the processed enabled-token cursor.
        event TempoAdvanced(
            bytes32 indexed tempoBlockHash,
            uint64 indexed tempoBlockNumber,
            uint256 depositsProcessed,
            bytes32 newProcessedDepositQueueHash,
            uint64 lastProcessedDepositNumber,
            uint64 lastProcessedEnabledTokenCount
        );

        event DepositProcessed(
            bytes32 indexed depositHash,
            address indexed sender,
            address indexed to,
            address token,
            uint128 amount,
            bytes32 memo
        );

        event DepositFailed(
            bytes32 indexed depositHash,
            address indexed sender,
            address token,
            uint128 amount
        );

        /// T16 failed-deposit event with the recipient and the failure reason. `to` is zero when
        /// the payload does not decrypt.
        event DepositFailed(
            bytes32 indexed depositHash,
            address indexed sender,
            address indexed to,
            address token,
            uint128 amount,
            DepositFailureReason reason
        );

        event DepositRejected(
            bytes32 indexed depositHash,
            address indexed sender,
            DepositType depositType,
            address token,
            uint128 amount,
            address tempoRefundRecipient
        );

        /// A virtual deposit credited its registered recipient. The redacted RPC serves it only to
        /// `to`, the first indexed topic.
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

        /// A virtual deposit reached its registered recipient `to` but failed identity checks or
        /// the mint, so its net amount was queued as a refund to `originator`. Deposits that fail
        /// before resolving are refunded without an event. The redacted RPC serves it only to `to`.
        event VirtualDepositFailed(
            address indexed to,
            address indexed originator,
            bytes32 indexed depositHash,
            address token,
            uint128 amount,
            bytes4 masterId,
            bytes2 userTag
        );

        /// Emitted when a TIP-1094 address key version is initialized. Carries no key material.
        event VirtualAddressKeyInitialized(uint8 version);

        event WithdrawalBounceBackProcessed(address indexed zoneFallbackRecipient, address token, uint128 amount);

        /// T15 bounce-back event with the withdrawal's `fallbackNonce`.
        event WithdrawalBounceBackProcessed(
            address indexed zoneFallbackRecipient,
            uint64 indexed fallbackNonce,
            address token,
            uint128 amount
        );

        event WithdrawalBounceBackPending(address indexed zoneFallbackRecipient, address token, uint128 amount);

        /// T16 held bounce-back event with the withdrawal's `fallbackNonce`.
        event WithdrawalBounceBackPending(
            address indexed zoneFallbackRecipient,
            uint64 indexed fallbackNonce,
            address token,
            uint128 amount
        );

        event RefundClaimed(address indexed recipient, address indexed token, uint128 amount);

        /// Emitted when a TIP-20 token is enabled on the zone via advanceTempo.
        event TokenEnabled(address indexed token, string name, string symbol, string currency);

        error OnlySequencer();
        error InvalidDepositQueueHash();
        error InvalidWithdrawalBounceBack();
        error InvalidTokenEnablementHash();
        error MissingDecryptionData();
        error ExtraDecryptionData();
        error MissingSymmetricOpening();
        error ExtraSymmetricOpening();
        error InvalidSymmetricOpening();
        error InvalidSharedSecretProof();
        error Unauthorized();
        error NoRefund();
        error InvalidAddressKeyVersion(uint8 version);

        function processedDepositQueueHash() external view returns (bytes32);
        function processedDepositNumber() external view returns (uint64);
        function processedTokenEnablementHash() external view returns (bytes32);
        /// Get the number of enabled tokens processed by the Zone Inbox. Active from T13.
        function processedEnabledTokenCount() external view returns (uint64);
        function tempoPortal() external view returns (address);
        function tempoState() external view returns (address);
        function refunds(address token, address owner) external view returns (uint128);
        function claimRefund(address token) external returns (uint128 amount);

        function advanceTempo(
            bytes calldata header,
            QueuedDeposit[] calldata deposits,
            DecryptionData[] calldata decryptions,
            EnabledToken[] calldata enabledTokens
        ) external;
        /// TIP-1196: `advanceTempo` with one opening per `SymmetricDeposit` entry. Active from T15.
        function advanceTempo(
            bytes calldata header,
            QueuedDeposit[] calldata deposits,
            DecryptionData[] calldata decryptions,
            SymmetricOpening[] calldata symmetricOpenings,
            EnabledToken[] calldata enabledTokens
        ) external;
        /// Advance only the authenticated Tempo checkpoint. A block opened by this call may not
        /// contain any other transaction.
        function advanceTempoHeaders(bytes[] calldata headers) external;
        /// TIP-1094: initialize the next address key version. System-only, active from T15.
        function initializeVirtualAddressKey(uint8 version, bytes32 key) external;
    }
}

impl EnabledToken {
    /// Hash this token enablement as the next link in the portal commitment.
    pub fn hash_with_previous(&self, previous_hash: B256) -> B256 {
        keccak256(
            (
                previous_hash,
                self.token,
                self.name.as_str(),
                self.symbol.as_str(),
                self.currency.as_str(),
            )
                .abi_encode_params(),
        )
    }

    /// Build the event emitted after enabling this token on the zone.
    pub fn enabled_event(self) -> ZoneInboxEvent {
        ZoneInboxEvent::token_enabled(self.token, self.name, self.symbol, self.currency)
    }
}

impl WithdrawalBounceBackDeposit {
    /// The withdrawal's `fallbackNonce`, which the portal encodes in `to`.
    pub fn fallback_nonce(&self) -> u64 {
        u64::from_be_bytes(
            self.to.as_slice()[12..]
                .try_into()
                .expect("address suffix is eight bytes"),
        )
    }

    /// Build the event emitted after processing a withdrawal bounce-back.
    pub fn withdrawal_bounce_back_processed_event(
        &self,
        fallback_recipient: Address,
    ) -> WithdrawalBounceBackProcessed {
        WithdrawalBounceBackProcessed {
            zoneFallbackRecipient: fallback_recipient,
            fallbackNonce: self.fallback_nonce(),
            token: self.token,
            amount: self.amount,
        }
    }

    /// Build the pre-T15 event emitted after processing a withdrawal bounce-back.
    pub fn legacy_withdrawal_bounce_back_processed_event(
        &self,
        fallback_recipient: Address,
    ) -> LegacyWithdrawalBounceBackProcessed {
        LegacyWithdrawalBounceBackProcessed {
            zoneFallbackRecipient: fallback_recipient,
            token: self.token,
            amount: self.amount,
        }
    }

    /// Build the event emitted after parking a failed withdrawal bounce-back.
    pub fn withdrawal_bounce_back_pending_event(
        &self,
        fallback_recipient: Address,
    ) -> WithdrawalBounceBackPending {
        WithdrawalBounceBackPending {
            zoneFallbackRecipient: fallback_recipient,
            fallbackNonce: self.fallback_nonce(),
            token: self.token,
            amount: self.amount,
        }
    }

    /// Build the pre-T16 event emitted after parking a failed withdrawal bounce-back.
    pub fn legacy_withdrawal_bounce_back_pending_event(
        &self,
        fallback_recipient: Address,
    ) -> LegacyWithdrawalBounceBackPending {
        LegacyWithdrawalBounceBackPending {
            zoneFallbackRecipient: fallback_recipient,
            token: self.token,
            amount: self.amount,
        }
    }
}

impl SymmetricDeposit {
    /// Build the event emitted after a successfully processed TIP-1196 deposit.
    pub fn processed_event(
        &self,
        deposit_hash: B256,
        recipient: Address,
        memo: B256,
    ) -> ZoneInboxEvent {
        ZoneInboxEvent::deposit_processed(
            deposit_hash,
            self.sender,
            recipient,
            self.token,
            self.amount,
            memo,
        )
    }

    /// Build the event emitted after a bounced TIP-1196 deposit. `to` is zero when the
    /// sequencer did not open it.
    pub fn failed_event(
        &self,
        deposit_hash: B256,
        to: Address,
        reason: DepositFailureReason,
    ) -> DepositFailed {
        DepositFailed {
            depositHash: deposit_hash,
            sender: self.sender,
            to,
            token: self.token,
            amount: self.amount,
            reason,
        }
    }

    /// Build the pre-T16 event emitted after a bounced TIP-1196 deposit.
    pub fn legacy_failed_event(&self, deposit_hash: B256) -> LegacyDepositFailed {
        LegacyDepositFailed {
            depositHash: deposit_hash,
            sender: self.sender,
            token: self.token,
            amount: self.amount,
        }
    }
}
