//! Privacy-enforced log filtering for the zone's redacted RPC.
//!
//! Each query returns one scope the caller may read: an account's whitelisted TIP-20,
//! receipt-recovery, deposit result, withdrawal bounce-back and withdrawal request logs, where it is
//! in an eligible indexed topic or, for `TransferBlocked`, a stakeholder in the claim receipt, or an
//! org's `ZoneIdentity` events. This prevents users from observing other users' activity.

use alloy_consensus::TxReceipt;
use alloy_network::ReceiptResponse;
use alloy_primitives::{Address, B256, U256};
use alloy_rpc_types_eth::{Filter, FilterSet, Log};
use alloy_sol_types::SolEvent;
use tempo_alloy::rpc::TempoTransactionReceipt;
use tempo_contracts::{
    precompiles::{IReceivePolicyGuard, ITIP20, RECEIVE_POLICY_GUARD_ADDRESS},
    zones::{
        DepositFailed, IZoneAddressRegistry, IZoneIdentity, IZoneInbox, IZoneOutbox,
        LegacyDepositFailed, LegacyWithdrawalBounceBackPending,
        LegacyWithdrawalBounceBackProcessed, WithdrawalBounceBackPending,
        WithdrawalBounceBackProcessed, ZONE_ADDRESS_REGISTRY_ADDRESS, ZONE_IDENTITY_ADDRESS,
        ZONE_INBOX_ADDRESS, ZONE_OUTBOX_ADDRESS,
    },
};

use crate::types::JsonRpcError;

/// `Transfer(address,address,uint256)`
pub const TRANSFER_TOPIC: B256 = ITIP20::Transfer::SIGNATURE_HASH;

/// `Approval(address,address,uint256)`
pub const APPROVAL_TOPIC: B256 = ITIP20::Approval::SIGNATURE_HASH;

/// `TransferWithMemo(address,address,uint256,bytes32)`
pub const TRANSFER_WITH_MEMO_TOPIC: B256 = ITIP20::TransferWithMemo::SIGNATURE_HASH;

/// `Mint(address,uint256)`
pub const MINT_TOPIC: B256 = ITIP20::Mint::SIGNATURE_HASH;

/// `Burn(address,uint256)`
pub const BURN_TOPIC: B256 = ITIP20::Burn::SIGNATURE_HASH;

/// `TransferBlocked(address,address,uint64,uint256,uint8,bytes)`.
pub const TRANSFER_BLOCKED_TOPIC: B256 = IReceivePolicyGuard::TransferBlocked::SIGNATURE_HASH;

/// TIP-1094 `VirtualDepositProcessed`, served to its recipient.
pub const VIRTUAL_DEPOSIT_PROCESSED_TOPIC: B256 =
    IZoneInbox::VirtualDepositProcessed::SIGNATURE_HASH;

/// TIP-1094 `VirtualDepositFailed`, served to its resolved recipient.
pub const VIRTUAL_DEPOSIT_FAILED_TOPIC: B256 = IZoneInbox::VirtualDepositFailed::SIGNATURE_HASH;

/// TIP-1094 `MasterRegistered`, served to its recipient (topic1) and its creator (topic3).
pub const MASTER_REGISTERED_TOPIC: B256 = IZoneAddressRegistry::MasterRegistered::SIGNATURE_HASH;

/// `ZoneOutbox.WithdrawalRequested`, served to its sender.
pub const WITHDRAWAL_REQUESTED_TOPIC: B256 = IZoneOutbox::WithdrawalRequested::SIGNATURE_HASH;

/// `ZoneInbox.DepositProcessed`, served to its recipient (topic3).
pub const DEPOSIT_PROCESSED_TOPIC: B256 = IZoneInbox::DepositProcessed::SIGNATURE_HASH;

/// `ZoneInbox.DepositFailed` without `to` and `reason`, served to its sender (topic2).
pub const LEGACY_DEPOSIT_FAILED_TOPIC: B256 = LegacyDepositFailed::SIGNATURE_HASH;

/// `ZoneInbox.DepositFailed` with `to` and `reason`, served to its nonzero `to` (topic3) and
/// never to its sender.
pub const DEPOSIT_FAILED_TOPIC: B256 = DepositFailed::SIGNATURE_HASH;

/// `ZoneInbox.WithdrawalBounceBackProcessed` without `fallbackNonce`, served to its zone fallback
/// recipient (topic1).
pub const LEGACY_WITHDRAWAL_BOUNCE_BACK_PROCESSED_TOPIC: B256 =
    LegacyWithdrawalBounceBackProcessed::SIGNATURE_HASH;

/// `ZoneInbox.WithdrawalBounceBackProcessed` with `fallbackNonce`, served to its zone fallback
/// recipient (topic1).
pub const WITHDRAWAL_BOUNCE_BACK_PROCESSED_TOPIC: B256 =
    WithdrawalBounceBackProcessed::SIGNATURE_HASH;

/// `ZoneInbox.WithdrawalBounceBackPending` without `fallbackNonce`, served to its zone fallback
/// recipient (topic1).
pub const LEGACY_WITHDRAWAL_BOUNCE_BACK_PENDING_TOPIC: B256 =
    LegacyWithdrawalBounceBackPending::SIGNATURE_HASH;

/// `ZoneInbox.WithdrawalBounceBackPending` with `fallbackNonce`, served to its zone fallback
/// recipient (topic1).
pub const WITHDRAWAL_BOUNCE_BACK_PENDING_TOPIC: B256 = WithdrawalBounceBackPending::SIGNATURE_HASH;

/// All event topic hashes exposed by the redacted RPC.
pub const WHITELISTED_TOPICS: [B256; 17] = [
    TRANSFER_TOPIC,
    APPROVAL_TOPIC,
    TRANSFER_WITH_MEMO_TOPIC,
    MINT_TOPIC,
    BURN_TOPIC,
    TRANSFER_BLOCKED_TOPIC,
    VIRTUAL_DEPOSIT_PROCESSED_TOPIC,
    VIRTUAL_DEPOSIT_FAILED_TOPIC,
    MASTER_REGISTERED_TOPIC,
    WITHDRAWAL_REQUESTED_TOPIC,
    DEPOSIT_PROCESSED_TOPIC,
    LEGACY_DEPOSIT_FAILED_TOPIC,
    DEPOSIT_FAILED_TOPIC,
    LEGACY_WITHDRAWAL_BOUNCE_BACK_PROCESSED_TOPIC,
    WITHDRAWAL_BOUNCE_BACK_PROCESSED_TOPIC,
    LEGACY_WITHDRAWAL_BOUNCE_BACK_PENDING_TOPIC,
    WITHDRAWAL_BOUNCE_BACK_PENDING_TOPIC,
];

/// Zone inbox events served to the account in topic1.
const INBOX_ACCOUNT_IN_TOPIC1: [B256; 6] = [
    VIRTUAL_DEPOSIT_PROCESSED_TOPIC,
    VIRTUAL_DEPOSIT_FAILED_TOPIC,
    LEGACY_WITHDRAWAL_BOUNCE_BACK_PROCESSED_TOPIC,
    WITHDRAWAL_BOUNCE_BACK_PROCESSED_TOPIC,
    LEGACY_WITHDRAWAL_BOUNCE_BACK_PENDING_TOPIC,
    WITHDRAWAL_BOUNCE_BACK_PENDING_TOPIC,
];

/// Events whose topic2 can name the account: two-party events, `WithdrawalRequested`'s sender and
/// the sender of `DepositFailed` without `to`.
const ACCOUNT_IN_TOPIC2: [B256; 6] = [
    TRANSFER_TOPIC,
    APPROVAL_TOPIC,
    TRANSFER_WITH_MEMO_TOPIC,
    TRANSFER_BLOCKED_TOPIC,
    WITHDRAWAL_REQUESTED_TOPIC,
    LEGACY_DEPOSIT_FAILED_TOPIC,
];

/// Events whose topic1 never names the account.
const NO_ACCOUNT_IN_TOPIC1: [B256; 5] = [
    TRANSFER_BLOCKED_TOPIC,
    WITHDRAWAL_REQUESTED_TOPIC,
    DEPOSIT_PROCESSED_TOPIC,
    LEGACY_DEPOSIT_FAILED_TOPIC,
    DEPOSIT_FAILED_TOPIC,
];

/// Events whose topic3 names the account: `MasterRegistered`'s creator, `DepositProcessed`'s
/// recipient and the recipient of `DepositFailed` with `to`.
const ACCOUNT_IN_TOPIC3: [B256; 3] = [
    MASTER_REGISTERED_TOPIC,
    DEPOSIT_PROCESSED_TOPIC,
    DEPOSIT_FAILED_TOPIC,
];
const ACCOUNT_SCOPED_FILTER_ERROR: &str = "private log filter must name the caller, or one other account, in topic1 or topic2, or in topic3 for MasterRegistered, DepositProcessed or DepositFailed with a recipient";

/// `ZoneIdentity` events that name an org in topic1.
const ORG_IN_TOPIC1: [B256; 6] = [
    IZoneIdentity::OrgCreated::SIGNATURE_HASH,
    IZoneIdentity::OrgAdminUpdated::SIGNATURE_HASH,
    IZoneIdentity::EdgeUpdated::SIGNATURE_HASH,
    IZoneIdentity::L1TargetUpdated::SIGNATURE_HASH,
    IZoneIdentity::L1PolicyUpdated::SIGNATURE_HASH,
    IZoneIdentity::ReaderUpdated::SIGNATURE_HASH,
];

/// `ZoneIdentity` events that name an org in topic2.
const ORG_IN_TOPIC2: [B256; 3] = [
    IZoneIdentity::MemberAdded::SIGNATURE_HASH,
    IZoneIdentity::MemberRemoved::SIGNATURE_HASH,
    IZoneIdentity::EdgeUpdated::SIGNATURE_HASH,
];

const ORG_SCOPED_FILTER_ERROR: &str =
    "ZoneIdentity log filter must name one org in topic1 or topic2";

/// Whose logs a log query returns.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LogScope {
    /// An account's TIP-20 and receipt-recovery logs.
    Account(Address),
    /// The `ZoneIdentity` events that name an org.
    Org(u64),
}

impl LogScope {
    /// Whether `log` is one of this scope's logs.
    pub fn includes(&self, log: &Log) -> bool {
        match *self {
            Self::Account(account) => is_log_visible(log, &account),
            Self::Org(org) => {
                let (topics, org) = (log.topics(), B256::from(U256::from(org)));
                log.address() == ZONE_IDENTITY_ADDRESS
                    && topics.first().is_some_and(|topic0| {
                        ORG_IN_TOPIC1.contains(topic0) && topics.get(1) == Some(&org)
                            || ORG_IN_TOPIC2.contains(topic0) && topics.get(2) == Some(&org)
                    })
            }
        }
    }
}

/// Returns `true` if `caller` appears in an eligible indexed-topic position
/// for the log's event type.
///
/// Topic positions checked per event:
/// - **Transfer / TransferWithMemo**: topic1 (from) or topic2 (to)
/// - **Approval**: topic1 (owner) or topic2 (spender)
/// - **Mint**: topic1 (to)
/// - **Burn**: topic1 (from)
/// - **TransferBlocked**: the indexed receiver, or the originator/recovery authority encoded in
///   the receipt
/// - **VirtualDepositProcessed / VirtualDepositFailed**: topic1 (recipient), only when emitted by
///   the zone inbox. The originator is not eligible: the event names the recipient behind the
///   deposit address it paid.
/// - **WithdrawalBounceBackProcessed / WithdrawalBounceBackPending (both versions of each)**:
///   topic1 (zone fallback recipient), only when emitted by the zone inbox.
/// - **DepositProcessed**: topic3 (recipient), only when emitted by the zone inbox. The sender is
///   not eligible: the event names the recipient it credited.
/// - **DepositFailed without `to`**: topic2 (sender), only when emitted by the zone inbox.
/// - **DepositFailed with `to`**: topic3 (recipient), only when emitted by the zone inbox. A zero
///   recipient matches no caller. The sender is not eligible: it can be a router that forwarded the
///   deposit, and the event names the recipient.
/// - **MasterRegistered**: topic1 (recipient) or topic3 (creator), only when emitted by the zone
///   address registry. A zero creator matches no caller.
/// - **WithdrawalRequested**: topic2 (sender), only when emitted by the zone outbox.
pub fn is_caller_eligible(log: &Log, caller: &Address) -> bool {
    let topics = log.topics();
    let Some(topic0) = log.topic0() else {
        return false;
    };

    let caller_word = caller.into_word();

    if *topic0 == TRANSFER_BLOCKED_TOPIC {
        return is_transfer_blocked_caller_eligible(log, caller);
    }

    if INBOX_ACCOUNT_IN_TOPIC1.contains(topic0) {
        return log.address() == ZONE_INBOX_ADDRESS && topics.get(1) == Some(&caller_word);
    }

    if *topic0 == LEGACY_DEPOSIT_FAILED_TOPIC {
        return log.address() == ZONE_INBOX_ADDRESS && topics.get(2) == Some(&caller_word);
    }

    if *topic0 == DEPOSIT_FAILED_TOPIC {
        return log.address() == ZONE_INBOX_ADDRESS
            && !caller.is_zero()
            && topics.get(3) == Some(&caller_word);
    }

    if *topic0 == DEPOSIT_PROCESSED_TOPIC {
        return log.address() == ZONE_INBOX_ADDRESS && topics.get(3) == Some(&caller_word);
    }

    if *topic0 == WITHDRAWAL_REQUESTED_TOPIC {
        return log.address() == ZONE_OUTBOX_ADDRESS && topics.get(2) == Some(&caller_word);
    }

    if *topic0 == MASTER_REGISTERED_TOPIC {
        return log.address() == ZONE_ADDRESS_REGISTRY_ADDRESS
            && IZoneAddressRegistry::MasterRegistered::decode_log(&log.inner).is_ok_and(|event| {
                crate::policy::is_registration_party(*caller, event.recipient, event.creator)
            });
    }

    if *topic0 == TRANSFER_TOPIC || *topic0 == APPROVAL_TOPIC || *topic0 == TRANSFER_WITH_MEMO_TOPIC
    {
        // topic1 or topic2 must match caller
        topics.get(1) == Some(&caller_word) || topics.get(2) == Some(&caller_word)
    } else if *topic0 == MINT_TOPIC || *topic0 == BURN_TOPIC {
        // topic1 must match caller
        topics.get(1) == Some(&caller_word)
    } else {
        false
    }
}

/// Returns whether the authenticated caller is a stakeholder in a receipt-bearing
/// `ReceivePolicyGuard.TransferBlocked` log.
fn is_transfer_blocked_caller_eligible(log: &Log, caller: &Address) -> bool {
    if log.address() != RECEIVE_POLICY_GUARD_ADDRESS {
        return false;
    }

    let Ok(event) = IReceivePolicyGuard::TransferBlocked::decode_log(&log.inner) else {
        return false;
    };
    let event = event.data;
    let Ok(receipt) = IReceivePolicyGuard::ClaimReceiptV1::try_from(event.receipt) else {
        return false;
    };

    *caller == event.receiver
        || *caller == receipt.originator
        || (!receipt.recoveryAuthority.is_zero() && *caller == receipt.recoveryAuthority)
}

/// Whether `log` is one of `account`'s logs.
///
/// A log is included only when **both** of the following hold:
/// 1. Its topic0 is one of the [`WHITELISTED_TOPICS`].
/// 2. `account` is eligible per [`is_caller_eligible`].
fn is_log_visible(log: &Log, account: &Address) -> bool {
    log.topic0().is_some_and(|t| WHITELISTED_TOPICS.contains(t)) && is_caller_eligible(log, account)
}

/// Renumbers ordering fields on a sequence of logs so that
/// `(transactionHash, logIndex)` is stable and per-tx, without leaking
/// how many other logs preceded them.
///
/// `logIndex` restarts at `0` for each new tx and increments for each
/// subsequent log within that same tx.
/// `transactionIndex` is always zeroed to hide ordering within the block.
#[derive(Default)]
pub struct LogOrderingRedactor {
    current_tx: Option<B256>,
    next_index: u64,
}

impl LogOrderingRedactor {
    /// Redact the ordering fields of a single already-visible log.
    pub fn redact(&mut self, mut log: Log) -> Log {
        if self.current_tx != log.transaction_hash {
            self.current_tx = log.transaction_hash;
            self.next_index = 0;
        }
        log.transaction_index = Some(0);
        log.log_index = Some(self.next_index);
        self.next_index += 1;
        log
    }
}

/// Filters logs to `scope`'s, renumbering the `log_index` via [`LogOrderingRedactor`].
pub fn filter_logs(logs: Vec<Log>, scope: LogScope) -> Vec<Log> {
    let mut redactor = LogOrderingRedactor::default();
    logs.into_iter()
        .filter(|log| scope.includes(log))
        .map(|log| redactor.redact(log))
        .collect()
}

/// Filters a receipt's logs for its sender and recomputes `logsBloom`.
pub fn filter_receipt_logs(mut receipt: TempoTransactionReceipt) -> TempoTransactionReceipt {
    let caller = receipt.from();
    receipt.inner.transaction_index = Some(0);
    receipt.inner.inner.receipt.cumulative_gas_used = receipt.inner.gas_used;
    let logs = core::mem::take(&mut receipt.inner.inner.receipt.logs);
    receipt.inner.inner.receipt.logs = filter_logs(logs, LogScope::Account(caller));
    receipt.inner.inner.logs_bloom = receipt.inner.inner.receipt.bloom();
    receipt
}

/// Scopes a user-supplied filter to enabled zone tokens, the receive-policy guard, the zone inbox,
/// the zone outbox and the address registry.
pub fn scope_filter_addresses(
    filter: &mut Filter,
    zone_tokens: &[Address],
) -> Result<(), JsonRpcError> {
    let requested_addresses: Vec<Address> = filter.address.iter().copied().collect();

    if requested_addresses.is_empty() {
        let mut allowed_addresses = zone_tokens.to_vec();
        allowed_addresses.push(RECEIVE_POLICY_GUARD_ADDRESS);
        allowed_addresses.push(ZONE_INBOX_ADDRESS);
        allowed_addresses.push(ZONE_OUTBOX_ADDRESS);
        allowed_addresses.push(ZONE_ADDRESS_REGISTRY_ADDRESS);
        filter.address = FilterSet::from(allowed_addresses);
        return Ok(());
    }

    if requested_addresses.iter().all(|address| {
        zone_tokens.contains(address)
            || *address == RECEIVE_POLICY_GUARD_ADDRESS
            || *address == ZONE_INBOX_ADDRESS
            || *address == ZONE_OUTBOX_ADDRESS
            || *address == ZONE_ADDRESS_REGISTRY_ADDRESS
    }) {
        Ok(())
    } else {
        Err(JsonRpcError::invalid_params("invalid filter address"))
    }
}

/// Scopes a user-supplied filter to only match whitelisted event topics.
///
/// Intersects the user's requested topic0 with [`WHITELISTED_TOPICS`].
/// If the user omitted topic0, restricts to the whitelisted set.
/// If the intersection is empty, sets topic0 to a dummy that will match nothing.
///
/// The post-filter in [`filter_logs`] remains the actual privacy enforcement;
/// this pre-filter reduces DB scan volume and timing side-channels.
pub fn scope_filter(filter: &mut Filter) {
    // --- Topic0 scoping ---
    let user_topic0: Vec<B256> = filter.topics[0].iter().copied().collect();

    let scoped_topic0: Vec<B256> = if user_topic0.is_empty() {
        // User didn't specify — restrict to whitelisted events
        WHITELISTED_TOPICS.to_vec()
    } else {
        // Intersect user's requested topics with whitelist
        user_topic0
            .into_iter()
            .filter(|t| WHITELISTED_TOPICS.contains(t))
            .collect()
    };

    if scoped_topic0.is_empty() {
        // No matching topics — use a dummy topic that will never match
        filter.topics[0] = FilterSet::from(B256::ZERO);
    } else {
        filter.topics[0] = FilterSet::from(scoped_topic0);
    }
}

/// Scopes a filter to one account: `caller` if topic1, topic2 or (for `MasterRegistered`,
/// `DepositProcessed` and `DepositFailed` with `to`) topic3 names it, else their only address.
fn scope_filter_to_account(filter: &mut Filter, caller: &Address) -> Result<Address, JsonRpcError> {
    // The address registry emits only `MasterRegistered`, so a registry-only query without topic0
    // asks for it, and its creator topic3 scopes like a recipient topic1.
    if filter.topics[0].is_empty()
        && filter.address.len() == 1
        && filter.address.contains(&ZONE_ADDRESS_REGISTRY_ADDRESS)
    {
        filter.topics[0] = FilterSet::from(MASTER_REGISTERED_TOPIC);
    }
    scope_filter(filter);
    if filter.topics[0].len() == 1 && filter.topics[0].contains(&B256::ZERO) {
        return Ok(*caller);
    }

    // The account a topic position names: the caller if among them, or else its only address.
    let named = |position: usize| {
        let topics = &filter.topics[position];
        if topics.contains(&caller.into_word()) {
            return Some(*caller);
        }
        let word = topics.iter().next().filter(|_| topics.len() == 1)?;
        let account = Address::from_word(*word);
        (account.into_word() == *word).then_some(account)
    };
    // topic3 names an account only in `MasterRegistered`, `DepositProcessed` and `DepositFailed`
    // with `to`; in other events it is data such as a memo, so it scopes only a filter that asks
    // for those events alone.
    let topic3_names_account = filter.topics[0]
        .iter()
        .all(|topic| ACCOUNT_IN_TOPIC3.contains(topic));
    let mut candidates = [
        (1, named(1)),
        (2, named(2)),
        (3, named(3).filter(|_| topic3_names_account)),
    ];
    // Positions naming the caller come first, so the caller's own filters keep their meaning.
    candidates.sort_by_key(|(_, account)| *account != Some(*caller));
    for (position, account) in candidates.into_iter().filter_map(|(p, a)| Some((p, a?))) {
        let topic0 = filter.topics[0]
            .iter()
            .copied()
            .filter(|topic| match position {
                1 => !NO_ACCOUNT_IN_TOPIC1.contains(topic),
                2 => ACCOUNT_IN_TOPIC2.contains(topic),
                _ => ACCOUNT_IN_TOPIC3.contains(topic),
            })
            .collect::<Vec<_>>();
        if !topic0.is_empty() {
            filter.topics[0] = FilterSet::from(topic0);
            filter.topics[position] = FilterSet::from(account.into_word());
            return Ok(account);
        }
    }

    Err(JsonRpcError::invalid_params(ACCOUNT_SCOPED_FILTER_ERROR))
}

/// Scopes a filter to one org's `ZoneIdentity` events or one account's logs; access is unchecked.
pub fn scope_log_filter(
    filter: &mut Filter,
    caller: &Address,
    zone_tokens: &[Address],
) -> Result<LogScope, JsonRpcError> {
    if filter.address.len() != 1 || !filter.address.contains(&ZONE_IDENTITY_ADDRESS) {
        scope_filter_addresses(filter, zone_tokens)?;
        return scope_filter_to_account(filter, caller).map(LogScope::Account);
    }
    for (position, events) in [(1, &ORG_IN_TOPIC1[..]), (2, &ORG_IN_TOPIC2[..])] {
        let topics = &filter.topics[position];
        let org = (topics.iter().next())
            .filter(|_| topics.len() == 1)
            .and_then(|word| u64::try_from(U256::from_be_bytes(word.0)).ok());
        let requested = &filter.topics[0];
        let topic0 = events
            .iter()
            .copied()
            .filter(|topic| requested.is_empty() || requested.contains(topic))
            .collect::<Vec<_>>();
        if let Some(org) = org
            && !topic0.is_empty()
        {
            filter.topics[0] = FilterSet::from(topic0);
            return Ok(LogScope::Org(org));
        }
    }
    Err(JsonRpcError::invalid_params(ORG_SCOPED_FILTER_ERROR))
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy_consensus::ReceiptWithBloom;
    use alloy_primitives::{Address, Bytes, LogData, TxHash, U256, address, keccak256};
    use alloy_rpc_types_eth::TransactionReceipt;
    use alloy_sol_types::SolValue;
    use tempo_alloy::rpc::TempoTransactionReceipt;
    use tempo_primitives::{TempoReceipt, TempoTxType};
    use test_case::test_case;

    /// Build a test `Log` with the given emitting address and topics.
    fn make_log(emitter: Address, topics: Vec<B256>) -> Log {
        Log {
            inner: alloy_primitives::Log {
                address: emitter,
                data: LogData::new_unchecked(topics, Bytes::new()),
            },
            block_hash: None,
            block_number: None,
            block_timestamp: None,
            transaction_hash: None,
            transaction_index: None,
            log_index: None,
            removed: false,
        }
    }

    /// Build a test `Log` carrying real (pre-redaction) ordering metadata so
    /// tests can assert the ordering fields are actually rewritten.
    fn make_log_in_tx(emitter: Address, topics: Vec<B256>, tx_hash: B256, log_index: u64) -> Log {
        let mut log = make_log(emitter, topics);
        log.transaction_hash = Some(tx_hash);
        log.transaction_index = Some(42);
        log.log_index = Some(log_index);
        log
    }

    fn make_transfer_blocked_log(
        emitter: Address,
        receiver: Address,
        originator: Address,
        recovery_authority: Address,
    ) -> Log {
        let token = address!("0x20c0000000000000000000000000000000000001");
        let receipt = IReceivePolicyGuard::ClaimReceiptV1::new(
            token,
            recovery_authority,
            originator,
            receiver,
            1_234,
            42,
            1,
            IReceivePolicyGuard::InboundKind::TRANSFER,
            B256::ZERO,
        );
        let event = IReceivePolicyGuard::TransferBlocked {
            token,
            receiver,
            blockedNonce: receipt.blockedNonce,
            amount: U256::from(100),
            receiptVersion: receipt.version,
            receipt: receipt.abi_encode().into(),
        };
        let mut log = make_log(emitter, Vec::new());
        log.inner.data = event.encode_log_data();
        log
    }

    fn make_receipt(from: Address, logs: Vec<Log>) -> TempoTransactionReceipt {
        let receipt = TempoReceipt {
            tx_type: TempoTxType::Legacy,
            success: true,
            cumulative_gas_used: 21_000,
            logs,
        };

        TempoTransactionReceipt {
            inner: TransactionReceipt {
                inner: ReceiptWithBloom::from(receipt),
                transaction_hash: TxHash::with_last_byte(1),
                transaction_index: Some(0),
                block_hash: Some(B256::with_last_byte(2)),
                block_number: Some(1),
                gas_used: 21_000,
                effective_gas_price: 1,
                blob_gas_used: None,
                blob_gas_price: None,
                from,
                to: Some(Address::ZERO),
                contract_address: None,
            },
            fee_token: None,
            fee_payer: from,
        }
    }

    // ---------------------------------------------------------------
    // is_caller_eligible — Transfer
    // ---------------------------------------------------------------

    #[test]
    fn transfer_eligible_as_sender() {
        let caller = Address::with_last_byte(1);
        let other = Address::with_last_byte(2);
        let log = make_log(
            Address::ZERO,
            vec![TRANSFER_TOPIC, caller.into_word(), other.into_word()],
        );
        assert!(is_caller_eligible(&log, &caller));
    }

    #[test]
    fn transfer_eligible_as_receiver() {
        let caller = Address::with_last_byte(1);
        let other = Address::with_last_byte(2);
        let log = make_log(
            Address::ZERO,
            vec![TRANSFER_TOPIC, other.into_word(), caller.into_word()],
        );
        assert!(is_caller_eligible(&log, &caller));
    }

    #[test]
    fn transfer_rejected_when_not_participant() {
        let caller = Address::with_last_byte(1);
        let a = Address::with_last_byte(2);
        let b = Address::with_last_byte(3);
        let log = make_log(
            Address::ZERO,
            vec![TRANSFER_TOPIC, a.into_word(), b.into_word()],
        );
        assert!(!is_caller_eligible(&log, &caller));
    }

    // ---------------------------------------------------------------
    // is_caller_eligible — Approval
    // ---------------------------------------------------------------

    #[test]
    fn approval_eligible_as_owner() {
        let caller = Address::with_last_byte(1);
        let spender = Address::with_last_byte(2);
        let log = make_log(
            Address::ZERO,
            vec![APPROVAL_TOPIC, caller.into_word(), spender.into_word()],
        );
        assert!(is_caller_eligible(&log, &caller));
    }

    #[test]
    fn approval_eligible_as_spender() {
        let caller = Address::with_last_byte(1);
        let owner = Address::with_last_byte(2);
        let log = make_log(
            Address::ZERO,
            vec![APPROVAL_TOPIC, owner.into_word(), caller.into_word()],
        );
        assert!(is_caller_eligible(&log, &caller));
    }

    #[test]
    fn approval_rejected_when_not_participant() {
        let caller = Address::with_last_byte(1);
        let a = Address::with_last_byte(2);
        let b = Address::with_last_byte(3);
        let log = make_log(
            Address::ZERO,
            vec![APPROVAL_TOPIC, a.into_word(), b.into_word()],
        );
        assert!(!is_caller_eligible(&log, &caller));
    }

    // ---------------------------------------------------------------
    // is_caller_eligible — TransferWithMemo
    // ---------------------------------------------------------------

    #[test]
    fn transfer_with_memo_eligible_as_sender() {
        let caller = Address::with_last_byte(1);
        let other = Address::with_last_byte(2);
        let log = make_log(
            Address::ZERO,
            vec![
                TRANSFER_WITH_MEMO_TOPIC,
                caller.into_word(),
                other.into_word(),
            ],
        );
        assert!(is_caller_eligible(&log, &caller));
    }

    #[test]
    fn transfer_with_memo_eligible_as_receiver() {
        let caller = Address::with_last_byte(1);
        let other = Address::with_last_byte(2);
        let log = make_log(
            Address::ZERO,
            vec![
                TRANSFER_WITH_MEMO_TOPIC,
                other.into_word(),
                caller.into_word(),
            ],
        );
        assert!(is_caller_eligible(&log, &caller));
    }

    #[test]
    fn transfer_with_memo_rejected_when_not_participant() {
        let caller = Address::with_last_byte(1);
        let a = Address::with_last_byte(2);
        let b = Address::with_last_byte(3);
        let log = make_log(
            Address::ZERO,
            vec![TRANSFER_WITH_MEMO_TOPIC, a.into_word(), b.into_word()],
        );
        assert!(!is_caller_eligible(&log, &caller));
    }

    // ---------------------------------------------------------------
    // is_caller_eligible — Mint / Burn
    // ---------------------------------------------------------------

    #[test]
    fn mint_eligible_as_recipient() {
        let caller = Address::with_last_byte(1);
        let log = make_log(Address::ZERO, vec![MINT_TOPIC, caller.into_word()]);
        assert!(is_caller_eligible(&log, &caller));
    }

    #[test]
    fn mint_rejected_when_not_recipient() {
        let caller = Address::with_last_byte(1);
        let other = Address::with_last_byte(2);
        let log = make_log(Address::ZERO, vec![MINT_TOPIC, other.into_word()]);
        assert!(!is_caller_eligible(&log, &caller));
    }

    #[test]
    fn burn_eligible_as_burner() {
        let caller = Address::with_last_byte(1);
        let log = make_log(Address::ZERO, vec![BURN_TOPIC, caller.into_word()]);
        assert!(is_caller_eligible(&log, &caller));
    }

    #[test]
    fn burn_rejected_when_not_burner() {
        let caller = Address::with_last_byte(1);
        let other = Address::with_last_byte(2);
        let log = make_log(Address::ZERO, vec![BURN_TOPIC, other.into_word()]);
        assert!(!is_caller_eligible(&log, &caller));
    }

    // ---------------------------------------------------------------
    // is_caller_eligible — TransferBlocked
    // ---------------------------------------------------------------

    #[test]
    fn transfer_blocked_visibility_is_receipt_scoped() {
        let receiver = Address::with_last_byte(1);
        let originator = Address::with_last_byte(2);
        let recovery = Address::with_last_byte(3);
        let outsider = Address::with_last_byte(4);
        let log =
            make_transfer_blocked_log(RECEIVE_POLICY_GUARD_ADDRESS, receiver, originator, recovery);

        assert!(is_log_visible(&log, &receiver));
        assert!(is_log_visible(&log, &originator));
        assert!(is_log_visible(&log, &recovery));
        assert!(!is_log_visible(&log, &outsider));

        let filtered = filter_receipt_logs(make_receipt(originator, vec![log.clone()]));
        assert_eq!(filtered.inner.logs().len(), 1);

        let mut spoofed = log.clone();
        spoofed.inner.address = Address::ZERO;
        assert!(!is_log_visible(&spoofed, &receiver));

        let mut malformed = log;
        malformed.inner.data.data = Bytes::new();
        assert!(!is_log_visible(&malformed, &receiver));
    }

    // ---------------------------------------------------------------
    // is_caller_eligible — unknown / empty topic
    // ---------------------------------------------------------------

    #[test]
    fn unknown_topic_rejected() {
        let caller = Address::with_last_byte(1);
        let unknown = B256::with_last_byte(0xff);
        let log = make_log(Address::ZERO, vec![unknown, caller.into_word()]);
        assert!(!is_caller_eligible(&log, &caller));
    }

    #[test]
    fn empty_topics_rejected() {
        let caller = Address::with_last_byte(1);
        let log = make_log(Address::ZERO, vec![]);
        assert!(!is_caller_eligible(&log, &caller));
    }

    // ---------------------------------------------------------------
    // filter_logs
    // ---------------------------------------------------------------

    #[test]
    fn filter_logs_keeps_eligible_and_drops_others() {
        let zone_token = address!("0x000000000000000000000000000000000000aaaa");
        let caller = Address::with_last_byte(1);
        let other = Address::with_last_byte(2);

        let eligible = make_log(
            zone_token,
            vec![TRANSFER_TOPIC, caller.into_word(), other.into_word()],
        );
        let wrong_topic = make_log(
            zone_token,
            vec![B256::with_last_byte(0x01), caller.into_word()],
        );
        let not_eligible = make_log(
            zone_token,
            vec![TRANSFER_TOPIC, other.into_word(), other.into_word()],
        );

        let logs = vec![eligible.clone(), wrong_topic, not_eligible];
        let result = filter_logs(logs, LogScope::Account(caller));

        assert_eq!(result.len(), 1);
        let mut expected = eligible;
        expected.transaction_index = Some(0);
        expected.log_index = Some(0);
        assert_eq!(result[0], expected);
    }

    #[test]
    fn filter_logs_empty_input() {
        let caller = Address::with_last_byte(1);
        let result = filter_logs(vec![], LogScope::Account(caller));
        assert!(result.is_empty());
    }

    #[test]
    fn filter_logs_renumbers_log_index_per_transaction() {
        let zone_token = address!("0x000000000000000000000000000000000000aaaa");
        let caller = Address::with_last_byte(1);
        let other = Address::with_last_byte(2);

        let tx_a = B256::with_last_byte(0xaa);
        let tx_b = B256::with_last_byte(0xbb);

        // tx A: two caller-visible logs separated by one the caller can't see.
        // Real (block-global) log indices are non-contiguous and must be erased.
        let a_visible_0 = make_log_in_tx(
            zone_token,
            vec![TRANSFER_TOPIC, caller.into_word(), other.into_word()],
            tx_a,
            7,
        );
        let a_hidden = make_log_in_tx(
            zone_token,
            vec![TRANSFER_TOPIC, other.into_word(), other.into_word()],
            tx_a,
            8,
        );
        let a_visible_1 = make_log_in_tx(
            zone_token,
            vec![APPROVAL_TOPIC, caller.into_word(), other.into_word()],
            tx_a,
            9,
        );
        // tx B: a single caller-visible log; numbering must restart at 0.
        let b_visible_0 = make_log_in_tx(
            zone_token,
            vec![TRANSFER_TOPIC, other.into_word(), caller.into_word()],
            tx_b,
            3,
        );

        let result = filter_logs(
            vec![a_visible_0, a_hidden, a_visible_1, b_visible_0],
            LogScope::Account(caller),
        );

        // Only the caller's three logs survive, in order.
        let ordering: Vec<_> = result
            .iter()
            .map(|log| (log.transaction_hash, log.transaction_index, log.log_index))
            .collect();
        assert_eq!(
            ordering,
            vec![
                // tx A: renumbered 0, 1 among the caller's visible logs.
                (Some(tx_a), Some(0), Some(0)),
                (Some(tx_a), Some(0), Some(1)),
                // tx B: restarts at 0.
                (Some(tx_b), Some(0), Some(0)),
            ]
        );
    }

    #[test]
    fn log_ordering_is_consistent_between_batch_and_stream() {
        // The same visible logs numbered once via `filter_logs` (the batch
        // `eth_getLogs` path) and once by driving `LogOrderingRedactor` a log at a
        // time (the `eth_subscribe("logs")` stream path) must agree, so a log's
        // `(transactionHash, logIndex)` is identical regardless of which RPC
        // surfaced it.
        let caller = Address::with_last_byte(1);
        let other = Address::with_last_byte(2);
        let tx_a = B256::with_last_byte(0xaa);
        let tx_b = B256::with_last_byte(0xbb);

        let visible = vec![
            make_log_in_tx(
                Address::ZERO,
                vec![TRANSFER_TOPIC, caller.into_word(), other.into_word()],
                tx_a,
                5,
            ),
            make_log_in_tx(
                Address::ZERO,
                vec![APPROVAL_TOPIC, caller.into_word(), other.into_word()],
                tx_a,
                6,
            ),
            make_log_in_tx(
                Address::ZERO,
                vec![TRANSFER_TOPIC, other.into_word(), caller.into_word()],
                tx_b,
                9,
            ),
        ];

        let batch = filter_logs(visible.clone(), LogScope::Account(caller));

        // Mirror the WS stream: filter, then feed survivors one at a time.
        let mut redactor = LogOrderingRedactor::default();
        let streamed: Vec<Log> = visible
            .into_iter()
            .filter(|log| is_log_visible(log, &caller))
            .map(|log| redactor.redact(log))
            .collect();

        assert_eq!(batch, streamed);
        let indices: Vec<_> = batch
            .iter()
            .map(|log| (log.transaction_index, log.log_index))
            .collect();
        assert_eq!(
            indices,
            vec![(Some(0), Some(0)), (Some(0), Some(1)), (Some(0), Some(0))]
        );
    }

    #[test]
    fn filter_receipt_logs_recomputes_logs_and_bloom() {
        let caller = Address::with_last_byte(1);
        let other = Address::with_last_byte(2);
        let third = Address::with_last_byte(3);
        let hidden_topic = keccak256(b"PolicyUpdated(address,uint256)");

        let visible = make_log(
            Address::ZERO,
            vec![TRANSFER_TOPIC, caller.into_word(), other.into_word()],
        );
        let hidden_transfer = make_log(
            Address::ZERO,
            vec![TRANSFER_TOPIC, other.into_word(), third.into_word()],
        );
        let hidden_event = make_log(Address::ZERO, vec![hidden_topic, caller.into_word()]);

        let filtered = filter_receipt_logs(make_receipt(
            caller,
            vec![
                visible.clone(),
                hidden_transfer.clone(),
                hidden_event.clone(),
            ],
        ));

        let mut expected_visible = visible;
        expected_visible.transaction_index = Some(0);
        expected_visible.log_index = Some(0);

        assert_eq!(
            filtered.inner.logs(),
            std::slice::from_ref(&expected_visible)
        );
        assert_eq!(filtered.inner.transaction_index, Some(0));
        assert_eq!(
            filtered.inner.inner.receipt.cumulative_gas_used,
            filtered.inner.gas_used
        );
        assert_eq!(
            filtered.inner.inner.logs_bloom,
            alloy_primitives::logs_bloom(filtered.inner.logs().iter().map(|log| log.as_ref())),
        );
        assert_ne!(
            filtered.inner.inner.logs_bloom,
            alloy_primitives::logs_bloom(
                [expected_visible, hidden_transfer, hidden_event]
                    .iter()
                    .map(|log| log.as_ref())
            ),
        );
    }

    // ---------------------------------------------------------------
    // scope_filter
    // ---------------------------------------------------------------

    #[test]
    fn scope_filter_scopes_topic0() {
        let mut filter = Filter::default();
        scope_filter(&mut filter);
        for topic in &WHITELISTED_TOPICS {
            assert!(filter.topics[0].contains(topic));
        }
        assert_eq!(filter.topics[0].len(), WHITELISTED_TOPICS.len());
    }

    #[test]
    fn scope_filter_intersects_topic0() {
        let bogus_topic = B256::with_last_byte(0xff);
        let mut filter = Filter::default();
        filter.topics[0] = FilterSet::from(vec![TRANSFER_TOPIC, bogus_topic]);
        scope_filter(&mut filter);
        assert!(filter.topics[0].contains(&TRANSFER_TOPIC));
        assert!(!filter.topics[0].contains(&bogus_topic));
        assert_eq!(filter.topics[0].len(), 1);
    }

    #[test]
    fn scope_filter_empty_intersection() {
        let bogus = B256::with_last_byte(0xff);
        let mut filter = Filter::default();
        filter.topics[0] = FilterSet::from(bogus);
        scope_filter(&mut filter);
        assert_eq!(filter.topics[0], FilterSet::from(B256::ZERO));
    }

    #[test]
    fn scope_filter_to_account_scopes_topic1_caller() {
        let caller = Address::with_last_byte(1);
        let other = Address::with_last_byte(2);
        let caller_topic = caller.into_word();
        let other_topic = other.into_word();
        let mut filter = Filter::default();
        filter.topics[1] = FilterSet::from(vec![caller_topic, other_topic]);
        filter.topics[2] = FilterSet::from(other_topic);

        assert_eq!(
            scope_filter_to_account(&mut filter, &caller).unwrap(),
            caller
        );

        for topic in NO_ACCOUNT_IN_TOPIC1 {
            assert!(!filter.topics[0].contains(&topic));
        }
        assert_eq!(
            filter.topics[0].len(),
            WHITELISTED_TOPICS.len() - NO_ACCOUNT_IN_TOPIC1.len()
        );
        assert_eq!(filter.topics[1], FilterSet::from(caller_topic));
        assert_eq!(filter.topics[2], FilterSet::from(other_topic));
    }

    #[test]
    fn scope_filter_to_account_scopes_topic2_caller_for_two_party_events() {
        let caller = Address::with_last_byte(1);
        let other = Address::with_last_byte(2);
        let caller_topic = caller.into_word();
        let other_topic = other.into_word();
        let mut filter = Filter::default();
        filter.topics[0] =
            FilterSet::from(vec![TRANSFER_TOPIC, TRANSFER_BLOCKED_TOPIC, MINT_TOPIC]);
        filter.topics[1] = FilterSet::from(other_topic);
        filter.topics[2] = FilterSet::from(vec![caller_topic, other.into_word()]);

        assert_eq!(
            scope_filter_to_account(&mut filter, &caller).unwrap(),
            caller
        );

        assert_eq!(
            filter.topics[0],
            FilterSet::from(vec![TRANSFER_TOPIC, TRANSFER_BLOCKED_TOPIC])
        );
        assert_eq!(filter.topics[1], FilterSet::from(other_topic));
        assert_eq!(filter.topics[2], FilterSet::from(caller_topic));
    }

    #[test]
    fn scope_filter_to_account_scopes_the_only_other_account() {
        let caller = Address::with_last_byte(1);
        let a = Address::with_last_byte(2);
        let b = Address::with_last_byte(3);
        let mut filter = Filter::default();
        filter.topics[0] = FilterSet::from(TRANSFER_TOPIC);
        filter.topics[1] = FilterSet::from(a.into_word());
        filter.topics[2] = FilterSet::from(b.into_word());
        assert_eq!(scope_filter_to_account(&mut filter, &caller).unwrap(), a);
        assert_eq!(filter.topics[1], FilterSet::from(a.into_word()));
        assert_eq!(filter.topics[2], FilterSet::from(b.into_word()));

        let mut filter = Filter::default();
        filter.topics[0] = FilterSet::from(vec![TRANSFER_TOPIC, MINT_TOPIC]);
        filter.topics[2] = FilterSet::from(b.into_word());
        assert_eq!(scope_filter_to_account(&mut filter, &caller).unwrap(), b);
        assert_eq!(filter.topics[0], FilterSet::from(TRANSFER_TOPIC));
    }

    #[test_case(vec![Address::with_last_byte(2).into_word(), Address::with_last_byte(3).into_word()])]
    #[test_case(vec![B256::repeat_byte(0xff)])]
    #[test_case(vec![])]
    fn scope_filter_to_account_rejects_unnamed_account(topic1: Vec<B256>) {
        let mut filter = Filter::default();
        filter.topics[1] = FilterSet::from(topic1);

        let err = scope_filter_to_account(&mut filter, &Address::with_last_byte(1)).unwrap_err();

        assert_eq!(err.code, JsonRpcError::invalid_params("").code);
        assert_eq!(err.message, ACCOUNT_SCOPED_FILTER_ERROR);
    }

    #[test]
    fn scope_filter_to_account_rejects_topic2_only_for_one_party_events() {
        let caller = Address::with_last_byte(1);
        let mut filter = Filter::default();
        filter.topics[0] = FilterSet::from(MINT_TOPIC);
        filter.topics[2] = FilterSet::from(caller.into_word());

        let err = scope_filter_to_account(&mut filter, &caller).unwrap_err();

        assert_eq!(err.code, JsonRpcError::invalid_params("").code);
        assert_eq!(err.message, ACCOUNT_SCOPED_FILTER_ERROR);
    }

    #[test]
    fn scope_filter_addresses_scopes_omitted_address() {
        let token_a = Address::with_last_byte(0xaa);
        let token_b = Address::with_last_byte(0xbb);
        let mut filter = Filter::default();

        scope_filter_addresses(&mut filter, &[token_a, token_b]).unwrap();

        assert!(filter.address.contains(&token_a));
        assert!(filter.address.contains(&token_b));
        assert!(filter.address.contains(&RECEIVE_POLICY_GUARD_ADDRESS));
        assert!(filter.address.contains(&ZONE_INBOX_ADDRESS));
        assert!(filter.address.contains(&ZONE_OUTBOX_ADDRESS));
        assert!(filter.address.contains(&ZONE_ADDRESS_REGISTRY_ADDRESS));
        assert_eq!(filter.address.len(), 6);
    }

    #[test]
    fn scope_filter_addresses_allows_enabled_addresses() {
        let token = Address::with_last_byte(0xaa);
        for address in [
            token,
            RECEIVE_POLICY_GUARD_ADDRESS,
            ZONE_INBOX_ADDRESS,
            ZONE_OUTBOX_ADDRESS,
            ZONE_ADDRESS_REGISTRY_ADDRESS,
        ] {
            let mut filter = Filter {
                address: FilterSet::from(address),
                ..Default::default()
            };

            scope_filter_addresses(&mut filter, &[token]).unwrap();

            assert_eq!(filter.address, FilterSet::from(address));
        }
    }

    #[test]
    fn scope_filter_addresses_rejects_non_zone_token_address() {
        let token = Address::with_last_byte(0xaa);
        let other = Address::with_last_byte(0xcc);
        let mut filter = Filter {
            address: FilterSet::from(vec![token, other]),
            ..Default::default()
        };

        let err = scope_filter_addresses(&mut filter, &[token]).unwrap_err();

        assert_eq!(err.code, JsonRpcError::invalid_params("").code);
        assert_eq!(err.message, "invalid filter address");
    }

    // ---------------------------------------------------------------
    // TIP-1094 virtual deposit results
    // ---------------------------------------------------------------

    fn virtual_deposit_logs(emitter: Address, to: Address, originator: Address) -> [Log; 2] {
        let token = address!("0x20c0000000000000000000000000000000000001");
        let processed = IZoneInbox::VirtualDepositProcessed {
            to,
            originator,
            depositHash: B256::repeat_byte(0xd0),
            token,
            amount: 500,
            version: 1,
            masterId: Default::default(),
            userTag: Default::default(),
            memo: B256::ZERO,
        };
        let failed = IZoneInbox::VirtualDepositFailed {
            to,
            originator,
            depositHash: B256::repeat_byte(0xd1),
            token,
            amount: 300,
            masterId: Default::default(),
            userTag: Default::default(),
        };
        [processed.encode_log_data(), failed.encode_log_data()].map(|data| {
            let mut log = make_log(emitter, Vec::new());
            log.inner.data = data;
            log
        })
    }

    #[test]
    fn virtual_deposit_results_are_visible_only_to_their_recipient() {
        let recipient = Address::with_last_byte(1);
        let originator = Address::with_last_byte(2);
        let other = Address::with_last_byte(3);
        for log in virtual_deposit_logs(ZONE_INBOX_ADDRESS, recipient, originator) {
            assert!(is_log_visible(&log, &recipient));
            assert!(!is_log_visible(&log, &originator));
            assert!(!is_log_visible(&log, &other));
        }
        for log in virtual_deposit_logs(Address::with_last_byte(0xee), recipient, originator) {
            assert!(!is_log_visible(&log, &recipient), "only inbox logs count");
        }
    }

    #[test]
    fn master_registrations_are_visible_only_to_their_recipient_and_creator() {
        let recipient = Address::with_last_byte(1);
        let creator = Address::with_last_byte(2);
        let other = Address::with_last_byte(3);
        let registered = |creator: Address| {
            let mut log = make_log(ZONE_ADDRESS_REGISTRY_ADDRESS, Vec::new());
            log.inner.data = IZoneAddressRegistry::MasterRegistered {
                recipient,
                masterId: Default::default(),
                creator,
                requestHash: B256::repeat_byte(0x11),
            }
            .encode_log_data();
            log
        };

        let log = registered(creator);
        assert!(is_log_visible(&log, &recipient));
        assert!(is_log_visible(&log, &creator));
        assert!(!is_log_visible(&log, &other));

        let log = registered(Address::ZERO);
        assert!(is_log_visible(&log, &recipient));
        assert!(!is_log_visible(&log, &Address::ZERO));
        assert!(!is_log_visible(&log, &other));

        let mut spoofed = make_log(Address::with_last_byte(0xee), Vec::new());
        spoofed.inner.data = registered(creator).inner.data;
        assert!(!is_log_visible(&spoofed, &recipient));
        assert!(!is_log_visible(&spoofed, &creator));
    }

    #[test]
    fn scope_filter_to_account_scopes_master_registered_creator_to_topic3() {
        let caller = Address::with_last_byte(1);
        let mut filter = Filter::default().event_signature(MASTER_REGISTERED_TOPIC);
        filter.topics[3] = FilterSet::from(caller.into_word());
        assert_eq!(
            scope_filter_to_account(&mut filter, &caller).unwrap(),
            caller
        );
        assert_eq!(filter.topics[0], FilterSet::from(MASTER_REGISTERED_TOPIC));
        assert_eq!(filter.topics[3], FilterSet::from(caller.into_word()));

        // A registry-only query without topic0 asks for MasterRegistered.
        let mut registry_only = Filter {
            address: FilterSet::from(ZONE_ADDRESS_REGISTRY_ADDRESS),
            ..Default::default()
        };
        registry_only.topics[3] = FilterSet::from(caller.into_word());
        assert_eq!(
            scope_filter_to_account(&mut registry_only, &caller).unwrap(),
            caller
        );
        assert_eq!(
            registry_only.topics[0],
            FilterSet::from(MASTER_REGISTERED_TOPIC)
        );
        assert_eq!(registry_only.topics[3], FilterSet::from(caller.into_word()));

        // A memo in topic3 that encodes the caller doesn't narrow a delegated memo-transfer filter.
        let sender = Address::with_last_byte(2);
        let mut memo = Filter::default().topic1(sender.into_word());
        memo.topics[3] = FilterSet::from(caller.into_word());
        assert_eq!(scope_filter_to_account(&mut memo, &caller).unwrap(), sender);
        assert!(memo.topics[0].contains(&TRANSFER_WITH_MEMO_TOPIC));
        assert_eq!(memo.topics[1], FilterSet::from(sender.into_word()));
        assert_eq!(memo.topics[3], FilterSet::from(caller.into_word()));

        // topic3 scopes only MasterRegistered.
        let mut transfers = Filter::default().event_signature(TRANSFER_TOPIC);
        transfers.topics[3] = FilterSet::from(caller.into_word());
        assert_eq!(
            scope_filter_to_account(&mut transfers, &caller)
                .unwrap_err()
                .message,
            ACCOUNT_SCOPED_FILTER_ERROR
        );
    }

    #[test]
    fn scope_filter_to_account_scopes_virtual_deposit_results_to_topic1() {
        let caller = Address::with_last_byte(1);
        let mut filter = Filter::default()
            .event_signature(vec![
                VIRTUAL_DEPOSIT_PROCESSED_TOPIC,
                VIRTUAL_DEPOSIT_FAILED_TOPIC,
            ])
            .topic1(caller.into_word());
        scope_filter_to_account(&mut filter, &caller).unwrap();
        assert_eq!(filter.topics[1], FilterSet::from(caller.into_word()));

        let mut by_topic2 = Filter::default()
            .event_signature(VIRTUAL_DEPOSIT_PROCESSED_TOPIC)
            .topic2(caller.into_word());
        assert!(scope_filter_to_account(&mut by_topic2, &caller).is_err());
    }

    // ---------------------------------------------------------------
    // Withdrawal requests
    // ---------------------------------------------------------------

    fn withdrawal_requested_log(emitter: Address, sender: Address, to: Address) -> Log {
        let event = IZoneOutbox::WithdrawalRequested {
            withdrawalIndex: 7,
            sender,
            token: address!("0x20c0000000000000000000000000000000000001"),
            to,
            amount: 500,
            fee: 1,
            memo: B256::ZERO,
            gasLimit: 0,
            fallbackNonce: 1,
            data: Bytes::new(),
            revealTo: Bytes::new(),
        };
        let mut log = make_log(emitter, Vec::new());
        log.inner.data = event.encode_log_data();
        log
    }

    #[test]
    fn withdrawal_requests_are_visible_only_to_their_sender() {
        let sender = Address::with_last_byte(1);
        let to = Address::with_last_byte(2);
        let log = withdrawal_requested_log(ZONE_OUTBOX_ADDRESS, sender, to);
        assert!(is_log_visible(&log, &sender));
        assert!(!is_log_visible(&log, &to));
        assert!(!is_log_visible(&log, &Address::with_last_byte(3)));
        let spoofed = withdrawal_requested_log(Address::with_last_byte(0xee), sender, to);
        assert!(!is_log_visible(&spoofed, &sender), "only outbox logs count");
    }

    #[test]
    fn scope_filter_to_account_scopes_withdrawal_requests_to_topic2() {
        let caller = Address::with_last_byte(1);
        let member = Address::with_last_byte(2);
        let mut filter = Filter::default()
            .event_signature(WITHDRAWAL_REQUESTED_TOPIC)
            .topic2(member.into_word());
        assert_eq!(
            scope_filter_to_account(&mut filter, &caller).unwrap(),
            member
        );
        assert_eq!(filter.topics[2], FilterSet::from(member.into_word()));

        let mut by_topic1 = Filter::default()
            .event_signature(WITHDRAWAL_REQUESTED_TOPIC)
            .topic1(caller.into_word());
        assert!(scope_filter_to_account(&mut by_topic1, &caller).is_err());
    }

    // ---------------------------------------------------------------
    // Deposit results and withdrawal bounce-backs
    // ---------------------------------------------------------------

    const SENDER: Address = Address::with_last_byte(1);
    const RECIPIENT: Address = Address::with_last_byte(2);

    fn inbox_log(emitter: Address, data: LogData) -> Log {
        let mut log = make_log(emitter, Vec::new());
        log.inner.data = data;
        log
    }

    fn deposit_processed() -> LogData {
        IZoneInbox::DepositProcessed {
            depositHash: B256::repeat_byte(0xd0),
            sender: SENDER,
            to: RECIPIENT,
            token: address!("0x20c0000000000000000000000000000000000001"),
            amount: 500,
            memo: B256::repeat_byte(0x33),
        }
        .encode_log_data()
    }

    fn legacy_deposit_failed() -> LogData {
        LegacyDepositFailed {
            depositHash: B256::repeat_byte(0xd1),
            sender: SENDER,
            token: address!("0x20c0000000000000000000000000000000000001"),
            amount: 500,
        }
        .encode_log_data()
    }

    fn deposit_failed_to(to: Address) -> LogData {
        DepositFailed {
            depositHash: B256::repeat_byte(0xd1),
            sender: SENDER,
            to,
            token: address!("0x20c0000000000000000000000000000000000001"),
            amount: 500,
            reason: IZoneInbox::DepositFailureReason::IdentityRejected,
        }
        .encode_log_data()
    }

    fn deposit_failed() -> LogData {
        deposit_failed_to(RECIPIENT)
    }

    fn legacy_bounce_back_processed() -> LogData {
        LegacyWithdrawalBounceBackProcessed {
            zoneFallbackRecipient: RECIPIENT,
            token: address!("0x20c0000000000000000000000000000000000001"),
            amount: 500,
        }
        .encode_log_data()
    }

    fn bounce_back_processed() -> LogData {
        WithdrawalBounceBackProcessed {
            zoneFallbackRecipient: RECIPIENT,
            fallbackNonce: 1,
            token: address!("0x20c0000000000000000000000000000000000001"),
            amount: 500,
        }
        .encode_log_data()
    }

    fn legacy_bounce_back_pending() -> LogData {
        LegacyWithdrawalBounceBackPending {
            zoneFallbackRecipient: RECIPIENT,
            token: address!("0x20c0000000000000000000000000000000000001"),
            amount: 500,
        }
        .encode_log_data()
    }

    fn bounce_back_pending() -> LogData {
        WithdrawalBounceBackPending {
            zoneFallbackRecipient: RECIPIENT,
            fallbackNonce: 1,
            token: address!("0x20c0000000000000000000000000000000000001"),
            amount: 500,
        }
        .encode_log_data()
    }

    #[test_case(deposit_processed(), RECIPIENT => true)]
    #[test_case(deposit_processed(), SENDER => false)]
    #[test_case(legacy_deposit_failed(), SENDER => true)]
    #[test_case(legacy_deposit_failed(), RECIPIENT => false)]
    #[test_case(deposit_failed(), RECIPIENT => true)]
    #[test_case(deposit_failed(), SENDER => false)]
    #[test_case(deposit_failed_to(Address::ZERO), Address::ZERO => false)]
    #[test_case(deposit_failed_to(Address::ZERO), SENDER => false)]
    #[test_case(deposit_failed_to(SENDER), SENDER => true)]
    #[test_case(legacy_bounce_back_processed(), RECIPIENT => true)]
    #[test_case(legacy_bounce_back_processed(), SENDER => false)]
    #[test_case(bounce_back_processed(), RECIPIENT => true)]
    #[test_case(bounce_back_processed(), SENDER => false)]
    #[test_case(legacy_bounce_back_pending(), RECIPIENT => true)]
    #[test_case(legacy_bounce_back_pending(), SENDER => false)]
    #[test_case(bounce_back_pending(), RECIPIENT => true)]
    #[test_case(bounce_back_pending(), SENDER => false)]
    fn inbox_results_are_visible_to_the_account_they_name(data: LogData, account: Address) -> bool {
        let spoofed = inbox_log(Address::with_last_byte(0xee), data.clone());
        assert!(!is_log_visible(&spoofed, &account), "only inbox logs count");
        is_log_visible(&inbox_log(ZONE_INBOX_ADDRESS, data), &account)
    }

    #[test]
    fn filter_receipt_logs_serves_deposit_processed_to_its_recipient_only() {
        let log = inbox_log(ZONE_INBOX_ADDRESS, deposit_processed());
        let to_recipient = filter_receipt_logs(make_receipt(RECIPIENT, vec![log.clone()]));
        assert_eq!(to_recipient.inner.logs().len(), 1);
        let to_sender = filter_receipt_logs(make_receipt(SENDER, vec![log]));
        assert!(to_sender.inner.logs().is_empty());
    }

    #[test_case(DEPOSIT_PROCESSED_TOPIC, 3 => Ok(FilterSet::from(DEPOSIT_PROCESSED_TOPIC)))]
    #[test_case(DEPOSIT_PROCESSED_TOPIC, 2 => Err(ACCOUNT_SCOPED_FILTER_ERROR.to_string()))]
    #[test_case(DEPOSIT_PROCESSED_TOPIC, 1 => Err(ACCOUNT_SCOPED_FILTER_ERROR.to_string()))]
    #[test_case(LEGACY_DEPOSIT_FAILED_TOPIC, 2 => Ok(FilterSet::from(LEGACY_DEPOSIT_FAILED_TOPIC)))]
    #[test_case(LEGACY_DEPOSIT_FAILED_TOPIC, 1 => Err(ACCOUNT_SCOPED_FILTER_ERROR.to_string()))]
    #[test_case(LEGACY_DEPOSIT_FAILED_TOPIC, 3 => Err(ACCOUNT_SCOPED_FILTER_ERROR.to_string()))]
    #[test_case(DEPOSIT_FAILED_TOPIC, 3 => Ok(FilterSet::from(DEPOSIT_FAILED_TOPIC)))]
    #[test_case(DEPOSIT_FAILED_TOPIC, 2 => Err(ACCOUNT_SCOPED_FILTER_ERROR.to_string()))]
    #[test_case(DEPOSIT_FAILED_TOPIC, 1 => Err(ACCOUNT_SCOPED_FILTER_ERROR.to_string()))]
    #[test_case(LEGACY_WITHDRAWAL_BOUNCE_BACK_PROCESSED_TOPIC, 1 => Ok(FilterSet::from(LEGACY_WITHDRAWAL_BOUNCE_BACK_PROCESSED_TOPIC)))]
    #[test_case(WITHDRAWAL_BOUNCE_BACK_PROCESSED_TOPIC, 1 => Ok(FilterSet::from(WITHDRAWAL_BOUNCE_BACK_PROCESSED_TOPIC)))]
    #[test_case(WITHDRAWAL_BOUNCE_BACK_PROCESSED_TOPIC, 2 => Err(ACCOUNT_SCOPED_FILTER_ERROR.to_string()))]
    #[test_case(LEGACY_WITHDRAWAL_BOUNCE_BACK_PENDING_TOPIC, 1 => Ok(FilterSet::from(LEGACY_WITHDRAWAL_BOUNCE_BACK_PENDING_TOPIC)))]
    #[test_case(WITHDRAWAL_BOUNCE_BACK_PENDING_TOPIC, 1 => Ok(FilterSet::from(WITHDRAWAL_BOUNCE_BACK_PENDING_TOPIC)))]
    #[test_case(WITHDRAWAL_BOUNCE_BACK_PENDING_TOPIC, 2 => Err(ACCOUNT_SCOPED_FILTER_ERROR.to_string()))]
    fn scope_filter_to_account_scopes_inbox_results_to_their_account_topic(
        topic0: B256,
        position: usize,
    ) -> Result<FilterSet<B256>, String> {
        let member = Address::with_last_byte(2);
        let mut filter = Filter::default().event_signature(topic0);
        filter.topics[position] = FilterSet::from(member.into_word());

        let account = scope_filter_to_account(&mut filter, &Address::with_last_byte(1))
            .map_err(|err| err.message)?;

        assert_eq!(account, member);
        assert_eq!(filter.topics[position], FilterSet::from(member.into_word()));
        Ok(filter.topics[0].clone())
    }

    #[test]
    fn filter_receipt_logs_serves_deposit_failed_to_its_recipient_only() {
        let logs = vec![
            inbox_log(ZONE_INBOX_ADDRESS, deposit_failed()),
            inbox_log(ZONE_INBOX_ADDRESS, legacy_deposit_failed()),
        ];
        let to_recipient = filter_receipt_logs(make_receipt(RECIPIENT, logs.clone()));
        assert_eq!(
            to_recipient.inner.logs()[..],
            filter_logs(logs[..1].to_vec(), LogScope::Account(RECIPIENT))[..]
        );
        let to_sender = filter_receipt_logs(make_receipt(SENDER, logs.clone()));
        assert_eq!(
            to_sender.inner.logs()[..],
            filter_logs(logs[1..].to_vec(), LogScope::Account(SENDER))[..]
        );
    }

    #[test]
    fn scope_filter_to_account_never_scopes_deposit_failed_with_to_to_its_sender() {
        // The caller's own sender topic does not narrow a query to the failures it forwarded.
        let mut by_sender = Filter::default()
            .event_signature(DEPOSIT_FAILED_TOPIC)
            .topic2(SENDER.into_word());
        assert_eq!(
            scope_filter_to_account(&mut by_sender, &SENDER)
                .unwrap_err()
                .message,
            ACCOUNT_SCOPED_FILTER_ERROR
        );

        // Asking for both versions by sender keeps only the version that names no recipient.
        let mut both = Filter::default()
            .event_signature(vec![LEGACY_DEPOSIT_FAILED_TOPIC, DEPOSIT_FAILED_TOPIC])
            .topic2(SENDER.into_word());
        assert_eq!(scope_filter_to_account(&mut both, &SENDER).unwrap(), SENDER);
        assert_eq!(both.topics[0], FilterSet::from(LEGACY_DEPOSIT_FAILED_TOPIC));

        // A recipient's org reader names the recipient in topic3.
        let mut by_recipient = Filter::default().event_signature(DEPOSIT_FAILED_TOPIC);
        by_recipient.topics[3] = FilterSet::from(RECIPIENT.into_word());
        assert_eq!(
            scope_filter_to_account(&mut by_recipient, &SENDER).unwrap(),
            RECIPIENT
        );
        assert_eq!(
            by_recipient.topics[3],
            FilterSet::from(RECIPIENT.into_word())
        );
    }

    #[test]
    fn scope_filter_to_account_scopes_topic3_for_master_registered_and_deposit_processed() {
        let caller = Address::with_last_byte(1);
        let mut filter = Filter::default()
            .event_signature(vec![MASTER_REGISTERED_TOPIC, DEPOSIT_PROCESSED_TOPIC]);
        filter.topics[3] = FilterSet::from(caller.into_word());

        assert_eq!(
            scope_filter_to_account(&mut filter, &caller).unwrap(),
            caller
        );
        assert_eq!(
            filter.topics[0],
            FilterSet::from(vec![MASTER_REGISTERED_TOPIC, DEPOSIT_PROCESSED_TOPIC])
        );

        // Adding an event whose topic3 is data removes topic3 as an account position.
        let mut mixed = Filter::default()
            .event_signature(vec![DEPOSIT_PROCESSED_TOPIC, TRANSFER_WITH_MEMO_TOPIC]);
        mixed.topics[3] = FilterSet::from(caller.into_word());
        assert_eq!(
            scope_filter_to_account(&mut mixed, &caller)
                .unwrap_err()
                .message,
            ACCOUNT_SCOPED_FILTER_ERROR
        );
    }

    fn org_word(org: u64) -> B256 {
        B256::from(U256::from(org))
    }

    fn identity_filter(topics: [Vec<B256>; 3]) -> Filter {
        let mut filter = Filter {
            address: FilterSet::from(ZONE_IDENTITY_ADDRESS),
            ..Default::default()
        };
        for (position, topic) in topics.into_iter().enumerate() {
            filter.topics[position] = FilterSet::from(topic);
        }
        filter
    }

    #[test_case([vec![], vec![org_word(7)], vec![]] => FilterSet::from(ORG_IN_TOPIC1.to_vec()))]
    #[test_case([vec![], vec![], vec![org_word(7)]] => FilterSet::from(ORG_IN_TOPIC2.to_vec()))]
    #[test_case([vec![IZoneIdentity::MemberAdded::SIGNATURE_HASH, TRANSFER_TOPIC], vec![org_word(7)], vec![org_word(7)]] => FilterSet::from(IZoneIdentity::MemberAdded::SIGNATURE_HASH))]
    fn scope_log_filter_scopes_one_org(topics: [Vec<B256>; 3]) -> FilterSet<B256> {
        let mut filter = identity_filter(topics);

        let scope = scope_log_filter(&mut filter, &Address::with_last_byte(1), &[]).unwrap();

        assert_eq!(scope, LogScope::Org(7));
        filter.topics[0].clone()
    }

    #[test_case([vec![], vec![], vec![]])]
    #[test_case([vec![], vec![org_word(7), org_word(8)], vec![]])]
    #[test_case([vec![], vec![B256::repeat_byte(0xff)], vec![]])]
    #[test_case([vec![IZoneIdentity::MemberAdded::SIGNATURE_HASH], vec![org_word(7)], vec![]])]
    #[test_case([vec![TRANSFER_TOPIC], vec![org_word(7)], vec![org_word(7)]])]
    fn scope_log_filter_rejects_unnamed_org(topics: [Vec<B256>; 3]) {
        let mut filter = identity_filter(topics);

        let err = scope_log_filter(&mut filter, &Address::with_last_byte(1), &[]).unwrap_err();

        assert_eq!(err.code, JsonRpcError::invalid_params("").code);
        assert_eq!(err.message, ORG_SCOPED_FILTER_ERROR);
    }

    #[test]
    fn scope_log_filter_rejects_identity_mixed_with_tokens() {
        let token = Address::with_last_byte(0xaa);
        let mut filter = identity_filter([vec![], vec![org_word(7)], vec![]]);
        filter.address = FilterSet::from(vec![ZONE_IDENTITY_ADDRESS, token]);

        let err = scope_log_filter(&mut filter, &Address::with_last_byte(1), &[token]).unwrap_err();

        assert_eq!(err.message, "invalid filter address");
    }

    #[test_case(ZONE_IDENTITY_ADDRESS, IZoneIdentity::ReaderUpdated::SIGNATURE_HASH, [7, 9] => true)]
    #[test_case(ZONE_IDENTITY_ADDRESS, IZoneIdentity::ReaderUpdated::SIGNATURE_HASH, [9, 7] => false)]
    #[test_case(Address::with_last_byte(0xaa), IZoneIdentity::ReaderUpdated::SIGNATURE_HASH, [7, 9] => false)]
    #[test_case(ZONE_IDENTITY_ADDRESS, IZoneIdentity::MemberRemoved::SIGNATURE_HASH, [9, 7] => true)]
    #[test_case(ZONE_IDENTITY_ADDRESS, IZoneIdentity::MemberRemoved::SIGNATURE_HASH, [7, 9] => false)]
    #[test_case(ZONE_IDENTITY_ADDRESS, IZoneIdentity::EdgeUpdated::SIGNATURE_HASH, [7, 9] => true)]
    #[test_case(ZONE_IDENTITY_ADDRESS, IZoneIdentity::EdgeUpdated::SIGNATURE_HASH, [9, 7] => true)]
    #[test_case(ZONE_IDENTITY_ADDRESS, IZoneIdentity::EdgeUpdated::SIGNATURE_HASH, [8, 9] => false)]
    #[test_case(ZONE_IDENTITY_ADDRESS, TRANSFER_TOPIC, [7, 7] => false)]
    fn org_scope_includes_events_naming_the_org(
        emitter: Address,
        topic0: B256,
        orgs: [u64; 2],
    ) -> bool {
        let log = make_log(emitter, vec![topic0, org_word(orgs[0]), org_word(orgs[1])]);
        LogScope::Org(7).includes(&log)
    }
}
