//! Reader-filtered block views for the redacted RPC.
//!
//! A [`FilteredBlock`] is a block as a set of accounts sees it: the header with every
//! activity-derived field cleared, the transactions those accounts sent with their receipts, and
//! the logs that name them. No field may depend on any other transaction in the block, so the view
//! reveals neither what else the block holds nor how much of it there is. [`verify`] checks a
//! view against its source block.

use alloy_consensus::TxReceipt;
use alloy_network::{ReceiptResponse, TransactionResponse};
use alloy_primitives::{Address, B256, Bloom, Bytes, U256};
use alloy_rpc_types_eth::{Log, Transaction};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use tempo_alloy::rpc::{TempoHeaderResponse, TempoTransactionReceipt};
use tempo_primitives::TempoTxEnvelope;

use crate::{
    filter::{LogOrderingRedactor, LogScope, filter_receipt_logs},
    types::JsonRpcError,
};

/// Most accounts one block view may name, bounding the per-log scope checks.
pub const MAX_VIEW_ACCOUNTS: usize = 16;

/// Serialized header fields a view keeps as-is. The chain, the sequencer or the clock fix them,
/// not the transactions in the block. Every other field, including any field added upstream later,
/// must be cleared, which [`verify`] enforces.
///
/// `hash` commits to the cleared fields but can't be inverted, and `eth_getBlockBy*`,
/// `newHeads` and block filters already serve it.
pub const PUBLIC_HEADER_FIELDS: [&str; 19] = [
    "hash",
    "parentHash",
    "sha3Uncles",
    "miner",
    "difficulty",
    "totalDifficulty",
    "number",
    "gasLimit",
    "timestamp",
    "timestampMillis",
    "timestampMillisPart",
    "mainBlockGeneralGasLimit",
    "sharedGasLimit",
    "mixHash",
    "nonce",
    "baseFeePerGas",
    "parentBeaconBlockRoot",
    "slotNumber",
    "consensusContext",
];

/// A zone RPC transaction.
pub type RpcTransaction = Transaction<TempoTxEnvelope>;

/// Whose data a block view holds: the filter of `zone_getFilteredBlock` and
/// `eth_subscribe("zoneFilteredBlocks")`.
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct BlockViewFilter {
    /// Accounts whose transactions and logs the view holds. Empty means the caller.
    #[serde(default)]
    pub accounts: Vec<Address>,
}

impl BlockViewFilter {
    /// The accounts to view, deduplicated in request order, or the caller when none are named.
    ///
    /// Errors when more than [`MAX_VIEW_ACCOUNTS`] distinct accounts are named. The API
    /// implementation checks the caller's read access to each account.
    pub fn accounts(&self, caller: Address) -> Result<Vec<Address>, JsonRpcError> {
        if self.accounts.is_empty() {
            return Ok(vec![caller]);
        }
        let mut accounts = Vec::new();
        for account in &self.accounts {
            if accounts.contains(account) {
                continue;
            }
            if accounts.len() == MAX_VIEW_ACCOUNTS {
                return Err(JsonRpcError::invalid_params(format!(
                    "block view names more than {MAX_VIEW_ACCOUNTS} accounts"
                )));
            }
            accounts.push(*account);
        }
        Ok(accounts)
    }
}

/// A block as a set of accounts sees it.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FilteredBlock {
    /// The header with every field outside [`PUBLIC_HEADER_FIELDS`] cleared.
    pub header: TempoHeaderResponse,
    /// The viewed accounts' transactions, in block order.
    pub transactions: Vec<FilteredTransaction>,
    /// Every log in the block that names a viewed account, in block order, including logs of
    /// other senders' transactions such as incoming transfers.
    pub logs: Vec<Log>,
}

/// A viewed account's transaction with its receipt.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FilteredTransaction {
    /// The transaction, with `transactionIndex` zeroed.
    pub transaction: RpcTransaction,
    /// Its receipt, redacted by [`filter_receipt_logs`].
    pub receipt: TempoTransactionReceipt,
}

/// Why a [`FilteredBlock`] is not exactly its accounts' view of a block.
#[derive(Clone, Debug, thiserror::Error, PartialEq, Eq)]
pub enum Error {
    /// The view's header has different fields from the source header.
    #[error("header fields differ from the source block")]
    HeaderShape,
    /// A header field outside [`PUBLIC_HEADER_FIELDS`] is not cleared.
    #[error("header field `{0}` is not cleared")]
    HeaderFieldNotCleared(String),
    /// A public header field differs from the source block.
    #[error("header field `{0}` differs from the source block")]
    HeaderFieldChanged(String),
    /// The view's transactions are not exactly the viewed accounts' transactions in block order.
    #[error("transactions are not exactly the viewed accounts' transactions")]
    TransactionSet,
    /// A transaction or receipt carries its position in the block.
    #[error("transaction {0} carries its block position")]
    TransactionPosition(B256),
    /// A transaction or receipt differs from the source block beyond its redacted fields.
    #[error("transaction {0} differs from the source block")]
    TransactionChanged(B256),
    /// A receipt's cumulative gas includes gas used by earlier transactions.
    #[error("receipt {0} carries cumulative gas")]
    CumulativeGas(B256),
    /// A receipt's logs or bloom are not exactly its sender's visible logs.
    #[error("receipt {0} logs are not exactly its sender's logs")]
    ReceiptLogs(B256),
    /// The view's logs are not exactly the block's logs that name a viewed account.
    #[error("logs are not exactly the logs naming the viewed accounts")]
    LogSet,
    /// A log's indices count logs or transactions outside the view.
    #[error("log in transaction {0} carries its block position")]
    LogPosition(B256),
}

/// Builds `accounts`' view of a block from its header and its transactions paired with their
/// receipts, in block order.
pub fn filter_block(
    mut header: TempoHeaderResponse,
    transactions: impl IntoIterator<Item = (RpcTransaction, TempoTransactionReceipt)>,
    accounts: &[Address],
) -> FilteredBlock {
    redact_header(&mut header);

    let mut viewed = Vec::new();
    let mut logs = Vec::new();
    let mut log_redactor = LogOrderingRedactor::default();
    for (mut transaction, receipt) in transactions {
        logs.extend(
            receipt
                .inner
                .inner
                .receipt
                .logs
                .iter()
                .filter(|log| names_any(log, accounts))
                .map(|log| log_redactor.redact(log.clone())),
        );
        if accounts.contains(&receipt.from()) {
            transaction.transaction_index = Some(0);
            viewed.push(FilteredTransaction {
                transaction,
                receipt: filter_receipt_logs(receipt),
            });
        }
    }

    FilteredBlock {
        header,
        transactions: viewed,
        logs,
    }
}

/// Clears the header fields that reveal private execution state, keeping their JSON shape.
pub fn redact_header(header: &mut TempoHeaderResponse) {
    header.inner.size = header.inner.size.map(|_| U256::ZERO);
    let inner = &mut header.inner.inner.inner;
    inner.gas_used = 0;
    inner.state_root = B256::ZERO;
    inner.transactions_root = B256::ZERO;
    inner.receipts_root = B256::ZERO;
    inner.logs_bloom = Bloom::ZERO;
    inner.extra_data = Bytes::new();
    inner.blob_gas_used = inner.blob_gas_used.map(|_| 0);
    inner.excess_blob_gas = inner.excess_blob_gas.map(|_| 0);
    inner.withdrawals_root = inner.withdrawals_root.map(|_| B256::ZERO);
    inner.requests_hash = inner.requests_hash.map(|_| B256::ZERO);
    inner.block_access_list_hash = inner.block_access_list_hash.map(|_| B256::ZERO);
}

/// Checks `view` is exactly `accounts`' view of the block with `header` and `transactions`
/// (paired with their receipts, in block order): every header field outside
/// [`PUBLIC_HEADER_FIELDS`] is cleared, the view holds all of the accounts' transactions and
/// logs and nothing else, and no index or gas field counts anything outside the view.
///
/// It restates the view's rules apart from [`filter_block`], so a change to either one fails the
/// other's tests.
pub fn verify(
    header: &TempoHeaderResponse,
    transactions: &[(RpcTransaction, TempoTransactionReceipt)],
    accounts: &[Address],
    view: &FilteredBlock,
) -> Result<(), Error> {
    verify_header(header, &view.header)?;

    let mut expected = transactions
        .iter()
        .filter(|(_, receipt)| accounts.contains(&receipt.from()));
    for filtered in &view.transactions {
        let (transaction, receipt) = expected.next().ok_or(Error::TransactionSet)?;
        verify_transaction(transaction, receipt, filtered)?;
    }
    if expected.next().is_some() {
        return Err(Error::TransactionSet);
    }

    let mut expected = transactions
        .iter()
        .flat_map(|(_, receipt)| receipt.inner.inner.receipt.logs.iter())
        .filter(|log| names_any(log, accounts));
    verify_logs(&mut expected, &view.logs, Error::LogSet)?;
    if expected.next().is_some() {
        return Err(Error::LogSet);
    }
    Ok(())
}

fn verify_header(source: &TempoHeaderResponse, view: &TempoHeaderResponse) -> Result<(), Error> {
    let (Value::Object(source), Value::Object(view)) = (to_value(source), to_value(view)) else {
        return Err(Error::HeaderShape);
    };
    if source.keys().ne(view.keys()) {
        return Err(Error::HeaderShape);
    }
    for (field, value) in &view {
        if PUBLIC_HEADER_FIELDS.contains(&field.as_str()) {
            if source.get(field) != Some(value) {
                return Err(Error::HeaderFieldChanged(field.clone()));
            }
        } else if !is_cleared(value) {
            return Err(Error::HeaderFieldNotCleared(field.clone()));
        }
    }
    Ok(())
}

fn verify_transaction(
    transaction: &RpcTransaction,
    receipt: &TempoTransactionReceipt,
    view: &FilteredTransaction,
) -> Result<(), Error> {
    let hash = transaction.tx_hash();
    if view.transaction.tx_hash() != hash || view.receipt.transaction_hash() != hash {
        return Err(Error::TransactionSet);
    }
    if view.transaction.transaction_index != Some(0) || view.receipt.transaction_index() != Some(0)
    {
        return Err(Error::TransactionPosition(hash));
    }

    let mut expected = transaction.clone();
    expected.transaction_index = Some(0);
    if to_value(&expected) != to_value(&view.transaction) {
        return Err(Error::TransactionChanged(hash));
    }

    let viewed = &view.receipt.inner.inner;
    if viewed.receipt.cumulative_gas_used != view.receipt.gas_used() {
        return Err(Error::CumulativeGas(hash));
    }
    let sender = LogScope::Account(receipt.from());
    let mut expected_logs = receipt
        .inner
        .inner
        .receipt
        .logs
        .iter()
        .filter(|log| sender.includes(log));
    verify_logs(
        &mut expected_logs,
        &viewed.receipt.logs,
        Error::ReceiptLogs(hash),
    )?;
    if expected_logs.next().is_some() || viewed.logs_bloom != viewed.receipt.bloom() {
        return Err(Error::ReceiptLogs(hash));
    }

    // Everything else in the receipt must be the source's.
    let mut expected = receipt.clone();
    expected.inner.transaction_index = Some(0);
    expected.inner.inner.receipt.cumulative_gas_used = viewed.receipt.cumulative_gas_used;
    expected.inner.inner.receipt.logs = viewed.receipt.logs.clone();
    expected.inner.inner.logs_bloom = viewed.logs_bloom;
    if to_value(&expected) != to_value(&view.receipt) {
        return Err(Error::TransactionChanged(hash));
    }
    Ok(())
}

/// Checks `view` is the next logs of `expected`, with `transactionIndex` zeroed and
/// `logIndex` counting from 0 within each transaction. Returns `mismatch` when the logs differ.
fn verify_logs<'a>(
    expected: &mut impl Iterator<Item = &'a Log>,
    view: &[Log],
    mismatch: Error,
) -> Result<(), Error> {
    let mut current_tx = None;
    let mut next_index = 0;
    for log in view {
        let source = expected.next().ok_or_else(|| mismatch.clone())?;
        if log.inner != source.inner
            || log.transaction_hash != source.transaction_hash
            || log.block_hash != source.block_hash
            || log.block_number != source.block_number
            || log.block_timestamp != source.block_timestamp
            || log.removed != source.removed
        {
            return Err(mismatch);
        }
        if current_tx != log.transaction_hash {
            current_tx = log.transaction_hash;
            next_index = 0;
        }
        if log.log_index != Some(next_index) || log.transaction_index != Some(0) {
            return Err(Error::LogPosition(log.transaction_hash.unwrap_or_default()));
        }
        next_index += 1;
    }
    Ok(())
}

fn names_any(log: &Log, accounts: &[Address]) -> bool {
    accounts
        .iter()
        .any(|account| LogScope::Account(*account).includes(log))
}

fn to_value(value: &impl Serialize) -> Value {
    serde_json::to_value(value).expect("RPC types serialize to JSON")
}

/// Whether a serialized header value carries no information: a zero quantity, a zero hash, empty
/// bytes or `null`.
fn is_cleared(value: &Value) -> bool {
    match value {
        Value::Null => true,
        Value::String(hex) => hex
            .strip_prefix("0x")
            .is_some_and(|digits| digits.bytes().all(|digit| digit == b'0')),
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy_consensus::{Header, ReceiptWithBloom, Signed, TxLegacy, transaction::Recovered};
    use alloy_primitives::{LogData, Signature, TxKind, keccak256};
    use alloy_rpc_types_eth::TransactionReceipt;
    use proptest::{prelude::*, sample::Index};
    use tempo_primitives::{TempoHeader, TempoReceipt, TempoTxType};
    use test_case::test_case;

    use crate::filter::{MINT_TOPIC, TRANSFER_TOPIC};

    const BLOCK_HASH: B256 = B256::repeat_byte(0xbb);
    const BLOCK_NUMBER: u64 = 7;
    const VIEWER: Address = Address::repeat_byte(0x01);
    const DELEGATOR: Address = Address::repeat_byte(0x02);
    /// Accounts outside every view in these tests.
    const OTHERS: [Address; 3] = [
        Address::repeat_byte(0x03),
        Address::repeat_byte(0x04),
        Address::repeat_byte(0x05),
    ];
    const TOKEN: Address = Address::repeat_byte(0x20);

    /// A log a test transaction emits.
    #[derive(Clone, Copy, Debug)]
    enum LogSpec {
        Transfer {
            from: Address,
            to: Address,
        },
        Mint {
            to: Address,
        },
        /// An event outside the whitelist naming `account`, which no view may hold.
        Unlisted {
            account: Address,
        },
    }

    /// A test transaction: its sender, gas and logs.
    #[derive(Clone, Debug)]
    struct TxSpec {
        from: Address,
        nonce: u64,
        gas_used: u64,
        logs: Vec<LogSpec>,
    }

    /// Activity-derived header fields, which differ between blocks with different contents.
    #[derive(Clone, Copy, Debug)]
    struct Activity {
        gas_used: u64,
        root: B256,
        extra: u8,
        size: u64,
    }

    impl LogSpec {
        fn log(self) -> alloy_primitives::Log {
            let (topics, emitter) = match self {
                Self::Transfer { from, to } => (
                    vec![TRANSFER_TOPIC, from.into_word(), to.into_word()],
                    TOKEN,
                ),
                Self::Mint { to } => (vec![MINT_TOPIC, to.into_word()], TOKEN),
                Self::Unlisted { account } => (
                    vec![keccak256("Unlisted(address)"), account.into_word()],
                    TOKEN,
                ),
            };
            alloy_primitives::Log {
                address: emitter,
                data: LogData::new_unchecked(topics, Bytes::from(vec![0x42])),
            }
        }
    }

    fn header(activity: Activity) -> TempoHeaderResponse {
        let inner = Header {
            parent_hash: B256::repeat_byte(0xaa),
            beneficiary: Address::repeat_byte(0xcc),
            number: BLOCK_NUMBER,
            gas_limit: 500_000_000,
            gas_used: activity.gas_used,
            timestamp: 1_700_000_000,
            state_root: activity.root,
            transactions_root: activity.root,
            receipts_root: activity.root,
            logs_bloom: Bloom::repeat_byte(activity.extra),
            extra_data: Bytes::from(vec![activity.extra]),
            base_fee_per_gas: Some(10_000_000_000),
            withdrawals_root: Some(activity.root),
            blob_gas_used: Some(activity.gas_used),
            excess_blob_gas: Some(activity.gas_used),
            parent_beacon_block_root: Some(B256::repeat_byte(0xdd)),
            requests_hash: Some(activity.root),
            block_access_list_hash: Some(activity.root),
            ..Default::default()
        };
        let header = TempoHeader {
            general_gas_limit: 30_000_000,
            shared_gas_limit: 50_000_000,
            timestamp_millis_part: 250,
            inner,
            consensus_context: None,
        };
        TempoHeaderResponse {
            inner: alloy_rpc_types_eth::Header {
                hash: BLOCK_HASH,
                inner: header,
                total_difficulty: None,
                size: Some(U256::from(activity.size)),
            },
            timestamp_millis: 1_700_000_000_250,
        }
    }

    /// The block's transactions with their receipts, carrying real block positions and
    /// cumulative gas.
    fn block(txs: &[TxSpec]) -> Vec<(RpcTransaction, TempoTransactionReceipt)> {
        let mut cumulative_gas_used = 0;
        let mut log_index = 0;
        txs.iter()
            .enumerate()
            .map(|(index, spec)| {
                let index = index as u64;
                let legacy = TxLegacy {
                    nonce: spec.nonce,
                    gas_price: 10_000_000_000,
                    gas_limit: spec.gas_used,
                    to: TxKind::Call(TOKEN),
                    ..Default::default()
                };
                let hash = keccak256([spec.from.as_slice(), &spec.nonce.to_be_bytes()].concat());
                let signature = Signature::new(U256::from(1), U256::from(1), false);
                let envelope =
                    TempoTxEnvelope::Legacy(Signed::new_unchecked(legacy, signature, hash));
                let transaction = Transaction {
                    inner: Recovered::new_unchecked(envelope, spec.from),
                    block_hash: Some(BLOCK_HASH),
                    block_number: Some(BLOCK_NUMBER),
                    transaction_index: Some(index),
                    effective_gas_price: Some(10_000_000_000),
                    block_timestamp: Some(1_700_000_000),
                };

                cumulative_gas_used += spec.gas_used;
                let logs = spec
                    .logs
                    .iter()
                    .map(|log| {
                        log_index += 1;
                        Log {
                            inner: log.log(),
                            block_hash: Some(BLOCK_HASH),
                            block_number: Some(BLOCK_NUMBER),
                            block_timestamp: Some(1_700_000_000),
                            transaction_hash: Some(hash),
                            transaction_index: Some(index),
                            log_index: Some(log_index - 1),
                            removed: false,
                        }
                    })
                    .collect();
                let receipt = TempoReceipt {
                    tx_type: TempoTxType::Legacy,
                    success: true,
                    cumulative_gas_used,
                    logs,
                };
                let receipt = TempoTransactionReceipt {
                    inner: TransactionReceipt {
                        inner: ReceiptWithBloom::from(receipt),
                        transaction_hash: hash,
                        transaction_index: Some(index),
                        block_hash: Some(BLOCK_HASH),
                        block_number: Some(BLOCK_NUMBER),
                        gas_used: spec.gas_used,
                        effective_gas_price: 10_000_000_000,
                        blob_gas_used: None,
                        blob_gas_price: None,
                        from: spec.from,
                        to: Some(TOKEN),
                        contract_address: None,
                    },
                    fee_token: Some(TOKEN),
                    fee_payer: spec.from,
                };
                (transaction, receipt)
            })
            .collect()
    }

    fn activity() -> impl Strategy<Value = Activity> {
        (any::<u64>(), any::<[u8; 32]>(), 1..=u8::MAX, any::<u64>()).prop_map(
            |(gas_used, root, extra, size)| Activity {
                gas_used,
                root: B256::from(root),
                extra,
                size,
            },
        )
    }

    fn log_spec(parties: Vec<Address>) -> impl Strategy<Value = LogSpec> {
        let party = proptest::sample::select(parties);
        prop_oneof![
            (party.clone(), party.clone()).prop_map(|(from, to)| LogSpec::Transfer { from, to }),
            party.clone().prop_map(|to| LogSpec::Mint { to }),
            party.prop_map(|account| LogSpec::Unlisted { account }),
        ]
    }

    /// Transactions sent by `senders` whose logs name only `parties`.
    fn txs(senders: Vec<Address>, parties: Vec<Address>) -> impl Strategy<Value = Vec<TxSpec>> {
        proptest::collection::vec(
            (
                proptest::sample::select(senders),
                21_000..1_000_000u64,
                proptest::collection::vec(log_spec(parties), 0..4),
            ),
            0..10,
        )
        .prop_map(|txs| {
            txs.into_iter()
                .enumerate()
                .map(|(nonce, (from, gas_used, logs))| TxSpec {
                    from,
                    nonce: nonce as u64,
                    gas_used,
                    logs,
                })
                .collect()
        })
    }

    fn everyone() -> Vec<Address> {
        [VIEWER, DELEGATOR].into_iter().chain(OTHERS).collect()
    }

    /// `base` with `noise` spliced in at `positions`, keeping each list's order.
    fn interleave(base: &[TxSpec], noise: &[TxSpec], positions: &[Index]) -> Vec<TxSpec> {
        let mut block = base.to_vec();
        for (tx, position) in noise.iter().zip(positions) {
            let mut tx = tx.clone();
            // Distinct from every base nonce, so hashes stay unique.
            tx.nonce += 1_000;
            block.insert(position.index(block.len() + 1), tx);
        }
        block
    }

    fn json(view: &FilteredBlock) -> Value {
        to_value(view)
    }

    proptest! {
        /// Every view [`filter_block`] builds passes [`verify`].
        #[test]
        fn filtered_block_verifies(
            txs in txs(everyone(), everyone()),
            activity in activity(),
            delegated in any::<bool>(),
        ) {
            let accounts: &[Address] = if delegated { &[VIEWER, DELEGATOR] } else { &[VIEWER] };
            let (header, block) = (header(activity), block(&txs));
            let view = filter_block(header.clone(), block.clone(), accounts);
            prop_assert_eq!(verify(&header, &block, accounts, &view), Ok(()));
        }

        /// Adding, removing or reordering transactions that don't involve the viewer, and
        /// changing the activity they cause in the header, never changes the viewer's view.
        #[test]
        fn filtered_block_ignores_other_activity(
            base in txs(everyone(), everyone()),
            noise in txs(OTHERS.to_vec(), OTHERS.to_vec()),
            positions in proptest::collection::vec(any::<Index>(), 10),
            quiet in activity(),
            busy in activity(),
        ) {
            let accounts = [VIEWER];
            let busy_block = interleave(&base, &noise, &positions);
            let quiet = filter_block(header(quiet), block(&base), &accounts);
            let busy = filter_block(header(busy), block(&busy_block), &accounts);
            prop_assert_eq!(json(&quiet), json(&busy));
        }
    }

    fn fixture() -> (
        TempoHeaderResponse,
        Vec<(RpcTransaction, TempoTransactionReceipt)>,
    ) {
        let activity = Activity {
            gas_used: 123_456,
            root: B256::repeat_byte(0xee),
            extra: 0x11,
            size: 999,
        };
        let txs = [
            (
                OTHERS[0],
                vec![LogSpec::Transfer {
                    from: OTHERS[0],
                    to: OTHERS[1],
                }],
            ),
            (
                VIEWER,
                vec![
                    LogSpec::Transfer {
                        from: VIEWER,
                        to: OTHERS[0],
                    },
                    LogSpec::Unlisted { account: VIEWER },
                    LogSpec::Transfer {
                        from: VIEWER,
                        to: OTHERS[1],
                    },
                ],
            ),
            (
                OTHERS[1],
                vec![LogSpec::Transfer {
                    from: OTHERS[1],
                    to: VIEWER,
                }],
            ),
            (VIEWER, vec![LogSpec::Mint { to: VIEWER }]),
        ]
        .into_iter()
        .enumerate()
        .map(|(nonce, (from, logs))| TxSpec {
            from,
            nonce: nonce as u64,
            gas_used: 50_000,
            logs,
        })
        .collect::<Vec<_>>();
        (header(activity), block(&txs))
    }

    fn unchanged(_: &mut FilteredBlock) {}

    fn leave_gas_used(view: &mut FilteredBlock) {
        view.header.inner.inner.inner.gas_used = 1;
    }

    fn leave_block_access_list_hash(view: &mut FilteredBlock) {
        view.header.inner.inner.inner.block_access_list_hash = Some(B256::repeat_byte(1));
    }

    fn leave_size(view: &mut FilteredBlock) {
        view.header.inner.size = Some(U256::from(1));
    }

    fn change_number(view: &mut FilteredBlock) {
        view.header.inner.inner.inner.number += 1;
    }

    fn drop_header_field(view: &mut FilteredBlock) {
        view.header.inner.size = None;
    }

    fn drop_transaction(view: &mut FilteredBlock) {
        view.transactions.pop();
    }

    fn swap_transactions(view: &mut FilteredBlock) {
        view.transactions.swap(0, 1);
    }

    fn keep_transaction_index(view: &mut FilteredBlock) {
        view.transactions[1].transaction.transaction_index = Some(3);
    }

    fn keep_receipt_index(view: &mut FilteredBlock) {
        view.transactions[1].receipt.inner.transaction_index = Some(3);
    }

    fn change_fee_payer(view: &mut FilteredBlock) {
        view.transactions[0].receipt.fee_payer = OTHERS[2];
    }

    fn keep_cumulative_gas(view: &mut FilteredBlock) {
        view.transactions[1]
            .receipt
            .inner
            .inner
            .receipt
            .cumulative_gas_used = 200_000;
    }

    fn drop_receipt_log(view: &mut FilteredBlock) {
        view.transactions[0].receipt.inner.inner.receipt.logs.pop();
    }

    fn keep_receipt_bloom(view: &mut FilteredBlock) {
        view.transactions[0].receipt.inner.inner.logs_bloom = Bloom::repeat_byte(0xff);
    }

    fn drop_incoming_log(view: &mut FilteredBlock) {
        view.logs
            .retain(|log| log.topics().get(2) != Some(&VIEWER.into_word()));
    }

    fn keep_block_log_index(view: &mut FilteredBlock) {
        view.logs[1].log_index = Some(2);
    }

    fn keep_log_transaction_index(view: &mut FilteredBlock) {
        view.logs[0].transaction_index = Some(1);
    }

    #[test_case(unchanged => Ok(()))]
    #[test_case(leave_gas_used => Err(Error::HeaderFieldNotCleared("gasUsed".to_owned())))]
    #[test_case(leave_block_access_list_hash => Err(Error::HeaderFieldNotCleared("blockAccessListHash".to_owned())))]
    #[test_case(leave_size => Err(Error::HeaderFieldNotCleared("size".to_owned())))]
    #[test_case(change_number => Err(Error::HeaderFieldChanged("number".to_owned())))]
    #[test_case(drop_header_field => Err(Error::HeaderShape))]
    #[test_case(drop_transaction => Err(Error::TransactionSet))]
    #[test_case(swap_transactions => Err(Error::TransactionSet))]
    #[test_case(keep_transaction_index => Err(Error::TransactionPosition(fixture().1[3].0.tx_hash())))]
    #[test_case(keep_receipt_index => Err(Error::TransactionPosition(fixture().1[3].0.tx_hash())))]
    #[test_case(change_fee_payer => Err(Error::TransactionChanged(fixture().1[1].0.tx_hash())))]
    #[test_case(keep_cumulative_gas => Err(Error::CumulativeGas(fixture().1[3].0.tx_hash())))]
    #[test_case(drop_receipt_log => Err(Error::ReceiptLogs(fixture().1[1].0.tx_hash())))]
    #[test_case(keep_receipt_bloom => Err(Error::ReceiptLogs(fixture().1[1].0.tx_hash())))]
    #[test_case(drop_incoming_log => Err(Error::LogSet))]
    #[test_case(keep_block_log_index => Err(Error::LogPosition(fixture().1[1].0.tx_hash())))]
    #[test_case(keep_log_transaction_index => Err(Error::LogPosition(fixture().1[1].0.tx_hash())))]
    fn verify_catches(tamper: fn(&mut FilteredBlock)) -> Result<(), Error> {
        let (header, block) = fixture();
        let mut view = filter_block(header.clone(), block.clone(), &[VIEWER]);
        tamper(&mut view);
        verify(&header, &block, &[VIEWER], &view)
    }

    #[test]
    fn filtered_block_holds_only_the_viewers_data() {
        let (header, block) = fixture();
        let view = filter_block(header, block.clone(), &[VIEWER]);

        let hashes: Vec<_> = view
            .transactions
            .iter()
            .map(|tx| tx.transaction.tx_hash())
            .collect();
        assert_eq!(hashes, [block[1].0.tx_hash(), block[3].0.tx_hash()]);
        // Both whitelisted logs of the first transaction, the incoming transfer and the mint.
        let logs: Vec<_> = view
            .logs
            .iter()
            .map(|log| (log.transaction_hash, log.log_index))
            .collect();
        assert_eq!(
            logs,
            [
                (Some(block[1].0.tx_hash()), Some(0)),
                (Some(block[1].0.tx_hash()), Some(1)),
                (Some(block[2].0.tx_hash()), Some(0)),
                (Some(block[3].0.tx_hash()), Some(0)),
            ]
        );
        assert_eq!(
            view.transactions[1]
                .receipt
                .inner
                .inner
                .receipt
                .cumulative_gas_used,
            50_000
        );
    }

    #[test]
    fn view_of_more_accounts_fails_verify() {
        let (header, block) = fixture();
        let view = filter_block(header.clone(), block.clone(), &[VIEWER, OTHERS[0]]);
        assert_eq!(
            verify(&header, &block, &[VIEWER], &view),
            Err(Error::TransactionSet)
        );
    }

    #[test_case(&[] => Ok(vec![VIEWER]))]
    #[test_case(&[DELEGATOR, VIEWER, DELEGATOR] => Ok(vec![DELEGATOR, VIEWER]))]
    #[test_case(&[Address::repeat_byte(0x10); 20] => Ok(vec![Address::repeat_byte(0x10)]))]
    fn filter_accounts(accounts: &[Address]) -> Result<Vec<Address>, String> {
        BlockViewFilter {
            accounts: accounts.to_vec(),
        }
        .accounts(VIEWER)
        .map_err(|error| error.message)
    }

    #[test]
    fn filter_rejects_too_many_accounts() {
        let accounts = (0..=MAX_VIEW_ACCOUNTS as u8)
            .map(Address::with_last_byte)
            .collect();
        let error = BlockViewFilter { accounts }.accounts(VIEWER).unwrap_err();
        assert_eq!(error.message, "block view names more than 16 accounts");
    }

    #[test]
    fn filter_rejects_unknown_fields() {
        let error = serde_json::from_value::<BlockViewFilter>(serde_json::json!({"topics": []}));
        assert!(error.unwrap_err().to_string().contains("unknown field"));
    }
}
