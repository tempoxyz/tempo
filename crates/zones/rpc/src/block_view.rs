//! Reader-filtered blocks for the redacted RPC's `eth_getBlockByNumber` and `eth_getBlockByHash`.
//!
//! A caller sees a block with every activity-derived header field cleared and only the
//! transactions whose senders it may read, so the response reveals neither what else the block
//! holds nor how much of it there is. [`verify`] checks a filtered block against its source.

use alloy_network::TransactionResponse;
use alloy_primitives::{Address, B256, Bloom, Bytes, U256};
use alloy_rpc_types_eth::{Block, BlockTransactions, Transaction};
use serde::Serialize;
use serde_json::Value;
use tempo_alloy::rpc::TempoHeaderResponse;
use tempo_primitives::TempoTxEnvelope;

use crate::types::JsonRpcError;

/// Serialized header fields a filtered block keeps as-is. The chain, the sequencer or the clock
/// fix them, not the transactions in the block. Every other field, including any field added
/// upstream later, must be cleared, which [`verify`] enforces.
///
/// `hash` commits to the cleared fields but can't be inverted, and `newHeads` and block filters
/// already serve it.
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

/// A zone RPC block.
pub type RpcBlock = Block<RpcTransaction, TempoHeaderResponse>;

/// Why a filtered block is not exactly a reader's view of its source block.
#[derive(Clone, Debug, thiserror::Error, PartialEq, Eq)]
pub enum Error {
    /// The source block holds transaction hashes, not transactions.
    #[error("source block has no full transactions")]
    SourceNotFull,
    /// The filtered block's header has different fields from the source header.
    #[error("header fields differ from the source block")]
    HeaderShape,
    /// A header field outside [`PUBLIC_HEADER_FIELDS`] is not cleared.
    #[error("header field `{0}` is not cleared")]
    HeaderFieldNotCleared(String),
    /// A public header field differs from the source block.
    #[error("header field `{0}` differs from the source block")]
    HeaderFieldChanged(String),
    /// The transactions are not exactly the readable senders' transactions in block order, in
    /// the requested form.
    #[error("transactions are not exactly the readable senders' transactions")]
    TransactionSet,
    /// A transaction carries its position in the block.
    #[error("transaction {0} carries its block position")]
    TransactionPosition(B256),
    /// A transaction differs from the source block beyond its position.
    #[error("transaction {0} differs from the source block")]
    TransactionChanged(B256),
    /// Uncles or withdrawals differ from the source block's, redacted.
    #[error("uncles or withdrawals differ from the source block")]
    BlockBody,
}

/// Filters `block`, which must hold full transactions, to what a reader sees: the header redacted
/// by [`redact_header`], withdrawals emptied, and only the transactions whose sender `readable`
/// accepts, in block order, with `transactionIndex` `0` as `eth_getTransactionByHash` returns
/// them. They are returned as objects when `full` is set and as hashes otherwise.
pub fn filter_block(
    mut block: RpcBlock,
    readable: impl Fn(Address) -> bool,
    full: bool,
) -> Result<RpcBlock, JsonRpcError> {
    let BlockTransactions::Full(transactions) = block.transactions else {
        return Err(JsonRpcError::internal(Error::SourceNotFull.to_string()));
    };
    let transactions = transactions
        .into_iter()
        .filter(|transaction| readable(transaction.from()))
        .map(|mut transaction| {
            transaction.transaction_index = Some(0);
            transaction
        });
    block.transactions = if full {
        BlockTransactions::Full(transactions.collect())
    } else {
        BlockTransactions::Hashes(
            transactions
                .map(|transaction| transaction.tx_hash())
                .collect(),
        )
    };
    redact_body(&mut block);
    Ok(block)
}

/// Redacts what a filtered block reveals besides its transactions: the header by
/// [`redact_header`] and the withdrawals, emptied.
pub fn redact_body(block: &mut RpcBlock) {
    redact_header(&mut block.header);
    block.withdrawals = block.withdrawals.take().map(|_| Default::default());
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

/// Checks `view` is exactly what a reader for whom `readable` accepts a sender sees of `source`,
/// which must hold full transactions, requested with `full`: every header field outside
/// [`PUBLIC_HEADER_FIELDS`] is cleared, the view holds all of those senders' transactions and
/// nothing else, and no transaction carries its position in the block.
///
/// It restates the rules apart from [`filter_block`], so a change to either one fails the
/// other's tests.
pub fn verify(
    source: &RpcBlock,
    readable: impl Fn(Address) -> bool,
    full: bool,
    view: &RpcBlock,
) -> Result<(), Error> {
    let BlockTransactions::Full(transactions) = &source.transactions else {
        return Err(Error::SourceNotFull);
    };
    verify_header(&source.header, &view.header)?;

    let mut expected = transactions
        .iter()
        .filter(|transaction| readable(transaction.from()));
    match &view.transactions {
        // An empty list carries no form: JSON `[]` decodes as `Full` either way.
        BlockTransactions::Full(viewed) if viewed.is_empty() => {}
        BlockTransactions::Full(viewed) if full => {
            for viewed in viewed {
                let source = expected.next().ok_or(Error::TransactionSet)?;
                verify_transaction(source, viewed)?;
            }
        }
        BlockTransactions::Hashes(viewed) if !full => {
            for hash in viewed {
                let source = expected.next().ok_or(Error::TransactionSet)?;
                if source.tx_hash() != *hash {
                    return Err(Error::TransactionSet);
                }
            }
        }
        _ => return Err(Error::TransactionSet),
    }
    if expected.next().is_some() {
        return Err(Error::TransactionSet);
    }

    let withdrawals_cleared = match (&source.withdrawals, &view.withdrawals) {
        (None, None) => true,
        (Some(_), Some(withdrawals)) => withdrawals.is_empty(),
        _ => false,
    };
    if source.uncles != view.uncles || !withdrawals_cleared {
        return Err(Error::BlockBody);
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
        } else if !is_cleared(field, value) {
            return Err(Error::HeaderFieldNotCleared(field.clone()));
        }
    }
    Ok(())
}

fn verify_transaction(source: &RpcTransaction, view: &RpcTransaction) -> Result<(), Error> {
    let hash = source.tx_hash();
    if view.tx_hash() != hash {
        return Err(Error::TransactionSet);
    }
    if view.transaction_index != Some(0) {
        return Err(Error::TransactionPosition(hash));
    }
    let mut expected = source.clone();
    expected.transaction_index = Some(0);
    if to_value(&expected) != to_value(view) {
        return Err(Error::TransactionChanged(hash));
    }
    Ok(())
}

fn to_value(value: &impl Serialize) -> Value {
    serde_json::to_value(value).expect("RPC types serialize to JSON")
}

/// Whether a serialized header value carries no information: a zero quantity, a zero hash, empty
/// bytes or `null`. `extraData`, the one variable-length field, must be empty, since zero-filled
/// bytes would still reveal its length.
fn is_cleared(field: &str, value: &Value) -> bool {
    match value {
        Value::Null => true,
        Value::String(hex) if field == "extraData" => hex == "0x",
        Value::String(hex) => hex
            .strip_prefix("0x")
            .is_some_and(|digits| digits.bytes().all(|digit| digit == b'0')),
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy_consensus::{Header, Signed, TxLegacy, transaction::Recovered};
    use alloy_primitives::{Signature, TxKind, keccak256};
    use alloy_rpc_types_eth::Withdrawals;
    use proptest::{prelude::*, sample::Index};
    use tempo_primitives::TempoHeader;
    use test_case::test_case;

    const BLOCK_HASH: B256 = B256::repeat_byte(0xbb);
    const BLOCK_NUMBER: u64 = 7;
    const VIEWER: Address = Address::repeat_byte(0x01);
    const DELEGATOR: Address = Address::repeat_byte(0x02);
    /// Senders the viewer may not read in these tests.
    const OTHERS: [Address; 3] = [
        Address::repeat_byte(0x03),
        Address::repeat_byte(0x04),
        Address::repeat_byte(0x05),
    ];
    const TOKEN: Address = Address::repeat_byte(0x20);

    /// A test transaction: its sender and nonce, which together fix its hash.
    #[derive(Clone, Copy, Debug)]
    struct TxSpec {
        from: Address,
        nonce: u64,
    }

    /// Activity-derived header fields, which differ between blocks with different contents.
    #[derive(Clone, Copy, Debug)]
    struct Activity {
        gas_used: u64,
        root: B256,
        extra: u8,
        size: u64,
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

    /// A full block holding `txs` at their real block positions.
    fn block(activity: Activity, txs: &[TxSpec]) -> RpcBlock {
        let transactions = txs
            .iter()
            .enumerate()
            .map(|(index, spec)| {
                let legacy = TxLegacy {
                    nonce: spec.nonce,
                    gas_price: 10_000_000_000,
                    gas_limit: 50_000,
                    to: TxKind::Call(TOKEN),
                    ..Default::default()
                };
                let hash = keccak256([spec.from.as_slice(), &spec.nonce.to_be_bytes()].concat());
                let signature = Signature::new(U256::from(1), U256::from(1), false);
                let envelope =
                    TempoTxEnvelope::Legacy(Signed::new_unchecked(legacy, signature, hash));
                Transaction {
                    inner: Recovered::new_unchecked(envelope, spec.from),
                    block_hash: Some(BLOCK_HASH),
                    block_number: Some(BLOCK_NUMBER),
                    transaction_index: Some(index as u64),
                    effective_gas_price: Some(10_000_000_000),
                    block_timestamp: Some(1_700_000_000),
                }
            })
            .collect();
        Block {
            header: header(activity),
            uncles: Vec::new(),
            transactions: BlockTransactions::Full(transactions),
            withdrawals: Some(Withdrawals::new(vec![Default::default()])),
        }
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

    /// Transactions sent by `senders`.
    fn txs(senders: Vec<Address>) -> impl Strategy<Value = Vec<TxSpec>> {
        proptest::collection::vec(proptest::sample::select(senders), 0..10).prop_map(|senders| {
            senders
                .into_iter()
                .enumerate()
                .map(|(nonce, from)| TxSpec {
                    from,
                    nonce: nonce as u64,
                })
                .collect()
        })
    }

    fn everyone() -> Vec<Address> {
        [VIEWER, DELEGATOR].into_iter().chain(OTHERS).collect()
    }

    fn readable_by(accounts: &[Address]) -> impl Fn(Address) -> bool + '_ {
        |sender| accounts.contains(&sender)
    }

    /// `base` with `noise` spliced in at `positions`, keeping each list's order.
    fn interleave(base: &[TxSpec], noise: &[TxSpec], positions: &[Index]) -> Vec<TxSpec> {
        let mut block = base.to_vec();
        for (tx, position) in noise.iter().zip(positions) {
            let mut tx = *tx;
            // Distinct from every base nonce, so hashes stay unique.
            tx.nonce += 1_000;
            block.insert(position.index(block.len() + 1), tx);
        }
        block
    }

    proptest! {
        /// Every block [`filter_block`] builds passes [`verify`].
        #[test]
        fn filtered_block_verifies(
            txs in txs(everyone()),
            activity in activity(),
            delegated in any::<bool>(),
            full in any::<bool>(),
        ) {
            let accounts: &[Address] = if delegated { &[VIEWER, DELEGATOR] } else { &[VIEWER] };
            let source = block(activity, &txs);
            let view = filter_block(source.clone(), readable_by(accounts), full).unwrap();
            prop_assert_eq!(verify(&source, readable_by(accounts), full, &view), Ok(()));
        }

        /// Adding, removing or reordering transactions the viewer may not read, and changing the
        /// activity they cause in the header, never changes what the viewer sees.
        #[test]
        fn filtered_block_ignores_other_activity(
            base in txs(everyone()),
            noise in txs(OTHERS.to_vec()),
            positions in proptest::collection::vec(any::<Index>(), 10),
            quiet in activity(),
            busy in activity(),
            full in any::<bool>(),
        ) {
            let readable = readable_by(&[VIEWER]);
            let busy_txs = interleave(&base, &noise, &positions);
            let quiet = filter_block(block(quiet, &base), &readable, full).unwrap();
            let busy = filter_block(block(busy, &busy_txs), &readable, full).unwrap();
            prop_assert_eq!(to_value(&quiet), to_value(&busy));
        }
    }

    /// A block whose transactions 1 and 3 the viewer sent.
    fn fixture() -> RpcBlock {
        let activity = Activity {
            gas_used: 123_456,
            root: B256::repeat_byte(0xee),
            extra: 0x11,
            size: 999,
        };
        let txs = [OTHERS[0], VIEWER, OTHERS[1], VIEWER]
            .into_iter()
            .enumerate()
            .map(|(nonce, from)| TxSpec {
                from,
                nonce: nonce as u64,
            })
            .collect::<Vec<_>>();
        block(activity, &txs)
    }

    fn fixture_hash(index: usize) -> B256 {
        fixture().transactions.txns().nth(index).unwrap().tx_hash()
    }

    fn full_view(view: &mut RpcBlock) -> &mut Vec<RpcTransaction> {
        let BlockTransactions::Full(transactions) = &mut view.transactions else {
            panic!("full view");
        };
        transactions
    }

    fn unchanged(_: &mut RpcBlock) {}

    fn leave_gas_used(view: &mut RpcBlock) {
        view.header.inner.inner.inner.gas_used = 1;
    }

    fn leave_block_access_list_hash(view: &mut RpcBlock) {
        view.header.inner.inner.inner.block_access_list_hash = Some(B256::repeat_byte(1));
    }

    fn zero_fill_extra_data(view: &mut RpcBlock) {
        view.header.inner.inner.inner.extra_data = Bytes::from(vec![0]);
    }

    fn leave_size(view: &mut RpcBlock) {
        view.header.inner.size = Some(U256::from(1));
    }

    fn change_number(view: &mut RpcBlock) {
        view.header.inner.inner.inner.number += 1;
    }

    fn drop_header_field(view: &mut RpcBlock) {
        view.header.inner.size = None;
    }

    fn drop_transaction(view: &mut RpcBlock) {
        full_view(view).pop();
    }

    fn swap_transactions(view: &mut RpcBlock) {
        full_view(view).swap(0, 1);
    }

    fn add_unreadable_transaction(view: &mut RpcBlock) {
        let other = fixture().transactions.txns().next().unwrap().clone();
        full_view(view).insert(0, other);
    }

    fn as_hashes(view: &mut RpcBlock) {
        view.transactions = BlockTransactions::Hashes(view.transactions.hashes().collect());
    }

    fn keep_transaction_index(view: &mut RpcBlock) {
        full_view(view)[1].transaction_index = Some(3);
    }

    fn change_block_timestamp(view: &mut RpcBlock) {
        full_view(view)[0].block_timestamp = Some(1);
    }

    fn keep_withdrawals(view: &mut RpcBlock) {
        view.withdrawals = fixture().withdrawals;
    }

    #[test_case(unchanged => Ok(()))]
    #[test_case(leave_gas_used => Err(Error::HeaderFieldNotCleared("gasUsed".to_owned())))]
    #[test_case(leave_block_access_list_hash => Err(Error::HeaderFieldNotCleared("blockAccessListHash".to_owned())))]
    #[test_case(zero_fill_extra_data => Err(Error::HeaderFieldNotCleared("extraData".to_owned())))]
    #[test_case(leave_size => Err(Error::HeaderFieldNotCleared("size".to_owned())))]
    #[test_case(change_number => Err(Error::HeaderFieldChanged("number".to_owned())))]
    #[test_case(drop_header_field => Err(Error::HeaderShape))]
    #[test_case(drop_transaction => Err(Error::TransactionSet))]
    #[test_case(swap_transactions => Err(Error::TransactionSet))]
    #[test_case(add_unreadable_transaction => Err(Error::TransactionSet))]
    #[test_case(as_hashes => Err(Error::TransactionSet))]
    #[test_case(keep_transaction_index => Err(Error::TransactionPosition(fixture_hash(3))))]
    #[test_case(change_block_timestamp => Err(Error::TransactionChanged(fixture_hash(1))))]
    #[test_case(keep_withdrawals => Err(Error::BlockBody))]
    fn verify_catches(tamper: fn(&mut RpcBlock)) -> Result<(), Error> {
        let source = fixture();
        let mut view = filter_block(source.clone(), readable_by(&[VIEWER]), true).unwrap();
        tamper(&mut view);
        verify(&source, readable_by(&[VIEWER]), true, &view)
    }

    #[test_case(true)]
    #[test_case(false)]
    fn filtered_block_holds_only_readable_transactions(full: bool) {
        let view = filter_block(fixture(), readable_by(&[VIEWER]), full).unwrap();
        let hashes: Vec<_> = view.transactions.hashes().collect();
        assert_eq!(hashes, [fixture_hash(1), fixture_hash(3)]);
        assert_eq!(view.transactions.is_full(), full);
    }

    #[test_case(true)]
    #[test_case(false)]
    fn empty_view_verifies_after_json_round_trip(full: bool) {
        let source = fixture();
        let view = filter_block(source.clone(), readable_by(&[]), full).unwrap();
        let decoded: RpcBlock = serde_json::from_value(to_value(&view)).unwrap();
        assert_eq!(verify(&source, readable_by(&[]), full, &decoded), Ok(()));
    }

    #[test]
    fn filter_rejects_hashes_only_source() {
        let mut source = fixture();
        as_hashes(&mut source);
        let error = filter_block(source, readable_by(&[VIEWER]), false).unwrap_err();
        assert_eq!(error.message, "source block has no full transactions");
    }

    #[test]
    fn view_for_more_senders_fails_verify() {
        let source = fixture();
        let view = filter_block(source.clone(), readable_by(&[VIEWER, OTHERS[0]]), true).unwrap();
        assert_eq!(
            verify(&source, readable_by(&[VIEWER]), true, &view),
            Err(Error::TransactionSet)
        );
    }
}
