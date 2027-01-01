//! Checks a block built by [`filter_block`](super::filter_block) against its source block.

use super::{RpcBlock, RpcTransaction};
use alloy_network::TransactionResponse;
use alloy_primitives::{Address, B256};
use alloy_rpc_types_eth::BlockTransactions;
use serde::Serialize;
use serde_json::Value;
use tempo_alloy::rpc::TempoHeaderResponse;
use tempo_primitives::TempoTxEnvelope;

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
    /// The transactions are not exactly the readable ones in block order, in the requested form.
    #[error("transactions are not exactly the readable transactions")]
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

/// Checks `view` is exactly what a reader of the transactions `readable` accepts sees of `source`,
/// which must hold full transactions, requested with `full`: every header field outside
/// [`PUBLIC_HEADER_FIELDS`] is cleared, the view holds all of those transactions and
/// nothing else, and no transaction carries its position in the block.
///
/// It restates the rules apart from [`filter_block`](super::filter_block), so a change to either
/// one fails the other's tests.
pub fn verify(
    source: &RpcBlock,
    readable: impl Fn(&TempoTxEnvelope, Address) -> bool,
    full: bool,
    view: &RpcBlock,
) -> Result<(), Error> {
    let BlockTransactions::Full(transactions) = &source.transactions else {
        return Err(Error::SourceNotFull);
    };
    verify_header(&source.header, &view.header)?;

    let mut expected = transactions
        .iter()
        .filter(|transaction| readable(transaction.inner.inner(), transaction.from()));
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

pub(super) fn to_value(value: &impl Serialize) -> Value {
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
