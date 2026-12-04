//! The Zone block a sequencer is still filling.
//!
//! The sequencer keeps one Zone block open per imported Tempo block: the payload job rebuilds it
//! as pool transactions arrive, each rebuild re-executing the previous one's transactions first so
//! earlier transactions keep their position and outcome. [`OpenBlock`] holds the latest rebuild.
//! RPC serves it as unsealed receipts (soft confirmations), and the engine seals it, after which
//! no further rebuild of that block is published. Every transaction a reader saw is therefore in
//! the block the engine submits, unless the sequencer fails before the block is canonical.

use alloy_consensus::{TxReceipt as _, transaction::TxHashRef as _};
use alloy_primitives::{Address, TxHash};
use parking_lot::Mutex;
use reth_payload_primitives::BuiltPayload as _;
use reth_primitives_traits::AlloyBlockHeader as _;
use std::sync::Arc;
use tempo_payload_types::TempoBuiltPayload;
use tempo_primitives::TempoReceipt;

/// Latest rebuild of the Zone block the sequencer is still filling, shared by the payload
/// builder (which publishes), the engine (which seals) and RPC (which reads).
#[derive(Debug, Clone, Default)]
pub struct OpenBlock(Arc<Mutex<State>>);

impl OpenBlock {
    /// Publishes a rebuild of the open block importing Tempo block `tempo_block_number`.
    ///
    /// Called by the payload builder after every rebuild that added transactions. Ignored, and
    /// returns `false`, once the engine sealed this block number: the engine may already have
    /// chosen the block it submits.
    pub fn publish(&self, tempo_block_number: u64, payload: &TempoBuiltPayload) -> bool {
        let mut state = self.0.lock();
        if payload.block().number() <= state.sealed_through {
            return false;
        }
        state.open = Some(Published {
            tempo_block_number,
            payload: payload.clone(),
        });
        true
    }

    /// Stops publishing rebuilds of Zone block `block_number` and returns its latest published
    /// rebuild, if any.
    ///
    /// The engine calls this before resolving the payload job. The returned payload keeps serving
    /// unsealed receipts until [`Self::canonicalized`].
    pub fn seal(&self, block_number: u64) -> Option<TempoBuiltPayload> {
        let mut state = self.0.lock();
        state.sealed_through = state.sealed_through.max(block_number);
        state
            .open
            .as_ref()
            .filter(|open| open.payload.block().number() == block_number)
            .map(|open| open.payload.clone())
    }

    /// Drops the open block once Zone block `block_number` is canonical, so its transactions are
    /// served as sealed receipts only.
    pub fn canonicalized(&self, block_number: u64) {
        let mut state = self.0.lock();
        state.sealed_through = state.sealed_through.max(block_number);
        if state
            .open
            .as_ref()
            .is_some_and(|open| open.payload.block().number() <= block_number)
        {
            state.open = None;
        }
    }

    /// Returns transaction `hash` if the open block executed it.
    pub fn transaction(&self, hash: TxHash) -> Option<UnsealedTransaction> {
        let state = self.0.lock();
        let open = state.open.as_ref()?;
        let executed = open.payload.executed_block()?;
        let block = &executed.recovered_block;
        let index = block
            .body()
            .transactions
            .iter()
            .position(|tx| *tx.tx_hash() == hash)?;
        let receipts = &executed.execution_output.result.receipts;
        let receipt = receipts.get(index)?.clone();
        let previous_cumulative = index
            .checked_sub(1)
            .and_then(|previous| receipts.get(previous))
            .map_or(0, |previous| previous.cumulative_gas_used());
        Some(UnsealedTransaction {
            block_number: block.header().number(),
            tempo_block_number: open.tempo_block_number,
            sender: *block.senders().get(index)?,
            gas_used: receipt.cumulative_gas_used() - previous_cumulative,
            receipt,
        })
    }
}

/// A transaction the sequencer executed in the open Zone block.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnsealedTransaction {
    /// Number of the open Zone block.
    pub block_number: u64,
    /// Tempo block the open Zone block imports with `advanceTempo`.
    pub tempo_block_number: u64,
    /// Recovered sender.
    pub sender: Address,
    /// Gas used by this transaction alone.
    pub gas_used: u64,
    /// Execution receipt. Its cumulative gas counts from the start of the open block.
    pub receipt: TempoReceipt,
}

#[derive(Debug, Default)]
struct State {
    /// Highest Zone block number that is sealed; rebuilds at or below it are not published.
    sealed_through: u64,
    /// Latest published rebuild of the open block.
    open: Option<Published>,
}

#[derive(Debug)]
struct Published {
    tempo_block_number: u64,
    payload: TempoBuiltPayload,
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy_consensus::{Header, Signed, TxLegacy};
    use alloy_primitives::{B256, Log, Signature, U256};
    use evm2::block::BlockExecutionResult;
    use reth_evm::execute::BlockExecutionOutput;
    use reth_payload_builder::EthBuiltPayload;
    use reth_payload_primitives::BuiltPayloadExecutedBlock;
    use reth_primitives_traits::RecoveredBlock;
    use tempo_payload_types::EncodedBlock;
    use tempo_primitives::{Block, BlockBody, TempoHeader, TempoTxEnvelope, TempoTxType};

    const SENDER: Address = Address::repeat_byte(0x11);

    fn tx(nonce: u64) -> TempoTxEnvelope {
        TempoTxEnvelope::Legacy(Signed::new_unhashed(
            TxLegacy {
                nonce,
                gas_limit: 21_000,
                ..Default::default()
            },
            Signature::test_signature(),
        ))
    }

    /// A built Zone block `number` holding `tx_count` transactions that each use 21k gas.
    fn payload(number: u64, tx_count: u64) -> TempoBuiltPayload {
        let transactions = (0..tx_count).map(tx).collect::<Vec<_>>();
        let receipts = (1..=tx_count)
            .map(|i| TempoReceipt {
                tx_type: TempoTxType::Legacy,
                success: true,
                cumulative_gas_used: 21_000 * i,
                logs: vec![Log::empty()],
            })
            .collect();
        let block = Block {
            header: TempoHeader {
                inner: Header {
                    number,
                    ..Default::default()
                },
                ..Default::default()
            },
            body: BlockBody {
                transactions,
                ..Default::default()
            },
        };
        let recovered = Arc::new(RecoveredBlock::new_unhashed(
            block,
            vec![SENDER; tx_count as usize],
        ));
        let executed = BuiltPayloadExecutedBlock {
            recovered_block: recovered.clone(),
            execution_output: Arc::new(BlockExecutionOutput {
                result: BlockExecutionResult {
                    receipts,
                    requests: Default::default(),
                    gas_used: 21_000 * tx_count,
                    blob_gas_used: 0,
                },
                state: Default::default(),
            }),
            hashed_state: Default::default(),
            trie_updates: Default::default(),
        };
        TempoBuiltPayload::new(
            EthBuiltPayload::new(recovered, U256::ZERO, None, None),
            Some(executed),
            Default::default(),
            Default::default(),
            0,
            EncodedBlock::default(),
        )
    }

    fn hash(nonce: u64) -> TxHash {
        *tx(nonce).tx_hash()
    }

    #[test]
    fn serves_the_latest_rebuild() {
        let open = OpenBlock::default();
        assert!(open.publish(7, &payload(1, 1)));
        assert!(open.publish(7, &payload(1, 3)));

        assert_eq!(
            open.transaction(hash(2)),
            Some(UnsealedTransaction {
                block_number: 1,
                tempo_block_number: 7,
                sender: SENDER,
                gas_used: 21_000,
                receipt: TempoReceipt {
                    tx_type: TempoTxType::Legacy,
                    success: true,
                    cumulative_gas_used: 63_000,
                    logs: vec![Log::empty()],
                },
            })
        );
        assert_eq!(open.transaction(B256::repeat_byte(0xff)), None);
    }

    #[test]
    fn rejects_rebuilds_after_seal() {
        let open = OpenBlock::default();
        assert!(open.publish(7, &payload(1, 2)));

        let sealed = open.seal(1).expect("a rebuild was published");
        assert_eq!(sealed.block().body().transactions.len(), 2);
        // A rebuild finishing after the seal must not soft-confirm transactions the engine may
        // not submit.
        assert!(!open.publish(7, &payload(1, 3)));
        assert_eq!(open.transaction(hash(2)), None);
        assert_eq!(open.transaction(hash(1)).map(|tx| tx.block_number), Some(1));

        // The next block opens normally.
        assert!(open.publish(8, &payload(2, 1)));
        assert_eq!(open.transaction(hash(0)).map(|tx| tx.block_number), Some(2));
    }

    #[test]
    fn seal_without_a_published_rebuild_still_closes_the_block() {
        let open = OpenBlock::default();
        assert!(open.seal(1).is_none());
        assert!(!open.publish(7, &payload(1, 1)));
    }

    #[test]
    fn seal_ignores_an_older_open_block() {
        let open = OpenBlock::default();
        assert!(open.publish(7, &payload(1, 1)));
        assert!(open.seal(2).is_none());
    }

    #[test]
    fn canonicalized_block_is_no_longer_served() {
        let open = OpenBlock::default();
        assert!(open.publish(7, &payload(1, 1)));
        open.canonicalized(1);
        assert_eq!(open.transaction(hash(0)), None);
        assert!(!open.publish(7, &payload(1, 2)));
    }
}
