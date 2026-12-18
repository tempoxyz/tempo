//! TIP-1210 history proof: replays every batch a Zone's portal accepted up to a cutoff, from the
//! Zone's canonical genesis, against the portal's `BatchSubmitted` logs on one Tempo header chain.

use alloy_consensus::{BlockHeader as _, ReceiptWithBloom, TxReceipt as _};
use alloy_eips::eip2718::Decodable2718 as _;
use alloy_primitives::{Address, B256, Bytes, U256, keccak256};
use alloy_sol_types::SolEvent;
use reth_trie_common::{Nibbles, proof::verify_proof};
use tempo_chainspec::spec::TempoHardforks as _;
use tempo_contracts::zones::{BatchSubmitted, LegacyBatchSubmitted};
use tempo_precompiles::zone_factory::ZonePortalStorage;
use tempo_primitives::{TempoHeader, TempoReceipt};

use crate::{
    BatchOutput, BatchWitness, Error, SpfConfig, TempoStateWitness, TempoWitnessDatabase,
    genesis::read_tempo_storage, prove_zone_batch,
};

/// One element of a history proof's witness, which is read as a stream in Tempo chain order.
///
/// The stream is one Tempo header chain ending at the anchor. Each batch follows the header it is
/// anchored at, the block of its log is streamed at or after it and before the next batch, and the
/// cutoff follows the cutoff header `C`. A batch's anchor may follow its `tempo_block_number`, so
/// it can always be streamed after the block of the previous batch's log.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(
    feature = "serde",
    serde(rename_all = "camelCase", deny_unknown_fields)
)]
pub enum HistoryItem {
    /// RLP of the next Tempo header, the child of the previous one.
    TempoHeader(Bytes),
    /// The next batch the portal accepted, starting with batch 1.
    Batch(Box<HistoryBatch>),
    /// Makes the latest header the cutoff `C`. `portal_proof` holds the Tempo state proofs of the
    /// portal's `withdrawalBatchIndex`, `blockHash`, `zoneHeight` and
    /// `lastSyncedTempoBlockNumber` at `C`.
    Cutoff { portal_proof: Vec<Bytes> },
}

/// A batch the portal accepted, with the `BatchSubmitted` log that records it.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(
    feature = "serde",
    serde(rename_all = "camelCase", deny_unknown_fields)
)]
pub struct HistoryBatch {
    /// The batch's witness. Its `public_inputs` must anchor it at the latest streamed header, so
    /// its `tempo_ancestry_headers` are empty when the batch follows the header of its
    /// `tempo_block_number`.
    pub witness: BatchWitness,
    /// The `BatchSubmitted` receipt and its receipts-trie proof.
    pub log: ReceiptProof,
}

/// A Tempo receipt and its proof against the receipts root of the block that produced it.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(
    feature = "serde",
    serde(rename_all = "camelCase", deny_unknown_fields)
)]
pub struct ReceiptProof {
    /// Number of the Tempo block whose header commits to the receipt.
    pub block_number: u64,
    /// Index of the receipt's transaction in that block.
    pub transaction_index: u64,
    /// The EIP-2718 encoded receipt with its bloom, as stored in the receipts trie.
    pub receipt: Bytes,
    /// Receipts-trie nodes from the root to the receipt.
    pub proof: Vec<Bytes>,
}

/// Values a successful history proof attests in a `NitroGenesisAttestation`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(
    feature = "serde",
    serde(rename_all = "camelCase", deny_unknown_fields)
)]
pub struct HistoryOutput {
    /// Number of the last streamed Tempo header.
    pub anchor_block_number: u64,
    /// Hash of the last streamed Tempo header, which `verifyGenesis` checks against EIP-2935.
    pub anchor_block_hash: B256,
}

/// Incremental replay of a Zone's history proof over a stream of [`HistoryItem`]s.
///
/// Keeps only the latest header, the last batch's receipt proof until its header streams and the
/// last replayed batch, so memory doesn't grow with the length of the stream. Feed every item to
/// [`Self::apply`] in stream order, then call [`Self::finish`].
#[derive(Debug)]
pub struct HistoryReplay {
    config: SpfConfig,
    tip: Option<ChainTip>,
    /// Number of headers streamed so far: the position of the next one in header chain errors.
    header_count: usize,
    /// Receipt proof of the last replayed batch while the header of its block isn't streamed.
    pending_receipt: Option<ReceiptProof>,
    last_batch: Option<ReplayedBatch>,
    cutoff: Cutoff,
}

impl HistoryReplay {
    /// Starts the history proof of the Zone `config` serves.
    pub fn new(config: SpfConfig) -> Self {
        Self {
            config,
            tip: None,
            header_count: 0,
            pending_receipt: None,
            last_batch: None,
            cutoff: Cutoff::Unset,
        }
    }

    /// Applies the next item of the stream.
    ///
    /// - A header must be the child of the latest one. The child of `C` must be at or after T16.
    /// - Batch `i` is replayed with [`prove_zone_batch`]. Its anchor must be the latest header, it
    ///   must start from batch `i - 1`'s block hash (zero for batch 1, which therefore starts at
    ///   Zone block 1 on the canonical genesis), and its outputs must equal the one log with
    ///   `withdrawalBatchIndex == i` the portal emitted in its receipt. The receipt is proven when
    ///   the header of its block is streamed, which must happen before batch `i + 1`.
    /// - The cutoff reads the portal's slots at the latest header.
    ///
    /// Fails with the errors of [`prove_zone_batch`], with the `TempoAncestry*` errors when a
    /// header doesn't extend the chain, [`Error::UnprovenHistoryHeader`] when a batch's anchor is
    /// not the latest header, its log's block was already passed or the previous batch's log's
    /// block isn't streamed yet, [`Error::HistoryMismatch`] when a batch's outputs differ from its
    /// log or a receipt proof is invalid, [`Error::InvalidHistoryCutoff`] for a second cutoff, a
    /// cutoff before any header or a child of `C` before T16, and [`Error::MissingTempoStorage`]
    /// when the portal proof is incomplete.
    /// After an error the replay is consumed.
    pub fn apply(mut self, item: HistoryItem) -> Result<Self, Error> {
        match item {
            HistoryItem::TempoHeader(header_rlp) => self.push_header(header_rlp)?,
            HistoryItem::Batch(batch) => self.replay_batch(*batch)?,
            HistoryItem::Cutoff { portal_proof } => self.prove_cutoff(portal_proof)?,
        }
        Ok(self)
    }

    /// Ends the stream and returns its last header as the anchor.
    ///
    /// Fails with [`Error::InvalidHistoryCutoff`] if no cutoff or no child of it was streamed,
    /// with [`Error::UnprovenHistoryHeader`] if the block of a log was never streamed, and with
    /// [`Error::HistoryMismatch`] unless at least one batch was replayed and the last one equals
    /// the portal's `withdrawalBatchIndex`, `blockHash`, `zoneHeight` and
    /// `lastSyncedTempoBlockNumber` at `C`.
    pub fn finish(self) -> Result<HistoryOutput, Error> {
        let Cutoff::Proven(portal) = self.cutoff else {
            return Err(Error::InvalidHistoryCutoff);
        };
        self.ensure_receipt_proven()?;
        let last_batch = self.last_batch.ok_or(Error::HistoryMismatch)?;
        let output = &last_batch.output;
        let replayed = PortalCheckpoint {
            withdrawal_batch_index: output.last_batch_commitment.withdrawal_batch_index,
            block_hash: output.block_transition.nextBlockHash,
            zone_height: U256::from(output.next_zone_height),
            last_synced_tempo_block_number: last_batch.tempo_block_number,
        };
        if portal != replayed {
            return Err(Error::HistoryMismatch);
        }
        let tip = self
            .tip
            .expect("a proven cutoff is followed by its child header");
        Ok(HistoryOutput {
            anchor_block_number: tip.header.number(),
            anchor_block_hash: tip.hash,
        })
    }

    fn push_header(&mut self, header_rlp: Bytes) -> Result<(), Error> {
        let index = self.header_count;
        let header: TempoHeader = alloy_rlp::decode_exact(&header_rlp)
            .map_err(|_| Error::TempoAncestryHeaderDecoding { index })?;
        if let Some(tip) = &self.tip {
            let expected = tip
                .header
                .number()
                .checked_add(1)
                .ok_or(Error::TempoAncestryBlockNumberOverflow)?;
            if header.number() != expected {
                return Err(Error::TempoAncestryHeaderNumberMismatch {
                    index,
                    expected,
                    actual: header.number(),
                });
            }
            if header.parent_hash() != tip.hash {
                return Err(Error::TempoAncestryParentHashMismatch {
                    index,
                    expected: tip.hash,
                    actual: header.parent_hash(),
                });
            }
        }
        if let Some(receipt_proof) = self
            .pending_receipt
            .take_if(|receipt_proof| receipt_proof.block_number == header.number())
        {
            verify_receipt(&header, &receipt_proof)?;
        }
        if let Cutoff::AwaitingChild(portal) = self.cutoff {
            if !self
                .config
                .chain_spec()
                .is_t16_active_at_timestamp(header.timestamp())
            {
                return Err(Error::InvalidHistoryCutoff);
            }
            self.cutoff = Cutoff::Proven(portal);
        }
        self.header_count = index + 1;
        self.tip = Some(ChainTip {
            hash: keccak256(&header_rlp),
            header_rlp,
            header,
        });
        Ok(())
    }

    fn replay_batch(&mut self, batch: HistoryBatch) -> Result<(), Error> {
        self.ensure_receipt_proven()?;
        let HistoryBatch { witness, log } = batch;
        let public_inputs = &witness.public_inputs;
        let tip = self
            .tip
            .as_ref()
            .filter(|tip| {
                (tip.header.number(), tip.hash)
                    == (
                        public_inputs.anchor_block_number,
                        public_inputs.anchor_block_hash,
                    )
            })
            .ok_or(Error::UnprovenHistoryHeader {
                block_number: public_inputs.anchor_block_number,
            })?;
        let tempo_block_number = public_inputs.tempo_block_number;
        let (prev_block_hash, prev_index) =
            self.last_batch.as_ref().map_or((B256::ZERO, 0), |last| {
                (
                    last.output.block_transition.nextBlockHash,
                    last.output.last_batch_commitment.withdrawal_batch_index,
                )
            });
        // No log records an index past `u64::MAX`.
        let index = prev_index.checked_add(1).ok_or(Error::HistoryMismatch)?;

        // Check the log before the costly replay. Its receipt is proven once its block streams.
        let recorded = batch_submitted_log(&log.receipt, self.config.portal(), index)?;
        if log.block_number < tip.header.number() {
            return Err(Error::UnprovenHistoryHeader {
                block_number: log.block_number,
            });
        }
        if log.block_number == tip.header.number() {
            verify_receipt(&tip.header, &log)?;
        } else {
            self.pending_receipt = Some(log);
        }

        let output = prove_zone_batch(&self.config, witness)?;
        let replayed = RecordedBatch {
            withdrawal_batch_index: output.last_batch_commitment.withdrawal_batch_index,
            next_processed_hash: output.deposit_queue_transition.nextProcessedHash,
            next_block_hash: output.block_transition.nextBlockHash,
            withdrawal_queue_hash: output.withdrawal_queue_hash,
            last_processed_deposit_number: output.deposit_queue_transition.nextDepositNumber,
            last_processed_enabled_token_count: recorded
                .last_processed_enabled_token_count
                .map(|_| output.token_enablement_transition.nextProcessedTokenCount),
        };
        if output.block_transition.prevBlockHash != prev_block_hash || replayed != recorded {
            return Err(Error::HistoryMismatch);
        }
        self.last_batch = Some(ReplayedBatch {
            output,
            tempo_block_number,
        });
        Ok(())
    }

    /// Fails with [`Error::UnprovenHistoryHeader`] while the last batch's receipt waits for the
    /// header of its block.
    fn ensure_receipt_proven(&self) -> Result<(), Error> {
        match &self.pending_receipt {
            Some(receipt_proof) => Err(Error::UnprovenHistoryHeader {
                block_number: receipt_proof.block_number,
            }),
            None => Ok(()),
        }
    }

    fn prove_cutoff(&mut self, portal_proof: Vec<Bytes>) -> Result<(), Error> {
        let (Cutoff::Unset, Some(tip)) = (&self.cutoff, &self.tip) else {
            return Err(Error::InvalidHistoryCutoff);
        };
        let tempo_database = TempoWitnessDatabase::from_tempo_state_witness(TempoStateWitness {
            initial_tempo_header_rlp: tip.header_rlp.clone(),
            node_pool: portal_proof,
        })?;
        let portal = ZonePortalStorage::new(self.config.portal());
        self.cutoff = Cutoff::AwaitingChild(PortalCheckpoint {
            withdrawal_batch_index: read_tempo_storage(
                &tempo_database,
                &portal.withdrawal_batch_index,
            )?,
            block_hash: read_tempo_storage(&tempo_database, &portal.block_hash)?,
            zone_height: read_tempo_storage(&tempo_database, &portal.zone_height)?,
            last_synced_tempo_block_number: read_tempo_storage(
                &tempo_database,
                &portal.last_synced_tempo_block_number,
            )?,
        });
        Ok(())
    }
}

/// The latest header of the streamed chain.
#[derive(Debug)]
struct ChainTip {
    header_rlp: Bytes,
    header: TempoHeader,
    hash: B256,
}

#[derive(Debug)]
struct ReplayedBatch {
    output: BatchOutput,
    /// The Tempo checkpoint the batch committed, which the portal stores as
    /// `lastSyncedTempoBlockNumber`.
    tempo_block_number: u64,
}

/// Progress of the cutoff `C`.
#[derive(Debug, Clone, Copy)]
enum Cutoff {
    Unset,
    /// `C` is the latest header.
    AwaitingChild(PortalCheckpoint),
    /// `C`'s child is at or after T16.
    Proven(PortalCheckpoint),
}

/// The portal's settlement state at `C`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct PortalCheckpoint {
    withdrawal_batch_index: u64,
    block_hash: B256,
    zone_height: U256,
    last_synced_tempo_block_number: u64,
}

/// The batch outputs a `BatchSubmitted` log records.
#[derive(Debug, PartialEq, Eq)]
struct RecordedBatch {
    withdrawal_batch_index: u64,
    next_processed_hash: B256,
    next_block_hash: B256,
    withdrawal_queue_hash: B256,
    last_processed_deposit_number: u64,
    /// Recorded only by the T13 event.
    last_processed_enabled_token_count: Option<u64>,
}

/// Returns the one `BatchSubmitted` log `portal` emitted for batch `index` in `receipt`.
///
/// Fails with [`Error::HistoryMismatch`] if the receipt doesn't decode or holds no such log or
/// more than one.
fn batch_submitted_log(
    receipt: &[u8],
    portal: Address,
    index: u64,
) -> Result<RecordedBatch, Error> {
    let receipt = ReceiptWithBloom::<TempoReceipt>::decode_2718_exact(receipt)
        .map_err(|_| Error::HistoryMismatch)?;
    let index_topic = B256::from(U256::from(index));
    let mut recorded = receipt
        .receipt
        .logs()
        .iter()
        .filter(|log| log.address == portal && log.topics().get(1) == Some(&index_topic))
        .filter_map(|log| match log.topics().first() {
            Some(&BatchSubmitted::SIGNATURE_HASH) => BatchSubmitted::decode_log_data(&log.data)
                .ok()
                .map(|event| RecordedBatch {
                    withdrawal_batch_index: event.withdrawalBatchIndex,
                    next_processed_hash: event.nextProcessedDepositQueueHash,
                    next_block_hash: event.nextBlockHash,
                    withdrawal_queue_hash: event.withdrawalQueueHash,
                    last_processed_deposit_number: event.lastProcessedDepositNumber,
                    last_processed_enabled_token_count: Some(event.lastProcessedEnabledTokenCount),
                }),
            Some(&LegacyBatchSubmitted::SIGNATURE_HASH) => {
                LegacyBatchSubmitted::decode_log_data(&log.data)
                    .ok()
                    .map(|event| RecordedBatch {
                        withdrawal_batch_index: event.withdrawalBatchIndex,
                        next_processed_hash: event.nextProcessedDepositQueueHash,
                        next_block_hash: event.nextBlockHash,
                        withdrawal_queue_hash: event.withdrawalQueueHash,
                        last_processed_deposit_number: event.lastProcessedDepositNumber,
                        last_processed_enabled_token_count: None,
                    })
            }
            _ => None,
        });
    match (recorded.next(), recorded.next()) {
        (Some(recorded), None) => Ok(recorded),
        _ => Err(Error::HistoryMismatch),
    }
}

/// Checks `receipt_proof` against the receipts root of `header`, the header of its block.
fn verify_receipt(header: &TempoHeader, receipt_proof: &ReceiptProof) -> Result<(), Error> {
    let key = Nibbles::unpack(alloy_rlp::encode(receipt_proof.transaction_index));
    verify_proof(
        header.receipts_root(),
        key,
        Some(receipt_proof.receipt.to_vec()),
        &receipt_proof.proof,
    )
    .map_err(|_| Error::HistoryMismatch)
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::*;
    use alloy_consensus::{Header, Sealable as _};
    use alloy_eips::eip2718::Encodable2718 as _;
    use alloy_primitives::{Log, LogData};
    use evm2::evm::{CacheDB, Db};
    use reth_evm::execute::BlockAssemblerInput;
    use reth_primitives_traits::SealedHeader;
    use reth_storage_api::noop::NoopProvider;
    use reth_trie_common::EMPTY_ROOT_HASH;
    use tempo_chainspec::{TempoChainSpec, alloy_genesis::GenesisAccount};
    use tempo_evm::{TempoBlockAssembler, TempoEvmConfig};
    use tempo_precompiles::{
        PATH_USD_ADDRESS,
        storage::{Slot, Storable},
        zone_factory::portal_address,
    };
    use tempo_primitives::{TempoPrimitives, TempoTxType};
    use test_case::test_case;
    use zone_evm::genesis::GenesisProfile;

    use crate::{
        WitnessDatabase,
        execution::evm::{BlockReplayContext, execute_zone_block, next_block_execution_context},
        genesis::tests::{
            CREATION_TIMESTAMP, ZONE_ID, batch_witness, config, created_portal_state, encode,
            full_import, tempo_chain, zone_block, zone_state_witness,
        },
        test_utils::{MemoryStorage, portal_state, trie},
    };

    /// A Zone created in Tempo block `B` that settled one-block batches: batch `i` is Zone block
    /// `i`, importing Tempo block `B + i - 1`.
    struct History {
        config: SpfConfig,
        /// `H_init` and every Tempo header the batches import.
        imported_headers: Vec<TempoHeader>,
        batches: Vec<BatchWitness>,
        /// The log of each batch. Batch 1's is the legacy event.
        events: Vec<BatchSubmitted>,
        /// Emitter of every log.
        emitter: Address,
        /// The portal at the cutoff.
        portal: PortalCheckpoint,
    }

    impl History {
        fn new(batch_count: u64) -> Self {
            let config = config(0);
            let (created, tempo_nodes) =
                created_portal_state(config.portal(), PATH_USD_ADDRESS, true);
            let mut state_roots = vec![EMPTY_ROOT_HASH];
            state_roots.extend((0..batch_count).map(|_| created));
            let imported_headers = tempo_chain(&state_roots);
            let genesis =
                GenesisProfile::T16.canonical_genesis(&imported_headers[0], PATH_USD_ADDRESS);

            let mut alloc = genesis.genesis.alloc;
            let mut parent_header = genesis.header;
            let mut batches = Vec::new();
            let mut events = Vec::new();
            for (index, headers) in (1..).zip(imported_headers.windows(2)) {
                let mut witness = batch_witness(
                    parent_header.clone(),
                    vec![zone_block(
                        index,
                        parent_header.hash_slow(),
                        full_import(&headers[1]),
                    )],
                    zone_state_witness(&alloc, parent_header.state_root()),
                    &headers[0],
                    &headers[1],
                    tempo_nodes.clone(),
                );
                witness.public_inputs.expected_withdrawal_batch_index = index;
                parent_header = execute_block(&config, &witness, &mut alloc);
                let output = prove_zone_batch(&config, witness.clone()).unwrap();
                assert_eq!(
                    output.block_transition.nextBlockHash,
                    parent_header.hash_slow()
                );
                events.push(BatchSubmitted {
                    withdrawalBatchIndex: index,
                    withdrawalQueueIndex: U256::from(index),
                    nextProcessedDepositQueueHash: output
                        .deposit_queue_transition
                        .nextProcessedHash,
                    nextBlockHash: output.block_transition.nextBlockHash,
                    withdrawalQueueHash: output.withdrawal_queue_hash,
                    lastProcessedDepositNumber: output.deposit_queue_transition.nextDepositNumber,
                    lastProcessedEnabledTokenCount: output
                        .token_enablement_transition
                        .nextProcessedTokenCount,
                });
                batches.push(witness);
            }
            let last_imported = imported_headers.last().unwrap().number();
            Self {
                emitter: config.portal(),
                config,
                portal: PortalCheckpoint {
                    withdrawal_batch_index: batch_count,
                    block_hash: parent_header.hash_slow(),
                    zone_height: U256::from(batch_count),
                    last_synced_tempo_block_number: last_imported,
                },
                imported_headers,
                batches,
                events,
            }
        }

        /// The witness stream: the imported headers, each batch anchored at the latest header and
        /// followed by the block of its log, the cutoff `C` and its child, the anchor.
        fn stream(&self) -> Vec<HistoryItem> {
            let mut items: Vec<_> = self
                .imported_headers
                .iter()
                .map(|header| HistoryItem::TempoHeader(encode(header)))
                .collect();
            let mut chain = self.imported_headers.clone();
            for (witness, event) in self.batches.iter().zip(&self.events) {
                let data = if event.withdrawalBatchIndex == 1 {
                    LegacyBatchSubmitted {
                        withdrawalBatchIndex: event.withdrawalBatchIndex,
                        withdrawalQueueIndex: event.withdrawalQueueIndex,
                        nextProcessedDepositQueueHash: event.nextProcessedDepositQueueHash,
                        nextBlockHash: event.nextBlockHash,
                        withdrawalQueueHash: event.withdrawalQueueHash,
                        lastProcessedDepositNumber: event.lastProcessedDepositNumber,
                    }
                    .encode_log_data()
                } else {
                    event.encode_log_data()
                };
                let (receipts_root, log) = receipt_proof(self.emitter, data);
                let log_header = child(chain.last().unwrap(), EMPTY_ROOT_HASH, receipts_root);
                items.extend([
                    HistoryItem::Batch(Box::new(HistoryBatch {
                        witness: anchor_at(witness.clone(), &chain),
                        log: ReceiptProof {
                            block_number: log_header.number(),
                            ..log
                        },
                    })),
                    HistoryItem::TempoHeader(encode(&log_header)),
                ]);
                chain.push(log_header);
            }

            let mut storage = MemoryStorage::default();
            let slots = ZonePortalStorage::new(self.config.portal());
            store(
                &mut storage,
                &slots.withdrawal_batch_index,
                self.portal.withdrawal_batch_index,
            );
            store(&mut storage, &slots.block_hash, self.portal.block_hash);
            store(&mut storage, &slots.zone_height, self.portal.zone_height);
            store(
                &mut storage,
                &slots.last_synced_tempo_block_number,
                self.portal.last_synced_tempo_block_number,
            );
            let (state_root, portal_proof) = portal_state(self.config.portal(), &storage, None);
            let cutoff = child(chain.last().unwrap(), state_root, EMPTY_ROOT_HASH);
            items.extend([
                HistoryItem::TempoHeader(encode(&cutoff)),
                HistoryItem::Cutoff { portal_proof },
                HistoryItem::TempoHeader(encode(&child(&cutoff, state_root, EMPTY_ROOT_HASH))),
            ]);
            items
        }
    }

    fn prove(config: &SpfConfig, items: Vec<HistoryItem>) -> Result<HistoryOutput, Error> {
        items
            .into_iter()
            .try_fold(HistoryReplay::new(config.clone()), HistoryReplay::apply)?
            .finish()
    }

    /// Executes the one Zone block of `witness` on `alloc`, the full state of its parent, applies
    /// its changes to `alloc` and returns its header.
    fn execute_block(
        config: &SpfConfig,
        witness: &BatchWitness,
        alloc: &mut BTreeMap<Address, GenesisAccount>,
    ) -> TempoHeader {
        let parent = &witness.parent_header;
        let block = &witness.zone_blocks[0];
        let mut zone_state = CacheDB::new(Db::new(
            WitnessDatabase::from_zone_state_witness(
                witness.zone_state_witness.clone(),
                parent.state_root(),
            )
            .unwrap(),
        ));
        let tempo_database =
            TempoWitnessDatabase::from_tempo_state_witness(witness.tempo_state_witness.clone())
                .unwrap()
                .with_imported_checkpoint(&block.tempo_import.headers_rlp()[0])
                .unwrap();
        let executed = execute_zone_block(
            &mut zone_state,
            config.evm_config(tempo_database),
            BlockReplayContext {
                parent,
                block_index: 0,
            },
            block,
        )
        .unwrap();
        let state_root = zone_state
            .db
            .inner_mut()
            .state_root(&executed.output.state)
            .unwrap();
        let chain_spec = config.chain_spec();
        let header = TempoBlockAssembler::new(chain_spec.inner.clone())
            .assemble_block(
                BlockAssemblerInput::<TempoEvmConfig, TempoHeader>::new(
                    executed.evm_env,
                    next_block_execution_context(chain_spec, block, 0),
                    &SealedHeader::new_unhashed(parent.clone()),
                    executed.transactions,
                    &executed.output.result,
                    &executed.output.state,
                    &NoopProvider::<TempoChainSpec, TempoPrimitives>::new(chain_spec.inner.clone()),
                    state_root,
                    None,
                ),
                None,
                None,
                None,
            )
            .unwrap()
            .header;

        for (address, account) in executed.output.state.state() {
            let Some(info) = &account.info else {
                alloc.remove(address);
                continue;
            };
            let entry = alloc.entry(*address).or_default();
            entry.nonce = Some(info.nonce);
            entry.balance = info.balance;
            // Code changes only when an account is created, with its code in the bundle.
            if let Some(code) = executed.output.state.contracts.get(&info.code_hash) {
                entry.code = Some(code.original_bytes());
            }
            let storage = entry.storage.get_or_insert_default();
            for (slot, value) in &account.storage {
                let value = value.present_value();
                if value.is_zero() {
                    storage.remove(&B256::from(*slot));
                } else {
                    storage.insert(B256::from(*slot), value.into());
                }
            }
        }
        header
    }

    /// `witness` anchored at the last of `headers`, a chain through its `tempo_block_number`.
    fn anchor_at(mut witness: BatchWitness, headers: &[TempoHeader]) -> BatchWitness {
        let anchor = headers.last().unwrap();
        witness.public_inputs.anchor_block_number = anchor.number();
        witness.public_inputs.anchor_block_hash = anchor.hash_slow();
        witness.tempo_ancestry_headers = headers
            .iter()
            .filter(|header| header.number() > witness.public_inputs.tempo_block_number)
            .map(encode)
            .collect();
        witness
    }

    /// The child of `parent`, one second later.
    fn child(parent: &TempoHeader, state_root: B256, receipts_root: B256) -> TempoHeader {
        TempoHeader {
            inner: Header {
                parent_hash: parent.hash_slow(),
                number: parent.number() + 1,
                timestamp: parent.timestamp() + 1,
                state_root,
                receipts_root,
                ..Default::default()
            },
            ..Default::default()
        }
    }

    /// The receipts root of a block whose only transaction emitted `data` from `emitter`, and the
    /// proof of its receipt, with a placeholder block number.
    fn receipt_proof(emitter: Address, data: LogData) -> (B256, ReceiptProof) {
        let receipt = TempoReceipt {
            tx_type: TempoTxType::Eip1559,
            success: true,
            cumulative_gas_used: 21_000,
            logs: vec![Log {
                address: emitter,
                data,
            }],
        }
        .into_with_bloom()
        .encoded_2718();
        let key = alloy_rlp::encode(0_u64);
        let (receipts_root, proof) = trie(BTreeMap::from([(key.clone(), receipt.clone())]), &[key]);
        (
            receipts_root,
            ReceiptProof {
                block_number: 0,
                transaction_index: 0,
                receipt: receipt.into(),
                proof,
            },
        )
    }

    fn store<T: Storable>(storage: &mut MemoryStorage, slot: &Slot<T>, value: T) {
        value.store(storage, slot.slot(), slot.ctx()).unwrap();
    }

    fn header_at(items: &[HistoryItem], index: usize) -> TempoHeader {
        let HistoryItem::TempoHeader(header_rlp) = &items[index] else {
            panic!("item {index} is not a header");
        };
        alloy_rlp::decode_exact(header_rlp).unwrap()
    }

    fn batch_at(items: &mut [HistoryItem], index: usize) -> &mut HistoryBatch {
        let HistoryItem::Batch(batch) = &mut items[index] else {
            panic!("item {index} is not a batch");
        };
        batch
    }

    #[test]
    fn proves_a_history_of_several_batches() {
        let history = History::new(3);
        let items = history.stream();
        let anchor = header_at(&items, items.len() - 1);

        assert_eq!(
            prove(&history.config, items),
            Ok(HistoryOutput {
                anchor_block_number: anchor.number(),
                anchor_block_hash: anchor.hash_slow(),
            })
        );
    }

    #[test_case(|history| history.events[1].withdrawalQueueHash = B256::repeat_byte(1) ; "withdrawal queue hash")]
    #[test_case(|history| history.events[1].nextBlockHash = B256::repeat_byte(1) ; "block hash")]
    #[test_case(|history| history.events[1].nextProcessedDepositQueueHash = B256::repeat_byte(1) ; "processed deposit hash")]
    #[test_case(|history| history.events[1].lastProcessedDepositNumber += 1 ; "deposit number")]
    #[test_case(|history| history.events[1].lastProcessedEnabledTokenCount += 1 ; "enabled token count")]
    #[test_case(|history| history.events[0].withdrawalQueueHash = B256::repeat_byte(1) ; "legacy log")]
    #[test_case(|history| history.emitter = Address::repeat_byte(1) ; "log from another contract")]
    #[test_case(|history| history.events[1].withdrawalBatchIndex = 3 ; "skipped index")]
    #[test_case(|history| history.events[1].withdrawalBatchIndex = 1 ; "repeated index")]
    #[test_case(|history| history.portal.withdrawal_batch_index += 1 ; "unreplayed batch")]
    #[test_case(|history| history.portal.zone_height += U256::ONE ; "zone height")]
    #[test_case(|history| history.portal.last_synced_tempo_block_number -= 1 ; "last synced tempo block")]
    #[test_case(|history| history.portal.block_hash = B256::ZERO ; "portal reset")]
    fn rejects_a_history_the_portal_did_not_accept(tamper: fn(&mut History)) {
        let mut history = History::new(2);
        tamper(&mut history);

        assert_eq!(
            prove(&history.config, history.stream()),
            Err(Error::HistoryMismatch)
        );
    }

    /// The stream of [`History::new(2)`] is `[H_init, B, B + 1, batch 1, log 1 block, batch 2,
    /// log 2 block, C, cutoff, child of C]`.
    #[test_case(|items| items.swap(2, 3) => Err(Error::UnprovenHistoryHeader { block_number: 11 }) ; "batch before its anchor")]
    #[test_case(|items| batch_at(items, 5).log.block_number = 10 => Err(Error::UnprovenHistoryHeader { block_number: 10 }) ; "log block already streamed")]
    #[test_case(|items| batch_at(items, 5).log.block_number = 100 => Err(Error::UnprovenHistoryHeader { block_number: 100 }) ; "log block never streamed")]
    #[test_case(|items| batch_at(items, 5).log.block_number = 12 => Err(Error::HistoryMismatch) ; "log not in anchor block")]
    #[test_case(|items| batch_at(items, 5).log.transaction_index = 1 => Err(Error::HistoryMismatch) ; "invalid receipt proof")]
    #[test_case(|items| batch_at(items, 5).log.receipt = Bytes::from_static(&[0x02]) => Err(Error::HistoryMismatch) ; "undecodable receipt")]
    #[test_case(|items| drop(items.remove(8)) => Err(Error::InvalidHistoryCutoff) ; "missing cutoff")]
    #[test_case(|items| items.insert(8, items[8].clone()) => Err(Error::InvalidHistoryCutoff) ; "repeated cutoff")]
    #[test_case(|items| items.insert(0, items[8].clone()) => Err(Error::InvalidHistoryCutoff) ; "cutoff before any header")]
    #[test_case(|items| drop(items.pop()) => Err(Error::InvalidHistoryCutoff) ; "cutoff without child")]
    #[test_case(|items| drop(items.remove(6)) => Err(Error::TempoAncestryHeaderNumberMismatch { index: 4, expected: 13, actual: 14 }) ; "skipped header")]
    #[test_case(|items| items[6] = HistoryItem::TempoHeader(Bytes::from_static(&[0x01])) => Err(Error::TempoAncestryHeaderDecoding { index: 4 }) ; "undecodable header")]
    fn rejects_a_malformed_stream(
        tamper: fn(&mut Vec<HistoryItem>),
    ) -> Result<HistoryOutput, Error> {
        let history = History::new(2);
        let mut items = history.stream();
        tamper(&mut items);
        prove(&history.config, items)
    }

    #[test]
    fn requires_proofs_of_the_portal_at_the_cutoff() {
        let history = History::new(2);
        let mut items = history.stream();
        let cutoff = header_at(&items, 7).number();
        items[8] = HistoryItem::Cutoff {
            portal_proof: Vec::new(),
        };
        let portal = portal_address(ZONE_ID);

        assert_eq!(
            prove(&history.config, items),
            Err(Error::MissingTempoStorage {
                account: portal,
                slot: Some(
                    ZonePortalStorage::new(portal)
                        .withdrawal_batch_index
                        .slot()
                        .into()
                ),
                block_number: cutoff,
            })
        );
    }

    #[test]
    fn rejects_headers_off_the_chain() {
        let history = History::new(2);
        let mut items = history.stream();
        let mut forked = header_at(&items, 6);
        forked.inner.extra_data = Bytes::from_static(b"fork");
        let parent = header_at(&items, 6).hash_slow();
        items[6] = HistoryItem::TempoHeader(encode(&forked));

        assert_eq!(
            prove(&history.config, items),
            Err(Error::TempoAncestryParentHashMismatch {
                index: 5,
                expected: forked.hash_slow(),
                actual: parent,
            })
        );
    }

    /// A batch replayed twice, anchored at a later header through its own ancestry, starts from
    /// the zero hash instead of the previous batch's.
    #[test]
    fn rejects_a_batch_that_does_not_extend_the_previous_one() {
        let history = History::new(2);
        let mut items = history.stream();
        let headers = [header_at(&items, 2), header_at(&items, 4)];
        batch_at(&mut items, 5).witness = anchor_at(history.batches[0].clone(), &headers);

        assert_eq!(prove(&history.config, items), Err(Error::HistoryMismatch));
    }

    /// Batch 2 anchored at its own Tempo block, streamed before the block of batch 1's log.
    #[test]
    fn rejects_a_batch_while_the_previous_log_is_unproven() {
        let history = History::new(2);
        let mut items = history.stream();
        let log_block = header_at(&items, 4).number();
        let batch = items.remove(5);
        items.insert(4, batch);
        batch_at(&mut items, 4).witness = history.batches[1].clone();

        assert_eq!(
            prove(&history.config, items),
            Err(Error::UnprovenHistoryHeader {
                block_number: log_block,
            })
        );
    }

    #[test_case(CREATION_TIMESTAMP => Err(Error::HistoryMismatch))]
    #[test_case(CREATION_TIMESTAMP + 1 => Err(Error::InvalidHistoryCutoff))]
    fn cutoff_child_must_be_at_or_after_t16(t16_time: u64) -> Result<HistoryOutput, Error> {
        let headers = tempo_chain(&[EMPTY_ROOT_HASH, EMPTY_ROOT_HASH]);
        prove(
            &config(t16_time),
            vec![
                HistoryItem::TempoHeader(encode(&headers[0])),
                HistoryItem::Cutoff {
                    portal_proof: Vec::new(),
                },
                HistoryItem::TempoHeader(encode(&headers[1])),
            ],
        )
    }
}
