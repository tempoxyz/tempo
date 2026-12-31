//! Test doubles and deterministic block construction for the follower executor.

use std::{
    collections::HashMap,
    future::Future,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
    },
};

use alloy_consensus::{BlockHeader as _, Header};
use alloy_primitives::B256;
use alloy_rpc_types_engine::{
    ForkchoiceState, ForkchoiceUpdated, PayloadStatus, PayloadStatusEnum,
};
use commonware_consensus::types::{Height, Round};
use futures::channel::oneshot;
use parking_lot::Mutex;
use reth_engine_primitives::BeaconForkChoiceUpdateError;
use reth_ethereum::rpc::eth::primitives::BlockNumHash;
use reth_node_core::primitives::{SealedBlock, SealedHeader};
use tempo_node::TempoExecutionData;
use tempo_payload_types::TempoPayloadAttributes;
use tempo_primitives::{
    Block as TempoBlock, BlockBody, TempoConsensusContext, TempoHeader, ed25519::PublicKey,
};
use tokio::sync::watch;

use super::super::{ExecutionEngine, FinalizedBlockProvider, Marshal};
use crate::consensus::block::Block;

pub(super) fn make_block(height: u64, parent_hash: B256) -> Block {
    make_block_at_round(height, parent_hash, Round::zero())
}

pub(super) fn make_block_at_round(height: u64, parent_hash: B256, round: Round) -> Block {
    let header = TempoHeader {
        inner: Header {
            parent_hash,
            number: height,
            ..Default::default()
        },
        consensus_context: Some(TempoConsensusContext {
            epoch: round.epoch().get(),
            view: round.view().get(),
            parent_view: 0,
            proposer: PublicKey::from_seed(0),
        }),
        ..Default::default()
    };
    let inner = TempoBlock {
        header,
        body: BlockBody::default(),
    };
    Block::try_from_execution_block(SealedBlock::seal_slow(inner))
        .expect("test block should be valid")
}

#[derive(Clone, Default)]
pub(super) struct StubExecutionProvider {
    inner: Arc<StubExecutionProviderInner>,
}

struct StubExecutionProviderInner {
    finalized: Mutex<BlockNumHash>,
    finalized_round: Mutex<Option<Round>>,
    fail_durable_reads: AtomicBool,
    payloads: AtomicUsize,
    forkchoices: Mutex<Vec<ForkchoiceState>>,
    reject_payloads: AtomicBool,
    reject_forkchoices: AtomicBool,
    forkchoice_gate: Mutex<Option<oneshot::Receiver<()>>>,
    forkchoice_response: Mutex<Option<Result<ForkchoiceUpdated, BeaconForkChoiceUpdateError>>>,
    // Blocks delivered through new-payload, by height.
    delivered: Mutex<HashMap<u64, TempoExecutionData>>,
    // While set, only [`StubExecutionProvider::persist`] moves the durable frontier.
    // Otherwise every delivered block is durable at once.
    manual_frontier: Mutex<Option<u64>>,
    persisted: watch::Sender<Option<BlockNumHash>>,
}

impl Default for StubExecutionProviderInner {
    fn default() -> Self {
        Self {
            finalized: Default::default(),
            finalized_round: Default::default(),
            fail_durable_reads: Default::default(),
            payloads: Default::default(),
            forkchoices: Default::default(),
            reject_payloads: Default::default(),
            reject_forkchoices: Default::default(),
            forkchoice_gate: Default::default(),
            forkchoice_response: Default::default(),
            delivered: Default::default(),
            manual_frontier: Default::default(),
            persisted: watch::Sender::new(None),
        }
    }
}

impl StubExecutionProvider {
    pub(super) fn set_finalized(&self, number: u64, hash: B256, round: Round) {
        *self.inner.finalized.lock() = BlockNumHash::new(number, hash);
        *self.inner.finalized_round.lock() = Some(round);
    }

    /// Models a finalized execution header from before TIP-1031, when headers
    /// had no consensus context and therefore no round.
    pub(super) fn set_prefork_finalized(&self, number: u64, hash: B256) {
        *self.inner.finalized.lock() = BlockNumHash::new(number, hash);
        *self.inner.finalized_round.lock() = None;
    }

    /// Stops delivered blocks from becoming durable until [`Self::persist`].
    pub(super) fn persist_manually(&self) {
        *self.inner.manual_frontier.lock() = Some(0);
    }

    /// Moves the durable frontier to `height` and notifies, like a completed
    /// persistence run.
    pub(super) fn persist(&self, height: u64) {
        *self.inner.manual_frontier.lock() = Some(height);
        self.inner.persisted.send_replace(None);
    }

    pub(super) fn fail_durable_reads(&self) {
        self.inner.fail_durable_reads.store(true, Ordering::SeqCst);
    }

    pub(super) fn reject_payloads(&self) {
        self.inner.reject_payloads.store(true, Ordering::SeqCst);
    }

    pub(super) fn reject_forkchoices(&self) {
        self.inner.reject_forkchoices.store(true, Ordering::SeqCst);
    }

    pub(super) fn pause_next_forkchoice(&self) -> oneshot::Sender<()> {
        let (release, gate) = oneshot::channel();
        *self.inner.forkchoice_gate.lock() = Some(gate);
        release
    }

    /// The payload passed to the engine for this height.
    pub(super) fn delivered(&self, height: u64) -> TempoExecutionData {
        self.inner.delivered.lock()[&height].clone()
    }

    pub(super) fn payload_count(&self) -> usize {
        self.inner.payloads.load(Ordering::SeqCst)
    }

    pub(super) fn forkchoices(&self) -> Vec<ForkchoiceState> {
        self.inner.forkchoices.lock().clone()
    }

    pub(super) fn respond_next_forkchoice(
        &self,
        response: Result<PayloadStatusEnum, BeaconForkChoiceUpdateError>,
    ) {
        *self.inner.forkchoice_response.lock() = Some(response.map(ForkchoiceUpdated::from_status));
    }
}

impl FinalizedBlockProvider for StubExecutionProvider {
    fn finalized_header(&self) -> eyre::Result<SealedHeader<TempoHeader>> {
        let tip = *self.inner.finalized.lock();
        let consensus_context =
            self.inner
                .finalized_round
                .lock()
                .map(|round| TempoConsensusContext {
                    epoch: round.epoch().get(),
                    view: round.view().get(),
                    parent_view: 0,
                    proposer: PublicKey::from_seed(0),
                });
        Ok(SealedHeader::new(
            TempoHeader {
                inner: Header {
                    number: tip.number,
                    ..Default::default()
                },
                consensus_context,
                ..Default::default()
            },
            tip.hash,
        ))
    }

    fn durable_block_at_or_below(&self, height: u64) -> eyre::Result<BlockNumHash> {
        if self.inner.fail_durable_reads.load(Ordering::SeqCst) {
            eyre::bail!("durable block read failed");
        }
        let height = self
            .inner
            .manual_frontier
            .lock()
            .map_or(height, |frontier| frontier.min(height));
        let hash = self
            .inner
            .delivered
            .lock()
            .get(&height)
            .map(|payload| payload.block.hash())
            .unwrap_or_default();
        Ok(BlockNumHash::new(height, hash))
    }

    fn subscribe_persisted_block(&self) -> watch::Receiver<Option<BlockNumHash>> {
        self.inner.persisted.subscribe()
    }
}

impl ExecutionEngine for StubExecutionProvider {
    fn new_payload(
        &self,
        payload: TempoExecutionData,
    ) -> impl Future<Output = eyre::Result<PayloadStatus>> + Send + 'static {
        self.inner.payloads.fetch_add(1, Ordering::SeqCst);
        self.inner
            .delivered
            .lock()
            .insert(payload.block.number(), payload);
        let rejected = self.inner.reject_payloads.load(Ordering::SeqCst);
        async move {
            let status = if rejected {
                PayloadStatusEnum::Invalid {
                    validation_error: "rejected by test provider".into(),
                }
            } else {
                PayloadStatusEnum::Valid
            };
            Ok(PayloadStatus::from_status(status))
        }
    }

    fn fork_choice_updated(
        &self,
        state: ForkchoiceState,
        _attributes: Option<TempoPayloadAttributes>,
    ) -> impl Future<Output = Result<ForkchoiceUpdated, BeaconForkChoiceUpdateError>> + Send + 'static
    {
        self.inner.forkchoices.lock().push(state);
        let gate = self.inner.forkchoice_gate.lock().take();
        let response = self
            .inner
            .forkchoice_response
            .lock()
            .take()
            .unwrap_or_else(|| {
                let status = if self.inner.reject_forkchoices.load(Ordering::SeqCst) {
                    PayloadStatusEnum::Invalid {
                        validation_error: "rejected by test engine".into(),
                    }
                } else {
                    PayloadStatusEnum::Valid
                };
                Ok(ForkchoiceUpdated::from_status(status))
            });
        async move {
            if let Some(gate) = gate {
                let _ = gate.await;
            }
            response
        }
    }
}

#[derive(Clone, Default)]
pub(super) struct StubMarshal {
    floor: Arc<AtomicU64>,
}

impl StubMarshal {
    pub(super) fn floor(&self) -> Height {
        Height::new(self.floor.load(Ordering::SeqCst))
    }
}

impl Marshal for StubMarshal {
    type Finalization = Height;

    async fn get_finalization(&self, height: Height) -> Option<Self::Finalization> {
        Some(height)
    }

    fn set_floor(&self, height: Self::Finalization) {
        let floor = self.floor.clone();
        floor.fetch_max(height.get(), Ordering::SeqCst);
    }
}
