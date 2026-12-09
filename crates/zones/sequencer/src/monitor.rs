//! Zone L2 block monitor with integrated batch submission.
//!
//! Watches the **Zone L2** chain for new blocks, collecting withdrawal events and
//! reading on-chain state to produce [`BatchData`]. Emits one L1 batch
//! submission for each L2 `BatchFinalized` boundary.
//!
//! ## Batch boundaries
//!
//! The payload builder records batch boundaries by appending
//! `ZoneOutbox.finalizeWithdrawalBatch` to final blocks only. The monitor treats
//! those `BatchFinalized` events as authoritative and emits exactly one
//! `submitBatch` per boundary, in order.
//!
//! ## EIP-2935 and ancestry mode
//!
//! The portal verifies `tempoBlockNumber` via EIP-2935, which stores the last 8192
//! block hashes. When `tempoBlockNumber` is within this window the batch submitter
//! uses **direct mode** (reading the hash straight from EIP-2935). If the zone
//! falls behind (e.g. sequencer downtime >2 hours), the submitter automatically
//! switches to **ancestry mode** for that batch: it supplies a recent L1 block
//! number that IS within the EIP-2935 window, and the proof must include a
//! block header chain linking that anchor back to `tempoBlockNumber`.
//!
//! ## Pipelined submission
//!
//! Sending a `submitBatch` transaction returns only once its receipt is visible, so one batch
//! at a time settles at most one batch per receipt round trip. The monitor instead keeps up to
//! [`ZoneMonitorConfig::max_in_flight_batches`] transactions in flight. Each extends the batch
//! before it, takes the next nonce on the submit lane, and is sent with a fixed gas limit, since
//! estimating gas would run against a portal its predecessors have not moved yet. Receipts are
//! handled in submission order. If a batch cannot be pipelined, or a pending submission fails,
//! the monitor waits for every pending receipt and submits the remaining batches one at a time.

use std::{
    collections::VecDeque,
    num::NonZeroUsize,
    ops::ControlFlow,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};

use alloy_primitives::{Address, B256};
use alloy_provider::DynProvider;
use alloy_signer_local::PrivateKeySigner;
use eyre::{OptionExt as _, Result, WrapErr};
use futures::{FutureExt as _, StreamExt, future::BoxFuture, stream::FuturesOrdered};
use reth_chain_state::PersistedBlockSubscriptions;
use tempo_alloy::TempoNetwork;
use tokio::sync::{Notify, mpsc};
use tokio_util::{sync, task::AbortOnDropHandle};
use tracing::{debug, error, info, instrument, warn};
use zone_prover::VerifierMode;

use crate::{
    SettlementManager, ZoneSequencerProvider,
    abi::{self, BatchSubmitted, NO_QUEUE_INDEX},
    attestation::SettlementCertificate,
    nonce_keys::{NonceLane, NonceLease},
    prover::{SettlementProof, SettlementProver},
    prover_config::active_l1_hardfork,
    resolve_portal_zone_anchor,
    settlement::{
        BatchAnchorConfig, BatchData, BatchSubmission, BatchSubmitError, BatchSubmitter,
        FinalizedBatchLog, PreparedBatch, WithdrawalPage, ZoneBlockSnapshot, fetch_finalized_batch,
        fetch_finalized_batch_boundaries, read_zone_block_snapshot,
    },
    withdrawals::SharedWithdrawalStore,
};

/// Maximum number of times to retry a failed batch submission before restarting the pipeline.
const MAX_RETRIES: u32 = 3;

/// Initial delay between retries (doubles on each attempt).
const INITIAL_RETRY_DELAY: Duration = Duration::from_millis(200);

/// First backoff before rebuilding the monitor after a start or run failure.
const INITIAL_RESTART_BACKOFF: Duration = Duration::from_millis(200);

/// Longest backoff between consecutive monitor rebuilds.
const MAX_RESTART_BACKOFF: Duration = Duration::from_secs(5);

/// Default number of `submitBatch` transactions kept in flight.
pub const DEFAULT_MAX_IN_FLIGHT_SETTLEMENT_BATCHES: NonZeroUsize = match NonZeroUsize::new(8) {
    Some(limit) => limit,
    None => panic!("default in-flight settlement batch limit must be non-zero"),
};

/// Configuration for the [`ZoneMonitor`].
#[derive(Debug, Clone)]
pub struct ZoneMonitorConfig {
    /// Zone chainspec containing the inherited Tempo hardfork schedule.
    pub chain_spec: Arc<zone_chainspec::ZoneChainSpec>,
    /// ZoneOutbox contract address on Zone L2.
    pub outbox_address: Address,
    /// ZoneInbox contract address on Zone L2.
    pub inbox_address: Address,
    /// Interval for sampling the persisted head and reconciling missed batch notifications.
    pub poll_interval: Duration,
    /// ZonePortal contract address on Tempo L1.
    pub portal_address: Address,
    /// EIP-2935 history and safety-margin limits used by the batch submitter.
    pub batch_anchor_config: BatchAnchorConfig,
    /// Settlement preparation for a P2P leader generation.
    pub settlements: Option<SettlementManager>,
    /// Nonces of the sequencer's L1 account, shared with every task that sends from it.
    pub nonces: NonceLane,
    /// Maximum number of `submitBatch` transactions sent and waiting for receipts. `1` submits
    /// each batch only after the previous one is confirmed.
    pub max_in_flight_batches: NonZeroUsize,
}

/// Withdrawal state shared between the zone monitor and withdrawal processor.
#[derive(Clone)]
pub struct ZoneMonitorSharedState {
    withdrawal_store: SharedWithdrawalStore,
    withdrawal_notify: Arc<Notify>,
    repair_notify: Arc<Notify>,
}

impl ZoneMonitorSharedState {
    /// Create the shared withdrawal state used by the zone monitor.
    pub fn new(
        withdrawal_store: SharedWithdrawalStore,
        withdrawal_notify: Arc<Notify>,
        repair_notify: Arc<Notify>,
    ) -> Self {
        Self {
            withdrawal_store,
            withdrawal_notify,
            repair_notify,
        }
    }
}

/// Monitors the Zone L2 chain for new finalized batch boundaries and submits
/// them to the ZonePortal on L1.
///
/// Prepared batches are submitted in order, with up to
/// [`ZoneMonitorConfig::max_in_flight_batches`] transactions awaiting receipts. A submission
/// failure that the in-order retry cannot resolve rebuilds the monitor and its preparation
/// pipeline from the portal-confirmed checkpoint.
///
/// At startup, a non-zero portal anchor must resolve to a canonical local block. Startup fails
/// closed if that anchor is unavailable or inconsistent instead of silently replaying from genesis.
pub struct ZoneMonitor<P: ZoneSequencerProvider> {
    config: ZoneMonitorConfig,
    /// Metrics for zone observation and L1 batch submission.
    metrics: crate::metrics::ZoneMonitorMetrics,
    /// Native provider for canonical Tempo blocks, transactions, and receipts.
    provider: P,
    /// Shared store for withdrawal data, written here and consumed by the
    /// [`WithdrawalProcessor`](crate::withdrawals::WithdrawalProcessor) on **Tempo L1**.
    withdrawal_store: SharedWithdrawalStore,
    /// Batch submitter for posting batches to the ZonePortal on **Tempo L1**.
    batch_submitter: Arc<BatchSubmitter>,
    /// Notifier for the withdrawal processor — signalled after each successful
    /// batch submission so it can process newly enqueued withdrawal slots.
    withdrawal_notify: Arc<Notify>,
    /// Notifier from the withdrawal processor when the current portal head slot
    /// is missing or stale and its bounded recovery page must be refilled.
    repair_notify: Arc<Notify>,
    /// Commitments used to seed the preparation task.
    preparation_cursor: BatchCursor,
    /// Zone height confirmed by submission and sampled by the head observer.
    submitted_zone_block: Arc<AtomicU64>,
    /// Backpressured SPF and Nitro attestation worker required before configured settlement.
    settlement_prover: Option<SettlementProver>,
}

/// Commitments at the tail of the prepared batch chain.
#[derive(Debug, Clone, Copy)]
struct BatchCursor {
    zone_height: u64,
    block_hash: B256,
    processed_deposit_hash: B256,
    processed_deposit_number: u64,
    processed_token_count: u64,
}

impl BatchCursor {
    fn advance(&mut self, batch: &BatchData) {
        self.zone_height = batch.zone_height;
        self.block_hash = batch.next_block_hash;
        self.processed_deposit_hash = batch.next_processed_deposit_hash;
        self.processed_deposit_number = batch.next_deposit_number;
        self.processed_token_count = batch.next_processed_token_count;
    }
}

/// A batch whose anchor, proof, and settlement certificate are ready for L1 submission.
#[derive(Debug)]
struct ReadyBatch {
    prepared: PreparedBatch,
    proof: Option<SettlementProof>,
    verifier_mode: VerifierMode,
    certificate: Option<SettlementCertificate>,
    withdrawals: Vec<abi::Withdrawal>,
}

/// How [`ZoneMonitor::submit_ready_batch`] ended without an error.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[must_use]
enum InOrderSubmission {
    /// The batch landed on L1 and was recorded.
    Recorded,
    /// Shutdown fired before the batch was sent; it was not recorded.
    Stopped,
}

/// Outcome of one pipelined `submitBatch` transaction: the batch, when it was sent, and its
/// receipt's result.
type SubmissionOutcome = (
    ReadyBatch,
    std::time::Instant,
    std::result::Result<BatchSubmitted, BatchSubmitError>,
);

/// Batches whose `submitBatch` transactions are sent and wait for receipts, oldest first.
///
/// Every batch extends the one before it, and their nonces were leased in the same order, so
/// L1 includes them in this order too.
#[derive(Default)]
struct InFlightBatches {
    /// Pending receipts, yielded in submission order.
    receipts: FuturesOrdered<BoxFuture<'static, SubmissionOutcome>>,
    /// Block transitions of the pending batches.
    transitions: PendingTransitions,
}

impl InFlightBatches {
    fn len(&self) -> usize {
        self.transitions.len()
    }

    fn is_empty(&self) -> bool {
        self.transitions.is_empty()
    }

    /// Block transitions of the pending batches, which unlike the receipts can be shared across
    /// an `.await` in a `Send` future.
    const fn pending(&self) -> &PendingTransitions {
        &self.transitions
    }

    fn push(&mut self, batch: &BatchData, receipt: BoxFuture<'static, SubmissionOutcome>) {
        self.transitions
            .0
            .push_back((batch.prev_block_hash, batch.next_block_hash));
        self.receipts.push_back(receipt);
    }

    /// Waits for the oldest pending receipt. Returns `None` when nothing is pending.
    async fn next(&mut self) -> Option<SubmissionOutcome> {
        let outcome = self.receipts.next().await?;
        self.transitions.0.pop_front();
        Some(outcome)
    }
}

/// `(prev_block_hash, next_block_hash)` of each pending batch, oldest first.
#[derive(Debug, Default)]
struct PendingTransitions(VecDeque<(B256, B256)>);

impl PendingTransitions {
    fn len(&self) -> usize {
        self.0.len()
    }

    fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// The zone block hash the newest pending batch moves the portal to.
    fn tail_block_hash(&self) -> Option<B256> {
        self.0.back().map(|(_, next)| *next)
    }

    /// Whether the portal may still be at `portal_hash` before the pending batches land.
    fn awaits_portal_at(&self, portal_hash: B256) -> bool {
        self.0.iter().any(|(prev, _)| *prev == portal_hash)
    }
}

/// Exponential delay between consecutive monitor rebuilds.
#[derive(Debug)]
struct RestartBackoff {
    next: Duration,
}

impl RestartBackoff {
    const fn new() -> Self {
        Self {
            next: INITIAL_RESTART_BACKOFF,
        }
    }

    /// Returns the delay before the next rebuild and doubles the following one, up to
    /// [`MAX_RESTART_BACKOFF`].
    fn next_delay(&mut self) -> Duration {
        let delay = self.next;
        self.next = (delay * 2).min(MAX_RESTART_BACKOFF);
        delay
    }

    /// Starts over at [`INITIAL_RESTART_BACKOFF`] after a monitor ran at least as long as the
    /// longest backoff, so an isolated failure after a healthy run is rebuilt quickly.
    fn reset_after_run(&mut self, ran_for: Duration) {
        if ran_for >= MAX_RESTART_BACKOFF {
            self.next = INITIAL_RESTART_BACKOFF;
        }
    }
}

/// Discovers persisted batch boundaries and prepares the next submission independently of L1.
struct BatchPreparer<P: ZoneSequencerProvider> {
    config: ZoneMonitorConfig,
    metrics: crate::metrics::ZoneMonitorMetrics,
    provider: P,
    batch_submitter: Arc<BatchSubmitter>,
    cursor: BatchCursor,
    latest_scanned_zone_block: u64,
    settlement_prover: Option<SettlementProver>,
}

impl<P> BatchPreparer<P>
where
    P: ZoneSequencerProvider + PersistedBlockSubscriptions,
{
    async fn run(mut self, ready_tx: mpsc::Sender<ReadyBatch>) -> Result<()> {
        // Subscribe before reading the head so a block persisted during startup cannot be missed.
        let mut persisted = self.provider.persisted_block_stream();
        let mut fallback = tokio::time::interval(self.config.poll_interval);

        loop {
            self.process_available_blocks(&ready_tx).await?;

            tokio::select! {
                _ = fallback.tick() => {}
                notification = persisted.next() => {
                    let Some(_tip) = notification else {
                        return Err(eyre::eyre!("persisted zone block notification stream closed"));
                    };
                }
            }
        }
    }
}

impl<P: ZoneSequencerProvider> ZoneMonitor<P> {
    /// Create a new zone monitor with integrated batch submission.
    ///
    /// Uses the node's native provider for Zone data and creates a [`BatchSubmitter`] backed by
    /// the shared `l1_provider` for posting batches to the ZonePortal on L1.
    pub async fn new(
        config: ZoneMonitorConfig,
        provider: P,
        l1_provider: DynProvider<TempoNetwork>,
        signer: PrivateKeySigner,
        withdrawal_store: SharedWithdrawalStore,
        withdrawal_notify: Arc<Notify>,
        repair_notify: Arc<Notify>,
    ) -> Result<Self> {
        Self::new_with_provider(
            config,
            provider,
            l1_provider,
            Some(signer),
            withdrawal_store,
            withdrawal_notify,
            repair_notify,
            None,
        )
        .await
    }

    #[expect(clippy::too_many_arguments)]
    async fn new_with_provider(
        config: ZoneMonitorConfig,
        provider: P,
        l1_provider: DynProvider<TempoNetwork>,
        signer: Option<PrivateKeySigner>,
        withdrawal_store: SharedWithdrawalStore,
        withdrawal_notify: Arc<Notify>,
        repair_notify: Arc<Notify>,
        settlement_prover: Option<SettlementProver>,
    ) -> Result<Self> {
        let metrics = crate::metrics::ZoneMonitorMetrics::default();
        let batch_submitter = Arc::new(
            BatchSubmitter::with_optional_signer_and_anchor_config(
                config.portal_address,
                l1_provider,
                config.chain_spec.clone(),
                signer,
                config.batch_anchor_config,
            )
            .with_nonce_lane(config.nonces.clone()),
        );
        let portal_anchor = resolve_portal_zone_anchor(
            &provider,
            config.portal_address,
            batch_submitter.l1_provider(),
        )
        .await
        .wrap_err("failed to resolve portal-confirmed zone block during zone monitor startup")?;
        let prev_zone_block_hash = portal_anchor.block_hash;
        let last_submitted_zone_block = portal_anchor.block_number;
        let previous_snapshot = Self::snapshot_at_or_genesis(
            &provider,
            config.inbox_address,
            last_submitted_zone_block,
        )?;
        let prev_processed_deposit_hash = previous_snapshot.processed_deposit_hash;
        let prev_processed_deposit_number = previous_snapshot.processed_deposit_number;
        let prev_processed_token_count = previous_snapshot.processed_token_count;

        info!(
            last_submitted_zone_block,
            %prev_zone_block_hash,
            %prev_processed_deposit_hash,
            prev_processed_deposit_number,
            prev_processed_token_count,
            "Initialized from portal state"
        );

        metrics
            .latest_zone_block_submitted_to_l1
            .set(last_submitted_zone_block as f64);

        let submitted_zone_block = Arc::new(AtomicU64::new(last_submitted_zone_block));
        let preparation_cursor = BatchCursor {
            zone_height: last_submitted_zone_block,
            block_hash: prev_zone_block_hash,
            processed_deposit_hash: prev_processed_deposit_hash,
            processed_deposit_number: prev_processed_deposit_number,
            processed_token_count: prev_processed_token_count,
        };
        let monitor = Self {
            config,
            metrics,
            provider,
            withdrawal_store,
            batch_submitter,
            withdrawal_notify,
            repair_notify,
            preparation_cursor,
            submitted_zone_block,
            settlement_prover,
        };

        // Restore pending withdrawal data from zone L2 events so the
        // withdrawal processor can pick up where it left off.
        monitor
            .restore_pending_withdrawals_from_chain()
            .await
            .wrap_err("failed to restore pending withdrawals during zone monitor startup")?;

        Ok(monitor)
    }

    /// Run the monitor loop. This method never returns under normal operation.
    ///
    /// Reconciles the persisted head at startup and after every persisted-block notification.
    #[instrument(skip_all, fields(
        outbox = %self.config.outbox_address,
        inbox = %self.config.inbox_address,
    ))]
    /// Returns `Ok(())` only when `shutdown` fires; the token is observed at the poll
    /// boundary so an in-flight batch submission resolves before teardown. The in-order
    /// fallback in `submit_in_order` also observes it, because it can submit up to
    /// `max_in_flight_batches + 1` batches one receipt at a time.
    pub async fn run(mut self, shutdown: &sync::CancellationToken) -> Result<()>
    where
        P: PersistedBlockSubscriptions,
    {
        info!("Native zone monitor started");

        let preparation = self.batch_preparer();
        let (ready_tx, mut ready_rx) = mpsc::channel(1);
        let mut preparation_task = AbortOnDropHandle::new(tokio::spawn(preparation.run(ready_tx)));

        // Poll the head even while proving, queue backpressure, or L1 submission is pending.
        let observation = observe_zone_head(
            self.provider.clone(),
            self.metrics.clone(),
            self.submitted_zone_block.clone(),
            self.config.poll_interval,
        );
        let submission = async {
            let max_in_flight = self.config.max_in_flight_batches.get();
            let mut in_flight = InFlightBatches::default();
            loop {
                tokio::select! {
                    biased;
                    () = shutdown.cancelled() => {
                        info!(pending = in_flight.len(), "Zone monitor observed shutdown");
                        // Let sent transactions resolve so their batches are recorded.
                        self.drain_in_flight(&mut in_flight, Vec::new()).await?;
                        return Ok(());
                    }
                    joined = &mut preparation_task => {
                        return self.stop_after_preparation(joined, &mut in_flight).await;
                    }
                    _ = self.repair_notify.notified() => {
                        self.refill_withdrawal_cache().await;
                    }
                    Some(outcome) = in_flight.next(), if !in_flight.is_empty() => {
                        self.settle_in_flight(outcome, &mut in_flight, shutdown).await?;
                    }
                    ready = ready_rx.recv(), if in_flight.len() < max_in_flight => {
                        let Some(ready) = ready else {
                            return Err(eyre::eyre!("batch preparation channel closed"));
                        };
                        self.dispatch_ready_batch(ready, &mut in_flight, shutdown).await?;
                    }
                }
            }
        };
        tokio::select! {
            biased;
            () = observation => Ok(()),
            result = submission => result,
        }
    }

    fn batch_preparer(&self) -> BatchPreparer<P> {
        BatchPreparer {
            config: self.config.clone(),
            metrics: self.metrics.clone(),
            provider: self.provider.clone(),
            batch_submitter: self.batch_submitter.clone(),
            cursor: self.preparation_cursor,
            latest_scanned_zone_block: self.preparation_cursor.zone_height,
            settlement_prover: self.settlement_prover.clone(),
        }
    }
}

impl<P: ZoneSequencerProvider> BatchPreparer<P> {
    async fn process_available_blocks(
        &mut self,
        ready_tx: &mpsc::Sender<ReadyBatch>,
    ) -> Result<()> {
        // Batches may only cover blocks that survive a crash: a settled block this node later
        // rebuilds with another hash would leave L1 on a chain no replica holds.
        let latest_zone_block =
            crate::DurableBlockReader::last_durable_block_num_hash(&self.provider)
                .map_err(|error| eyre::eyre!(error))?
                .number;
        let scan_from = self.latest_scanned_zone_block.saturating_add(1);
        if latest_zone_block < scan_from {
            return Ok(());
        }

        self.process_block_range(scan_from, latest_zone_block, ready_tx)
            .await?;
        self.latest_scanned_zone_block = latest_zone_block;
        Ok(())
    }
}

impl<P: ZoneSequencerProvider> ZoneMonitor<P> {
    /// Rebuild the in-memory withdrawal store from authoritative chain state.
    ///
    /// The L1 portal only stores queue hashes, so the monitor reconstructs one head page from
    /// L1 + zone-L2 events. Existing valid tail payloads are retained within the cache bound.
    async fn restore_pending_withdrawals_from_chain(&self) -> Result<()> {
        let pending = self.fetch_pending_withdrawals_from_chain().await?;
        self.replace_pending_withdrawals(pending);
        Ok(())
    }

    async fn fetch_pending_withdrawals_from_chain(&self) -> Result<WithdrawalPage> {
        match self
            .batch_submitter
            .fetch_pending_withdrawals(&self.provider, self.config.outbox_address)
            .await
        {
            Ok(pending) => Ok(pending),
            Err(err) => {
                self.metrics
                    .withdrawal_store_restore_failure_total
                    .increment(1);
                Err(err)
            }
        }
    }

    fn replace_pending_withdrawals(&self, pending: WithdrawalPage) {
        let restored_withdrawals = pending.batches.values().map(Vec::len).sum::<usize>();
        let page_head = pending.head;
        let tail = pending.tail;

        let mut store = self.withdrawal_store.lock();
        let previous_slots = store.batch_count();
        let evicted_tail_slots = store.replace_page(pending);
        let reconciled_slots = store.batch_count();
        drop(store);

        if reconciled_slots > 0 {
            info!(
                page_head,
                tail,
                previous_slots,
                reconciled_slots,
                restored_withdrawals,
                evicted_tail_slots,
                "Restored pending withdrawals from chain"
            );
            self.withdrawal_notify.notify_one();
        } else if previous_slots > 0 {
            info!(
                page_head,
                tail,
                previous_slots,
                "Cleared stale withdrawal cache after observing an empty portal queue"
            );
        }
    }

    /// Refill the bounded withdrawal cache after the processor reports a missing head slot.
    async fn refill_withdrawal_cache(&self) {
        self.metrics.withdrawal_store_refill_total.increment(1);
        if let Err(error) = self.restore_pending_withdrawals_from_chain().await {
            error!(%error, "Failed to refill the portal withdrawal head page");
        }
    }
}

impl<P: ZoneSequencerProvider> BatchPreparer<P> {
    /// Process finalized batch boundaries in `[from, to]`.
    ///
    /// The builder records each batch boundary with one `BatchFinalized` event.
    /// The monitor must walk those boundaries one at a time so the L2 outbox
    /// index and L1 portal index advance in lockstep.
    #[instrument(skip(self, ready_tx), fields(from, to))]
    async fn process_block_range(
        &mut self,
        from: u64,
        to: u64,
        ready_tx: &mpsc::Sender<ReadyBatch>,
    ) -> Result<bool> {
        let block_count = to - from + 1;
        info!(from, to, block_count, "Processing zone block range");

        let boundaries =
            fetch_finalized_batch_boundaries(&self.provider, self.config.outbox_address, from, to)
                .await?;
        if boundaries.is_empty() {
            info!(from, to, "No finalized batch boundaries ready to submit");
            return Ok(false);
        }

        info!(
            boundary_count = boundaries.len(),
            from,
            to,
            first_boundary = boundaries[0].block_number,
            last_boundary = boundaries[boundaries.len() - 1].block_number,
            "Preparing finalized Zone batches"
        );

        for (idx, boundary) in boundaries.into_iter().enumerate() {
            let boundary_block = boundary.block_number;
            if boundary_block <= self.cursor.zone_height {
                continue;
            }
            let range_start = self.cursor.zone_height + 1;
            info!(
                batch = idx + 1,
                zone_from = range_start,
                zone_to = boundary_block,
                "Preparing finalized zone batch"
            );

            // Reserve queue capacity before doing expensive work. This bounds speculative work to
            // one ready batch beyond the batch currently being submitted.
            let permit = ready_tx
                .reserve()
                .await
                .map_err(|_| eyre::eyre!("batch submission worker stopped"))?;
            let ready = self.process_finalized_batch(boundary).await?;
            self.cursor.advance(&ready.prepared.batch);
            permit.send(ready);
        }

        Ok(true)
    }

    /// Process one boundary-aligned finalized batch.
    async fn process_finalized_batch(
        &self,
        boundary: FinalizedBatchLog,
    ) -> std::result::Result<ReadyBatch, BatchSubmitError> {
        let from = self.cursor.zone_height.saturating_add(1);
        let to = boundary.block_number;
        let finalized_batch =
            fetch_finalized_batch(&self.provider, self.config.outbox_address, &boundary).await?;
        let end_state = read_zone_block_snapshot(&self.provider, self.config.inbox_address, to)?;

        if !finalized_batch.withdrawals.is_empty() {
            info!(
                from,
                to,
                count = finalized_batch.withdrawals.len(),
                withdrawal_queue_hash = %finalized_batch.finalized_hash,
                withdrawal_batch_index = finalized_batch.finalized_index,
                "Collected finalized withdrawals from zone"
            );
        }

        let batch = BatchData {
            zone_height: to,
            tempo_block_number: end_state.tempo_block_number,
            prev_block_hash: self.cursor.block_hash,
            next_block_hash: end_state.block_hash,
            prev_processed_deposit_hash: self.cursor.processed_deposit_hash,
            next_processed_deposit_hash: end_state.processed_deposit_hash,
            prev_deposit_number: self.cursor.processed_deposit_number,
            next_deposit_number: end_state.processed_deposit_number,
            prev_processed_token_count: self.cursor.processed_token_count,
            next_processed_token_count: end_state.processed_token_count,
            withdrawal_queue_hash: finalized_batch.finalized_hash,
            withdrawal_batch_index: finalized_batch.finalized_index,
        };

        loop {
            let prepared = self.batch_submitter.prepare_batch(batch.clone()).await?;
            match self
                .prepare_artifacts(from, prepared, finalized_batch.withdrawals.clone())
                .await
            {
                Err(BatchSubmitError::PreparedAnchorInvalid(error)) => {
                    warn!(
                        zone_from = from,
                        zone_to = to,
                        %error,
                        "Prepared batch anchor expired or changed; rebuilding preparation"
                    );
                }
                Err(BatchSubmitError::ProverHardforkChanged { proved, current }) => {
                    self.metrics.prover_hardfork_rebuild_total.increment(1);
                    warn!(
                        %proved,
                        %current,
                        zone_from = from,
                        zone_to = to,
                        "L1 prover policy changed; rebuilding preparation"
                    );
                }
                result => return result,
            }
        }
    }

    /// Prepare the proof and certificate selected by the live L1 verifier policy.
    async fn prepare_artifacts(
        &self,
        from: u64,
        prepared: PreparedBatch,
        withdrawals: Vec<abi::Withdrawal>,
    ) -> std::result::Result<ReadyBatch, BatchSubmitError> {
        let to = prepared.batch.zone_height;
        let nitro_attempt = async {
            let Some(prover) = &self.settlement_prover else {
                return Ok::<_, BatchSubmitError>(ControlFlow::Break(None));
            };
            let proof = prover.prove(from, to, prepared.clone());
            tokio::pin!(proof);

            let certificate = self.prepare_certificate(&prepared, VerifierMode::NitroV1);
            tokio::pin!(certificate);

            // Poll both concurrently. `NoProof` fallback decision doesn't wait for `Nitro` quorum.
            let (proof, certificate) = tokio::select! {
                result = &mut proof => match result {
                    Err(cause) => return Ok(ControlFlow::Break(Some(cause))),
                    Ok(proof) => (proof, certificate.await?),
                },
                result = &mut certificate => {
                    let certificate = result?;
                    match proof.await {
                        Err(cause) => return Ok(ControlFlow::Break(Some(cause))),
                        Ok(proof) => (proof, certificate),
                    }
                }
            };

            Ok::<_, BatchSubmitError>(ControlFlow::Continue((proof, certificate)))
        };

        let (verifier_mode, proof, certificate) = match nitro_attempt.await? {
            ControlFlow::Continue((proof, certificate)) => {
                (VerifierMode::NitroV1, Some(proof), certificate)
            }
            ControlFlow::Break(cause) => {
                if let Some(cause) = cause {
                    // Only a prover hardfork change skips the fallback (requires re-proving).
                    if matches!(
                        cause.downcast_ref::<BatchSubmitError>(),
                        Some(BatchSubmitError::ProverHardforkChanged { .. })
                    ) {
                        return Err(cause.downcast().expect("checked above"));
                    }
                    warn!(error = ?cause, "Settling batch with the `NoProof` verifier fallback");
                    self.metrics.batch_no_proof_fallback_total.increment(1);
                }
                // Dropping the Nitro attempt releases its signature route before the fallback.
                let certificate = self
                    .prepare_certificate(&prepared, VerifierMode::NoProof)
                    .await?;
                (VerifierMode::NoProof, None, certificate)
            }
        };

        Ok(ReadyBatch {
            prepared,
            proof,
            verifier_mode,
            certificate,
            withdrawals,
        })
    }

    async fn prepare_certificate(
        &self,
        prepared: &PreparedBatch,
        verifier_mode: VerifierMode,
    ) -> Result<Option<SettlementCertificate>, BatchSubmitError> {
        match &self.config.settlements {
            Some(settlements) => settlements.prepare(prepared, verifier_mode).await.map(Some),
            None => Ok(None),
        }
    }
}

impl<P: ZoneSequencerProvider> ZoneMonitor<P> {
    /// Send a prepared batch without waiting for the receipts of the batches before it.
    ///
    /// Before sending, the portal must be at this batch's predecessor or at the predecessor of a
    /// pending batch, and this batch must extend the newest pending one. The nonce is leased here,
    /// in batch order, so L1 includes the transactions in that order. If any check fails, every
    /// pending batch is drained and the rest is submitted one at a time by
    /// [`Self::submit_ready_batch`], which retries and decides whether to rebuild the pipeline.
    async fn dispatch_ready_batch(
        &mut self,
        ready: ReadyBatch,
        in_flight: &mut InFlightBatches,
        shutdown: &sync::CancellationToken,
    ) -> Result<()> {
        match self
            .build_pipelined_submission(&ready, in_flight.pending())
            .await
        {
            Ok((submission, lease)) => {
                let submitter = self.batch_submitter.clone();
                let batch = ready.prepared.batch.clone();
                let started = std::time::Instant::now();
                in_flight.push(
                    &batch,
                    async move {
                        let result = submitter.send_submission(submission, lease).await;
                        (ready, started, result)
                    }
                    .boxed(),
                );
                Ok(())
            }
            Err(error) => {
                warn!(
                    zone_block = ready.prepared.batch.zone_height,
                    pending = in_flight.len(),
                    %error,
                    "Cannot pipeline batch submission; submitting in order"
                );
                let mut batches = self.drain_in_flight(in_flight, Vec::new()).await?;
                batches.push(ready);
                self.submit_in_order(batches, shutdown).await
            }
        }
    }

    /// Check a batch against the portal and the pending batches, build its `submitBatch` call,
    /// and lease its nonce.
    async fn build_pipelined_submission(
        &self,
        ready: &ReadyBatch,
        pending: &PendingTransitions,
    ) -> Result<(BatchSubmission, NonceLease)> {
        let batch = &ready.prepared.batch;
        if let Some(tail) = pending.tail_block_hash() {
            eyre::ensure!(
                tail == batch.prev_block_hash,
                "zone batch {} starts at {}, not at the newest pending batch's end {tail}",
                batch.zone_height,
                batch.prev_block_hash,
            );
        }
        let portal_hash = self.batch_submitter.read_portal_block_hash().await?;
        eyre::ensure!(
            portal_hash == batch.prev_block_hash || pending.awaits_portal_at(portal_hash),
            "portal block hash {portal_hash} is neither the predecessor {} of zone batch {} nor \
             that of a pending batch",
            batch.prev_block_hash,
            batch.zone_height,
        );
        let ahead = pending.len() as u64;
        let submission = self
            .batch_submitter
            .build_submission(
                &ready.prepared,
                ready.proof.as_ref(),
                ready.certificate.as_ref(),
                ready.verifier_mode,
                ahead,
            )
            .await?;
        // `lease` waits until no lease is out, so it would wait forever on the leases held by
        // pending batches, which only this loop polls.
        let lease = if pending.is_empty() {
            self.config
                .nonces
                .lease(self.batch_submitter.l1_provider())
                .await?
        } else {
            self.config
                .nonces
                .try_lease()
                .ok_or_eyre("L1 nonce must be read again while batches are pending")?
        };
        Ok((submission, lease))
    }

    /// Record a confirmed pipelined batch, or drain the pipeline after a failed one and submit
    /// the failed batch and every later one in order.
    async fn settle_in_flight(
        &mut self,
        (ready, started, result): SubmissionOutcome,
        in_flight: &mut InFlightBatches,
        shutdown: &sync::CancellationToken,
    ) -> Result<()> {
        match result {
            Ok(event) => self.record_submitted_batch(ready, started, &event),
            Err(error) => {
                warn!(
                    zone_block = ready.prepared.batch.zone_height,
                    pending = in_flight.len(),
                    %error,
                    "Pipelined batch submission failed; submitting in order"
                );
                let batches = self.drain_in_flight(in_flight, vec![ready]).await?;
                self.submit_in_order(batches, shutdown).await
            }
        }
    }

    /// Drain the pipeline after the batch preparation task stopped, then return its result.
    ///
    /// Pending sends only make progress while [`InFlightBatches`] is polled, so returning without
    /// draining would drop a dispatched batch, possibly before its transaction was broadcast.
    /// This takes the task's join result, so every way it stops, including a panic, drains first.
    /// Draining records every confirmed batch; the rest are prepared again after the restart. A
    /// drain error is logged so it does not mask why preparation stopped.
    async fn stop_after_preparation(
        &mut self,
        joined: std::result::Result<Result<()>, tokio::task::JoinError>,
        in_flight: &mut InFlightBatches,
    ) -> Result<()> {
        let prepared = joined
            .wrap_err("batch preparation task panicked")
            .and_then(|prepared| prepared);
        if !in_flight.is_empty() {
            info!(
                pending = in_flight.len(),
                "Batch preparation stopped; waiting for pending submissions"
            );
        }
        match self.drain_in_flight(in_flight, Vec::new()).await {
            Ok(unrecorded) if !unrecorded.is_empty() => warn!(
                unrecorded = unrecorded.len(),
                "Pending batches not recorded after batch preparation stopped"
            ),
            Ok(_) => {}
            Err(error) => warn!(
                %error,
                "Failed to record pending batches after batch preparation stopped"
            ),
        }
        prepared
    }

    /// Wait for every pending receipt, which each time out after 30 seconds.
    ///
    /// `unconfirmed` holds batches older than every pending one that are already known not to be
    /// recorded, such as a failed batch the caller popped, oldest first. Records confirmed batches
    /// up to the first failure, counting `unconfirmed`, and returns the failed batch and every
    /// later one, oldest first. A later batch is returned even if it was confirmed, because it
    /// cannot be recorded before its predecessor; [`Self::submit_ready_batch`] then finds the
    /// portal moved and rebuilds the pipeline.
    async fn drain_in_flight(
        &mut self,
        in_flight: &mut InFlightBatches,
        mut unconfirmed: Vec<ReadyBatch>,
    ) -> Result<Vec<ReadyBatch>> {
        while let Some((ready, started, result)) = in_flight.next().await {
            match result {
                Ok(event) if unconfirmed.is_empty() => {
                    self.record_submitted_batch(ready, started, &event)?;
                }
                Ok(_) => unconfirmed.push(ready),
                Err(error) => {
                    warn!(
                        zone_block = ready.prepared.batch.zone_height,
                        %error,
                        "Pending batch submission failed"
                    );
                    unconfirmed.push(ready);
                }
            }
        }
        Ok(unconfirmed)
    }

    /// Submit batches one at a time, each after the portal reached its predecessor.
    ///
    /// Stops with `Ok(())` once `shutdown` fires, before a batch or during its portal reads and
    /// retry backoff, so a stopping generation does not wait for up to
    /// `max_in_flight_batches + 1` serial receipts. A `submitBatch` that was sent still waits
    /// for its receipt (see [`Self::submit_ready_batch`]). Callers drain the pipeline first, so
    /// nothing is in flight when this returns and the shutdown branch of [`Self::run`] returns
    /// next. Batches left unrecorded are prepared again from the portal by the next run.
    async fn submit_in_order(
        &mut self,
        batches: Vec<ReadyBatch>,
        shutdown: &sync::CancellationToken,
    ) -> Result<()> {
        let total = batches.len();
        for (submitted, ready) in batches.into_iter().enumerate() {
            let zone_block = ready.prepared.batch.zone_height;
            let stopped = shutdown.is_cancelled()
                || self.submit_ready_batch(ready, shutdown).await? == InOrderSubmission::Stopped;
            if stopped {
                info!(
                    zone_block,
                    unrecorded = total - submitted,
                    "Zone monitor observed shutdown during in-order batch submission"
                );
                return Ok(());
            }
        }
        Ok(())
    }

    /// Record a batch confirmed on L1 and hand its withdrawals to the withdrawal processor.
    fn record_submitted_batch(
        &mut self,
        ready: ReadyBatch,
        started: std::time::Instant,
        event: &BatchSubmitted,
    ) -> Result<()> {
        let ReadyBatch {
            prepared,
            verifier_mode,
            withdrawals,
            ..
        } = ready;
        let batch_data = &prepared.batch;
        let last_zone_block = batch_data.zone_height;
        let portal_index =
            if event.withdrawalQueueIndex == NO_QUEUE_INDEX {
                None
            } else {
                Some(event.withdrawalQueueIndex.try_into().map_err(|_| {
                    eyre::eyre!("withdrawal queue index overflow in BatchSubmitted")
                })?)
            };

        self.metrics
            .batch_submit_latency_seconds
            .record(started.elapsed().as_secs_f64());
        let previous_zone_block = self.submitted_zone_block();
        let blocks_in_batch = last_zone_block - previous_zone_block;
        info!(
            last_zone_block,
            blocks_in_batch,
            zone_from = previous_zone_block + 1,
            zone_to = last_zone_block,
            prev_block_hash = %batch_data.prev_block_hash,
            ?verifier_mode,
            tempo_block_number = batch_data.tempo_block_number,
            withdrawal_batch_index = event.withdrawalBatchIndex,
            withdrawal_queue_index = %event.withdrawalQueueIndex,
            withdrawal_queue_hash = %batch_data.withdrawal_queue_hash,
            "Batch successfully submitted to L1"
        );
        self.metrics.batch_submit_success_total.increment(1);
        self.metrics
            .batch_size_blocks
            .record(blocks_in_batch as f64);
        self.metrics
            .withdrawals_per_batch
            .record(withdrawals.len() as f64);

        self.submitted_zone_block
            .store(last_zone_block, Ordering::Relaxed);
        self.metrics
            .latest_zone_block_submitted_to_l1
            .set(last_zone_block as f64);

        if let Some(portal_index) = portal_index {
            if !withdrawals.is_empty() {
                let count = withdrawals.len();
                let mut store = self.withdrawal_store.lock();
                if !store.add_batch(portal_index, withdrawals) {
                    debug!(
                        portal_index,
                        count, "Withdrawal cache full; dropped reconstructible far-tail payload"
                    );
                }
            }
        } else if !batch_data.withdrawal_queue_hash.is_zero() || !withdrawals.is_empty() {
            warn!(
                withdrawal_queue_hash = %batch_data.withdrawal_queue_hash,
                withdrawal_count = withdrawals.len(),
                "submitBatch emitted NO_QUEUE_INDEX for a batch that locally had withdrawals"
            );
        }

        self.withdrawal_notify.notify_one();
        Ok(())
    }

    /// Submit a prepared batch to the ZonePortal on L1 with exponential backoff retry.
    ///
    /// A portal mismatch or exhausted retries invalidates the pipeline so the monitor can restart
    /// from portal-confirmed state. The verifier mode, proof, and certificate stay fixed across
    /// retries.
    ///
    /// `shutdown` interrupts the portal reads and the retry backoff, never `submit_batch`: once
    /// its transaction is sent, the [`NonceLease`] it holds must last until the receipt or the
    /// 30s timeout. The lane is shared by every L1 sender of this process, and a lease dropped
    /// early makes the next one re-read the `latest` nonce, which does not count the pending
    /// transaction, so another sender could reuse its nonce.
    async fn submit_ready_batch(
        &mut self,
        ready: ReadyBatch,
        shutdown: &sync::CancellationToken,
    ) -> Result<InOrderSubmission> {
        let batch_data = &ready.prepared.batch;
        let last_zone_block = batch_data.zone_height;
        let mut delay = INITIAL_RETRY_DELAY;

        for attempt in 1..=MAX_RETRIES {
            // A prior transaction may have landed even if its receipt timed out. Check the portal
            // before each attempt and rebuild the whole pipeline if its predecessor has changed.
            let Some(portal_read) = shutdown
                .run_until_cancelled(self.batch_submitter.read_portal_block_hash())
                .await
            else {
                return Ok(InOrderSubmission::Stopped);
            };
            let portal_hash = match portal_read {
                Ok(portal_hash) => portal_hash,
                Err(error) => {
                    if attempt < MAX_RETRIES {
                        self.metrics.batch_submit_retry_total.increment(1);
                        warn!(
                            attempt,
                            max_retries = MAX_RETRIES,
                            delay_secs = delay.as_secs(),
                            %error,
                            "Failed reading portal state before batch submission, retrying"
                        );
                        if shutdown
                            .run_until_cancelled(tokio::time::sleep(delay))
                            .await
                            .is_none()
                        {
                            return Ok(InOrderSubmission::Stopped);
                        }
                        delay *= 2;
                        continue;
                    }
                    self.metrics.batch_submit_failure_total.increment(1);
                    error!(
                        %error,
                        last_zone_block,
                        "Failed reading portal state before batch submission after {MAX_RETRIES} retries"
                    );
                    break;
                }
            };
            if portal_hash != batch_data.prev_block_hash {
                eyre::bail!(
                    "portal block hash {portal_hash} no longer matches predecessor {} for zone \
                     batch {last_zone_block}; invalidating prepared batch pipeline",
                    batch_data.prev_block_hash
                );
            }

            let submit_started = std::time::Instant::now();
            match self
                .batch_submitter
                .submit_batch(
                    &ready.prepared,
                    ready.proof.as_ref(),
                    ready.certificate.as_ref(),
                    ready.verifier_mode,
                )
                .await
            {
                Ok(event) => {
                    self.record_submitted_batch(ready, submit_started, &event)?;
                    return Ok(InOrderSubmission::Recorded);
                }
                Err(BatchSubmitError::PortalAdvanced) => {
                    self.metrics
                        .batch_submit_latency_seconds
                        .record(submit_started.elapsed().as_secs_f64());
                    eyre::bail!(
                        "portal advanced while submitting zone batch {last_zone_block}; \
                         invalidating prepared batch pipeline"
                    );
                }
                Err(BatchSubmitError::PreparedAnchorInvalid(error)) => {
                    return Err(error.wrap_err(format!(
                        "prepared anchor invalid while submitting zone batch {last_zone_block}"
                    )));
                }
                Err(error @ BatchSubmitError::ProverHardforkChanged { .. }) => {
                    self.metrics.prover_hardfork_rebuild_total.increment(1);
                    return Err(error.into());
                }
                Err(BatchSubmitError::Other(error)) => {
                    self.metrics
                        .batch_submit_latency_seconds
                        .record(submit_started.elapsed().as_secs_f64());

                    // A failed submission may mean L1 crossed a prover-policy hardfork while this
                    // batch was being prepared. Rebuild it with the current verifier in that case.
                    if let Some(proved) = ready.proof.as_ref().map(|proof| proof.hardfork) {
                        match active_l1_hardfork(
                            self.batch_submitter.l1_provider(),
                            self.config.chain_spec.as_ref(),
                        )
                        .await
                        {
                            Ok(current) if current != proved => {
                                self.metrics.prover_hardfork_rebuild_total.increment(1);
                                return Err(BatchSubmitError::ProverHardforkChanged {
                                    proved,
                                    current,
                                }
                                .into());
                            }
                            Err(error) => {
                                warn!(%error, "Failed checking L1 hardfork after batch submission error");
                            }
                            Ok(_) => {}
                        }
                    }

                    if attempt < MAX_RETRIES {
                        self.metrics.batch_submit_retry_total.increment(1);
                        warn!(
                            attempt,
                            max_retries = MAX_RETRIES,
                            delay_secs = delay.as_secs(),
                            %error,
                            "Batch submission failed, retrying"
                        );
                        if shutdown
                            .run_until_cancelled(tokio::time::sleep(delay))
                            .await
                            .is_none()
                        {
                            return Ok(InOrderSubmission::Stopped);
                        }
                        delay *= 2;
                    } else {
                        self.metrics.batch_submit_failure_total.increment(1);
                        error!(
                            %error,
                            last_zone_block,
                            tempo_block_number = batch_data.tempo_block_number,
                            prev_block_hash = %batch_data.prev_block_hash,
                            next_block_hash = %batch_data.next_block_hash,
                            "Batch submission failed after {MAX_RETRIES} retries"
                        );
                    }
                }
            }
        }

        Err(eyre::eyre!(
            "batch submission failed after {MAX_RETRIES} retries for zone block {last_zone_block}"
        ))
    }

    fn snapshot_at_or_genesis(
        provider: &P,
        inbox_address: Address,
        zone_block_number: u64,
    ) -> Result<ZoneBlockSnapshot> {
        if zone_block_number == 0 {
            return Ok(ZoneBlockSnapshot {
                tempo_block_number: 0,
                processed_deposit_hash: B256::ZERO,
                processed_deposit_number: 0,
                processed_token_count: 0,
                block_hash: B256::ZERO,
            });
        }
        read_zone_block_snapshot(provider, inbox_address, zone_block_number)
    }

    fn submitted_zone_block(&self) -> u64 {
        self.submitted_zone_block.load(Ordering::Relaxed)
    }
}

/// Sample persisted head and settlement lag without advancing the batch preparation cursor.
async fn observe_zone_head<P: ZoneSequencerProvider>(
    provider: P,
    metrics: crate::metrics::ZoneMonitorMetrics,
    submitted_zone_block: Arc<AtomicU64>,
    poll_interval: Duration,
) {
    let mut interval = tokio::time::interval(poll_interval);
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        interval.tick().await;
        let head = match provider.last_block_number() {
            Ok(head) => head,
            Err(error) => {
                // A metrics read failure must not cancel an in-flight submission.
                error!(%error, "Failed to read persisted zone head for submission metrics");
                continue;
            }
        };
        metrics.latest_zone_block_observed.set(head as f64);
        metrics
            .zone_to_l1_submission_lag_blocks
            .set(head.saturating_sub(submitted_zone_block.load(Ordering::Relaxed)) as f64);
    }
}

/// Spawn the zone monitor as a background task.
///
/// The monitor consumes persisted Zone block notifications and submits finalized batch
/// boundaries to the ZonePortal on Tempo L1. Local state only advances on successful submission.
///
/// The `l1_provider` must already include the sequencer wallet for signing L1 transactions.
pub(crate) fn spawn_zone_monitor<P>(
    config: ZoneMonitorConfig,
    zone_provider: P,
    l1_provider: DynProvider<TempoNetwork>,
    signer: PrivateKeySigner,
    shared_state: ZoneMonitorSharedState,
    settlement_prover: Option<SettlementProver>,
    shutdown: sync::CancellationToken,
) -> tokio::task::JoinHandle<()>
where
    P: ZoneSequencerProvider + PersistedBlockSubscriptions,
{
    let ZoneMonitorSharedState {
        withdrawal_store,
        withdrawal_notify,
        repair_notify,
    } = shared_state;
    tokio::spawn(async move {
        let mut backoff = RestartBackoff::new();
        loop {
            if shutdown.is_cancelled() {
                info!("Zone monitor stopped before start");
                return;
            }
            let monitor = match ZoneMonitor::new_with_provider(
                config.clone(),
                zone_provider.clone(),
                l1_provider.clone(),
                Some(signer.clone()),
                withdrawal_store.clone(),
                withdrawal_notify.clone(),
                repair_notify.clone(),
                settlement_prover.clone(),
            )
            .await
            {
                Ok(monitor) => monitor,
                Err(e) => {
                    let delay = backoff.next_delay();
                    error!(error = %e, ?delay, "Zone monitor failed to start, retrying");
                    if shutdown
                        .run_until_cancelled(tokio::time::sleep(delay))
                        .await
                        .is_none()
                    {
                        info!("Zone monitor stopped before start");
                        return;
                    }
                    continue;
                }
            };

            let started = tokio::time::Instant::now();
            match monitor.run(&shutdown).await {
                Ok(()) => {
                    info!("Zone monitor stopped");
                    return;
                }
                Err(e) => {
                    backoff.reset_after_run(started.elapsed());
                    let delay = backoff.next_delay();
                    error!(
                        error = %e,
                        ?delay,
                        "Zone monitor failed; rebuilding from the portal anchor"
                    );
                    if shutdown
                        .run_until_cancelled(tokio::time::sleep(delay))
                        .await
                        .is_none()
                    {
                        info!("Zone monitor stopped");
                        return;
                    }
                }
            }
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy_consensus::{Header as ConsensusHeader, SignableTransaction, TxLegacy};
    use alloy_primitives::{Bytes, Log, Signature, U256};
    use alloy_provider::Provider as _;
    use alloy_rpc_types_eth::Header as RpcHeader;
    use alloy_sol_types::{SolEvent, SolValue};
    use alloy_transport::mock::Asserter;
    use reth_provider::test_utils::MockEthProvider;
    use tempo_alloy::rpc::TempoHeaderResponse;
    use tempo_chainspec::hardfork::TempoHardfork;
    use tempo_primitives::{
        Block, TempoHeader, TempoPrimitives, TempoReceipt, TempoTxEnvelope, TempoTxType,
    };
    use zone_chainspec::test_utils::set_tempo_fork;
    use zone_prover::{NITRO_VERIFIER_CONFIG_V1, ProofBundle};

    fn mock_provider(asserter: Asserter) -> DynProvider<TempoNetwork> {
        alloy_provider::ProviderBuilder::new_with_network::<TempoNetwork>()
            .connect_mocked_client(asserter)
            .erased()
    }

    fn mock_l1_header(timestamp: u64) -> serde_json::Value {
        serde_json::to_value(TempoHeaderResponse {
            inner: RpcHeader {
                hash: B256::ZERO,
                inner: TempoHeader {
                    inner: ConsensusHeader {
                        timestamp,
                        ..Default::default()
                    },
                    ..Default::default()
                },
                total_difficulty: None,
                size: None,
            },
            timestamp_millis: 0,
        })
        .unwrap()
    }

    type TestZoneProvider = MockEthProvider<TempoPrimitives>;

    fn mock_zone_provider(
        hash: B256,
        number: u64,
        processed_deposit_hash: B256,
    ) -> TestZoneProvider {
        let provider = TestZoneProvider::new();
        let event = abi::TempoAdvanced {
            tempoBlockHash: B256::repeat_byte(0x55),
            tempoBlockNumber: 123,
            depositsProcessed: U256::ZERO,
            newProcessedDepositQueueHash: processed_deposit_hash,
            lastProcessedDepositNumber: 0,
            lastProcessedEnabledTokenCount: 0,
        };
        let tx =
            TempoTxEnvelope::Legacy(TxLegacy::default().into_signed(Signature::test_signature()));
        let mut header = TempoHeader::default();
        header.inner.number = number;
        provider.add_block(
            hash,
            Block {
                header,
                body: alloy_consensus::BlockBody {
                    transactions: vec![tx],
                    ..Default::default()
                },
            },
        );
        provider.add_receipts(
            number,
            vec![TempoReceipt {
                tx_type: TempoTxType::Legacy,
                success: true,
                cumulative_gas_used: 0,
                logs: vec![Log {
                    address: Address::repeat_byte(0x33),
                    data: event.encode_log_data(),
                }],
            }],
        );
        provider
    }

    fn abi_encode_b256(value: B256) -> Bytes {
        value.into()
    }

    fn abi_encode_u64(value: u64) -> Bytes {
        value.abi_encode().into()
    }

    fn abi_encode_multicall(values: Vec<Bytes>) -> Bytes {
        (U256::ZERO, values).abi_encode_params().into()
    }

    fn test_monitor(
        l1: Asserter,
        zone_provider: TestZoneProvider,
    ) -> ZoneMonitor<TestZoneProvider> {
        let portal_address = Address::repeat_byte(0x11);
        let mut genesis = tempo_chainspec::spec::DEV.inner.genesis.clone();
        set_tempo_fork(&mut genesis, TempoHardfork::T13, 1_000);
        let config = ZoneMonitorConfig {
            chain_spec: Arc::new(zone_chainspec::ZoneChainSpec {
                inner: Arc::new(tempo_chainspec::TempoChainSpec::from_genesis(genesis)),
            }),
            outbox_address: Address::repeat_byte(0x22),
            inbox_address: Address::repeat_byte(0x33),
            poll_interval: Duration::from_secs(1),
            portal_address,
            batch_anchor_config: BatchAnchorConfig::default(),
            settlements: None,
            nonces: NonceLane::new(Address::ZERO),
            max_in_flight_batches: DEFAULT_MAX_IN_FLIGHT_SETTLEMENT_BATCHES,
        };
        let l1_provider = mock_provider(l1);
        let chain_spec = config.chain_spec.clone();
        let cursor = BatchCursor {
            zone_height: 10,
            block_hash: B256::repeat_byte(0xbb),
            processed_deposit_hash: B256::repeat_byte(0xaa),
            processed_deposit_number: 0,
            processed_token_count: 0,
        };

        ZoneMonitor {
            config,
            metrics: crate::metrics::ZoneMonitorMetrics::default(),
            provider: zone_provider,
            withdrawal_store: SharedWithdrawalStore::new(),
            batch_submitter: Arc::new(BatchSubmitter::new(portal_address, l1_provider, chain_spec)),
            withdrawal_notify: Arc::new(Notify::new()),
            repair_notify: Arc::new(Notify::new()),
            preparation_cursor: cursor,
            submitted_zone_block: Arc::new(AtomicU64::new(10)),
            settlement_prover: None,
        }
    }

    fn prepared(batch: BatchData) -> PreparedBatch {
        PreparedBatch {
            anchor: crate::BatchAnchor::Direct {
                block_hash: B256::ZERO,
            },
            batch,
        }
    }

    fn test_batch_data() -> BatchData {
        BatchData {
            zone_height: 20,
            tempo_block_number: 123,
            prev_block_hash: B256::repeat_byte(0xbb),
            next_block_hash: B256::repeat_byte(0xcc),
            prev_processed_deposit_hash: B256::repeat_byte(0xaa),
            next_processed_deposit_hash: B256::repeat_byte(0xdd),
            prev_deposit_number: 0,
            next_deposit_number: 0,
            prev_processed_token_count: 0,
            next_processed_token_count: 0,
            withdrawal_queue_hash: B256::ZERO,
            withdrawal_batch_index: 1,
        }
    }

    fn ready_batch(batch: BatchData) -> ReadyBatch {
        ReadyBatch {
            prepared: prepared(batch),
            proof: None,
            verifier_mode: VerifierMode::NoProof,
            certificate: None,
            withdrawals: Vec::new(),
        }
    }

    fn next_batch_data() -> BatchData {
        BatchData {
            zone_height: 30,
            prev_block_hash: B256::repeat_byte(0xcc),
            next_block_hash: B256::repeat_byte(0xee),
            withdrawal_batch_index: 2,
            ..test_batch_data()
        }
    }

    fn pending_receipt() -> BoxFuture<'static, SubmissionOutcome> {
        futures::future::pending().boxed()
    }

    fn failed_receipt(batch: BatchData) -> BoxFuture<'static, SubmissionOutcome> {
        futures::future::ready((
            ready_batch(batch),
            std::time::Instant::now(),
            Err(BatchSubmitError::Other(eyre::eyre!("receipt timed out"))),
        ))
        .boxed()
    }

    #[tokio::test]
    async fn in_flight_batches_yield_in_submission_order() {
        let first = test_batch_data();
        let second = next_batch_data();
        let mut in_flight = InFlightBatches::default();
        in_flight.push(&first, failed_receipt(first.clone()));
        in_flight.push(&second, failed_receipt(second.clone()));

        assert_eq!(in_flight.len(), 2);
        assert_eq!(
            in_flight.pending().tail_block_hash(),
            Some(second.next_block_hash)
        );
        assert!(in_flight.pending().awaits_portal_at(first.prev_block_hash));
        assert!(in_flight.pending().awaits_portal_at(second.prev_block_hash));
        assert!(!in_flight.pending().awaits_portal_at(second.next_block_hash));

        let (ready, _, _) = in_flight.next().await.unwrap();
        assert_eq!(ready.prepared.batch.zone_height, first.zone_height);
        assert!(!in_flight.pending().awaits_portal_at(first.prev_block_hash));
        let (ready, _, _) = in_flight.next().await.unwrap();
        assert_eq!(ready.prepared.batch.zone_height, second.zone_height);
        assert!(in_flight.is_empty());
        assert!(in_flight.next().await.is_none());
    }

    #[tokio::test]
    async fn pipelined_batch_must_extend_newest_pending_batch() {
        let l1 = Asserter::new();
        let monitor = test_monitor(l1.clone(), TestZoneProvider::new());
        let mut in_flight = InFlightBatches::default();
        in_flight.push(&test_batch_data(), pending_receipt());
        let unlinked = BatchData {
            prev_block_hash: B256::repeat_byte(0x99),
            ..next_batch_data()
        };

        let error = monitor
            .build_pipelined_submission(&ready_batch(unlinked), in_flight.pending())
            .await
            .unwrap_err();

        assert!(
            error
                .to_string()
                .contains("not at the newest pending batch's end")
        );
        assert!(l1.read_q().is_empty(), "rejected before reading L1");
    }

    #[test_case::test_case(B256::repeat_byte(0xbb) => true ; "portal at pending batch predecessor")]
    #[test_case::test_case(B256::repeat_byte(0xcc) => true ; "portal at batch predecessor")]
    #[test_case::test_case(B256::repeat_byte(0xee) => false ; "portal past batch")]
    #[test_case::test_case(B256::repeat_byte(0x99) => false ; "portal on another chain")]
    fn pipelined_batch_accepts_portal_at_pending_predecessors(portal_hash: B256) -> bool {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(async {
                let l1 = Asserter::new();
                let monitor = test_monitor(l1.clone(), TestZoneProvider::new());
                let mut in_flight = InFlightBatches::default();
                in_flight.push(&test_batch_data(), pending_receipt());
                l1.push_success(&abi_encode_b256(portal_hash));

                let error = monitor
                    .build_pipelined_submission(
                        &ready_batch(next_batch_data()),
                        in_flight.pending(),
                    )
                    .await
                    .unwrap_err()
                    .to_string();
                // An accepted portal hash proceeds to building the call, which needs a signer
                // this monitor does not have.
                !error.contains("is neither the predecessor")
            })
    }

    #[test_case::test_case(true ; "known nonce continues after pending batch")]
    #[test_case::test_case(false ; "unknown nonce stops pipelining")]
    #[tokio::test]
    async fn pipelined_batch_leases_next_nonce_with_fixed_gas(nonce_known: bool) {
        let l1 = Asserter::new();
        let mut monitor = test_monitor(l1.clone(), TestZoneProvider::new());
        monitor.batch_submitter = Arc::new(BatchSubmitter::with_signer_and_anchor_config(
            monitor.config.portal_address,
            mock_provider(l1.clone()),
            monitor.config.chain_spec.clone(),
            PrivateKeySigner::random(),
            BatchAnchorConfig::default(),
        ));
        // The pending batch holds nonce 7 until its receipt arrives.
        let _pending_lease = if nonce_known {
            l1.push_success(&"0x7");
            Some(
                monitor
                    .config
                    .nonces
                    .lease(monitor.batch_submitter.l1_provider())
                    .await
                    .unwrap(),
            )
        } else {
            None
        };
        let mut in_flight = InFlightBatches::default();
        in_flight.push(&test_batch_data(), pending_receipt());

        // The portal is still at the pending batch's predecessor and withdrawal batch index.
        l1.push_success(&abi_encode_b256(B256::repeat_byte(0xbb)));
        l1.push_success(&mock_l1_header(1_000));
        l1.push_success(&abi_encode_multicall(vec![
            abi_encode_u64(0),
            abi_encode_u64(1),
            abi_encode_u64(1),
            true.abi_encode().into(),
            Address::ZERO.abi_encode().into(),
            abi_encode_u64(42),
            abi_encode_u64(42431),
        ]));
        // One block past the anchor, where gas estimation could see the anchor hash.
        l1.push_success(&"0x7c");
        l1.push_success(&mock_l1_header(1_000));

        let result = monitor
            .build_pipelined_submission(&ready_batch(next_batch_data()), in_flight.pending())
            .await;

        assert!(l1.read_q().is_empty());
        if nonce_known {
            let (submission, lease) = result.unwrap();
            assert_eq!(lease.nonce(), 8);
            assert!(submission.fixed_gas_for_test());
        } else {
            let error = result.unwrap_err();
            assert!(error.to_string().contains("L1 nonce must be read again"));
        }
    }

    #[tokio::test]
    async fn failed_pipelined_batch_is_resubmitted_in_order() {
        let l1 = Asserter::new();
        let mut monitor = test_monitor(l1.clone(), TestZoneProvider::new());
        let mut in_flight = InFlightBatches::default();
        in_flight.push(&next_batch_data(), failed_receipt(next_batch_data()));
        // The portal moved elsewhere, so the in-order retry of the failed batch rebuilds.
        l1.push_success(&abi_encode_b256(B256::repeat_byte(0x99)));

        let failed = (
            ready_batch(test_batch_data()),
            std::time::Instant::now(),
            Err(BatchSubmitError::Other(eyre::eyre!("receipt timed out"))),
        );
        let error = monitor
            .settle_in_flight(failed, &mut in_flight, &sync::CancellationToken::new())
            .await
            .unwrap_err();

        assert!(in_flight.is_empty(), "pending batches are drained first");
        assert!(
            error.to_string().contains("for zone batch 20"),
            "the failed batch is retried before later ones: {error}"
        );
        assert_eq!(monitor.submitted_zone_block(), 10);
        assert!(l1.read_q().is_empty());
    }

    fn confirmed_receipt(batch: BatchData) -> BoxFuture<'static, SubmissionOutcome> {
        let event = BatchSubmitted {
            withdrawalBatchIndex: batch.withdrawal_batch_index,
            withdrawalQueueIndex: NO_QUEUE_INDEX,
            nextProcessedDepositQueueHash: B256::ZERO,
            nextBlockHash: batch.next_block_hash,
            withdrawalQueueHash: batch.withdrawal_queue_hash,
            lastProcessedDepositNumber: 0,
            lastProcessedEnabledTokenCount: 0,
        };
        futures::future::ready((ready_batch(batch), std::time::Instant::now(), Ok(event))).boxed()
    }

    #[tokio::test]
    async fn confirmed_batch_is_not_recorded_ahead_of_failed_predecessor() {
        let l1 = Asserter::new();
        let mut monitor = test_monitor(l1.clone(), TestZoneProvider::new());
        let mut in_flight = InFlightBatches::default();
        // The later batch confirmed, but its predecessor's receipt failed.
        in_flight.push(&next_batch_data(), confirmed_receipt(next_batch_data()));
        // The portal moved elsewhere, so the in-order retry of the failed batch rebuilds.
        l1.push_success(&abi_encode_b256(B256::repeat_byte(0x99)));

        let failed = (
            ready_batch(test_batch_data()),
            std::time::Instant::now(),
            Err(BatchSubmitError::Other(eyre::eyre!("receipt timed out"))),
        );
        let error = monitor
            .settle_in_flight(failed, &mut in_flight, &sync::CancellationToken::new())
            .await
            .unwrap_err();

        assert!(in_flight.is_empty(), "pending batches are drained first");
        assert!(
            error.to_string().contains("for zone batch 20"),
            "the failed batch is retried before later ones: {error}"
        );
        assert_eq!(
            monitor.submitted_zone_block(),
            10,
            "the confirmed later batch is not recorded ahead of its failed predecessor"
        );
        assert!(l1.read_q().is_empty());
    }

    #[tokio::test(start_paused = true)]
    async fn shutdown_stops_in_order_resubmission() {
        let l1 = Asserter::new();
        let mut monitor = test_monitor(l1.clone(), TestZoneProvider::new());
        let mut in_flight = InFlightBatches::default();
        in_flight.push(&next_batch_data(), failed_receipt(next_batch_data()));
        // Every portal read fails, so the in-order retry of each batch waits out its backoff.
        for _ in 0..MAX_RETRIES {
            l1.push_failure_msg("portal unavailable");
        }

        let shutdown = sync::CancellationToken::new();
        let cancel_after = INITIAL_RETRY_DELAY / 2;
        tokio::spawn({
            let shutdown = shutdown.clone();
            async move {
                tokio::time::sleep(cancel_after).await;
                shutdown.cancel();
            }
        });

        let failed = (
            ready_batch(test_batch_data()),
            std::time::Instant::now(),
            Err(BatchSubmitError::Other(eyre::eyre!("receipt timed out"))),
        );
        let started = tokio::time::Instant::now();
        monitor
            .settle_in_flight(failed, &mut in_flight, &shutdown)
            .await
            .expect("shutdown during the in-order fallback is a clean stop");

        assert_eq!(
            started.elapsed(),
            cancel_after,
            "returns when shutdown fires, inside the first retry backoff"
        );
        assert!(in_flight.is_empty(), "pending batches are drained first");
        assert_eq!(monitor.submitted_zone_block(), 10, "no batch is recorded");
        assert_eq!(
            l1.read_q().len(),
            MAX_RETRIES as usize - 1,
            "no portal read after the one before the first backoff"
        );
    }

    #[tokio::test]
    async fn preparation_failure_drains_pending_batches_first() {
        let l1 = Asserter::new();
        let mut monitor = test_monitor(l1.clone(), TestZoneProvider::new());
        let mut in_flight = InFlightBatches::default();
        // The send future is lazy: it only resolves if the pipeline is polled before returning.
        in_flight.push(&test_batch_data(), confirmed_receipt(test_batch_data()));

        let error = monitor
            .stop_after_preparation(
                Ok(Err(eyre::eyre!("proof generation failed"))),
                &mut in_flight,
            )
            .await
            .unwrap_err();

        assert!(
            error.to_string().contains("proof generation failed"),
            "the preparation error is returned: {error}"
        );
        assert!(in_flight.is_empty(), "pending batches are drained first");
        assert_eq!(
            monitor.submitted_zone_block(),
            20,
            "the batch dispatched before preparation failed is recorded"
        );
        assert!(l1.read_q().is_empty());
    }

    #[tokio::test]
    async fn preparation_panic_drains_pending_batches_first() {
        let l1 = Asserter::new();
        let mut monitor = test_monitor(l1.clone(), TestZoneProvider::new());
        let mut in_flight = InFlightBatches::default();
        // The send future is lazy: it only resolves if the pipeline is polled before returning.
        in_flight.push(&test_batch_data(), confirmed_receipt(test_batch_data()));
        let panicked = tokio::spawn(async { panic!("batch preparer panicked") })
            .await
            .map(|()| Ok(()));
        assert!(panicked.as_ref().is_err_and(|error| error.is_panic()));

        let error = monitor
            .stop_after_preparation(panicked, &mut in_flight)
            .await
            .unwrap_err();

        assert!(
            error
                .to_string()
                .contains("batch preparation task panicked"),
            "the panic is returned: {error}"
        );
        assert!(in_flight.is_empty(), "pending batches are drained first");
        assert_eq!(
            monitor.submitted_zone_block(),
            20,
            "the batch dispatched before preparation panicked is recorded"
        );
        assert!(l1.read_q().is_empty());
    }

    #[tokio::test]
    async fn proof_verification_failure_enters_no_proof_submission_path() {
        let l1 = Asserter::new();
        let mut monitor = test_monitor(l1.clone(), TestZoneProvider::new());
        monitor.settlement_prover = Some(SettlementProver::fixed(Err(eyre::eyre!(
            "execution reverted: out of gas"
        ))));
        for _ in 0..MAX_RETRIES {
            l1.push_failure_msg("portal read failed");
        }

        let ready = monitor
            .batch_preparer()
            .prepare_artifacts(11, prepared(test_batch_data()), Vec::new())
            .await
            .unwrap();
        assert_eq!(ready.verifier_mode, VerifierMode::NoProof);
        assert!(ready.proof.is_none());

        let error = monitor
            .submit_ready_batch(ready, &sync::CancellationToken::new())
            .await
            .unwrap_err();

        assert!(
            error
                .to_string()
                .contains("batch submission failed after 3 retries")
        );
        assert!(l1.read_q().is_empty(), "fallback must reach submission");
    }

    #[tokio::test]
    async fn prover_hardfork_change_skips_no_proof_fallback() {
        let mut monitor = test_monitor(Asserter::new(), TestZoneProvider::new());
        let expected = BatchSubmitError::ProverHardforkChanged {
            proved: TempoHardfork::T13,
            current: TempoHardfork::T14,
        };
        let expected_msg = expected.to_string();
        monitor.settlement_prover = Some(SettlementProver::fixed(Err(expected.into())));

        let error = monitor
            .batch_preparer()
            .prepare_artifacts(11, prepared(test_batch_data()), Vec::new())
            .await
            .unwrap_err();
        assert_eq!(error.to_string(), expected_msg);
    }

    #[tokio::test]
    async fn unconfigured_prover_collects_no_proof_quorum() {
        assert_no_proof_quorum(None).await;
    }

    #[tokio::test]
    async fn proof_verification_setup_failure_collects_no_proof_quorum_until_leader_demotion() {
        let proof = Some(Err(eyre::eyre!("failed to read portal verifier")));
        assert_no_proof_quorum(proof).await;
    }

    async fn assert_no_proof_quorum(proof: Option<eyre::Result<SettlementProof>>) {
        let l1 = Asserter::new();
        let mut monitor = test_monitor(l1.clone(), TestZoneProvider::new());
        let proof_tx = proof.map(|proof| {
            let (tx, rx) = tokio::sync::oneshot::channel();
            monitor.settlement_prover = Some(SettlementProver::fixed_after(async move {
                rx.await.expect("release proof after the Nitro proposal");
                proof
            }));
            tx
        });
        let (commands, mut proposals) = tokio::sync::mpsc::channel(1);
        let settlements = SettlementManager::new(
            crate::attestation::AttestationDomain {
                l1_chain_id: 1337,
                portal_address: monitor.config.portal_address,
                zone_id: 7,
            },
            None,
            PrivateKeySigner::random(),
            Default::default(),
            mock_provider(l1.clone()),
            monitor.config.chain_spec.clone(),
            BatchAnchorConfig::default(),
            commands,
        );
        monitor.config.settlements = Some(settlements);
        let header = tempo_alloy::rpc::TempoHeaderResponse {
            inner: alloy_rpc_types_eth::Header {
                hash: B256::ZERO,
                inner: TempoHeader::default(),
                total_difficulty: None,
                size: None,
            },
            timestamp_millis: 0,
        };
        // `NoProof` prepares once. A configured prover also prepares a Nitro certificate first.
        for _ in 0..(1 + usize::from(proof_tx.is_some())) {
            l1.push_success(&mock_l1_header(1_000));
            l1.push_success(&abi_encode_multicall(vec![
                abi_encode_u64(1),
                abi_encode_u64(2),
                Address::ZERO.abi_encode().into(),
                abi_encode_u64(0),
            ]));
            l1.push_success(&serde_json::json!("0x7b"));
            l1.push_success(&header);
        }

        let task = tokio::spawn(async move {
            monitor
                .batch_preparer()
                .prepare_artifacts(11, prepared(test_batch_data()), Vec::new())
                .await
        });
        if let Some(proof_tx) = proof_tx {
            // Fail proving after the Nitro proposal, forcing a fresh `NoProof` quorum.
            let proposal = tokio::time::timeout(Duration::from_secs(1), proposals.recv())
                .await
                .unwrap()
                .unwrap();
            let zone_p2p::P2pCommand::BroadcastSettlementProposal(encoded) = proposal else {
                panic!("expected a Nitro settlement proposal");
            };
            let attestation = crate::attestation::SettlementAttestation::decode(&encoded).unwrap();
            assert_eq!(
                attestation.verifierConfigHash,
                VerifierMode::NitroV1.config_hash()
            );
            proof_tx.send(()).unwrap();
        }
        let proposal = tokio::time::timeout(Duration::from_secs(1), proposals.recv())
            .await
            .unwrap()
            .unwrap();
        let zone_p2p::P2pCommand::BroadcastSettlementProposal(encoded) = proposal else {
            panic!("expected a NoProof settlement proposal");
        };
        let attestation = crate::attestation::SettlementAttestation::decode(&encoded).unwrap();
        assert_eq!(
            attestation.verifierConfigHash,
            VerifierMode::NoProof.config_hash()
        );
        assert!(!task.is_finished(), "a second signature is still required");
        // Leader demotion drops the monitor run future, which aborts its preparation task.
        task.abort();
        assert!(task.await.unwrap_err().is_cancelled());
        assert!(l1.read_q().is_empty());
    }

    #[tokio::test]
    async fn validation_failure_enters_no_proof_submission_path() {
        let l1 = Asserter::new();
        let mut monitor = test_monitor(l1.clone(), TestZoneProvider::new());
        monitor.settlement_prover =
            Some(SettlementProver::fixed(Err(eyre::eyre!("invalid proof"))));
        for _ in 0..MAX_RETRIES {
            l1.push_failure_msg("portal read failed");
        }

        let ready = monitor
            .batch_preparer()
            .prepare_artifacts(11, prepared(test_batch_data()), Vec::new())
            .await
            .unwrap();
        assert_eq!(ready.verifier_mode, VerifierMode::NoProof);
        assert!(ready.proof.is_none());

        let error = monitor
            .submit_ready_batch(ready, &sync::CancellationToken::new())
            .await
            .unwrap_err();

        assert!(
            error
                .to_string()
                .contains("batch submission failed after 3 retries")
        );
        assert!(l1.read_q().is_empty(), "fallback must reach submission");
    }

    #[tokio::test]
    async fn submission_error_invalidates_pipeline_on_hardfork_change() {
        let l1 = Asserter::new();
        let mut monitor = test_monitor(l1.clone(), TestZoneProvider::new());
        let batch = BatchData {
            zone_height: 20,
            tempo_block_number: 123,
            prev_block_hash: B256::repeat_byte(0xbb),
            next_block_hash: B256::repeat_byte(0xcc),
            prev_processed_deposit_hash: B256::ZERO,
            next_processed_deposit_hash: B256::ZERO,
            prev_deposit_number: 0,
            next_deposit_number: 0,
            prev_processed_token_count: 0,
            next_processed_token_count: 0,
            withdrawal_queue_hash: B256::ZERO,
            withdrawal_batch_index: 1,
        };
        // The first attempt fails after selecting the ABI, then L1 activates T13.
        l1.push_success(&abi_encode_b256(batch.prev_block_hash));
        l1.push_success(&mock_l1_header(999));
        l1.push_failure_msg("submission metadata temporarily unavailable");
        l1.push_success(&mock_l1_header(1_000));
        let proof = SettlementProof {
            bundle: ProofBundle {
                verifier_config: NITRO_VERIFIER_CONFIG_V1.into(),
                proof: vec![1].into(),
            },
            hardfork: TempoHardfork::T12,
        };
        let ready = ReadyBatch {
            prepared: prepared(batch),
            proof: Some(proof),
            verifier_mode: VerifierMode::NitroV1,
            certificate: None,
            withdrawals: Vec::new(),
        };

        let error = monitor
            .submit_ready_batch(ready, &sync::CancellationToken::new())
            .await
            .unwrap_err();

        assert!(matches!(
            error.downcast_ref::<BatchSubmitError>(),
            Some(BatchSubmitError::ProverHardforkChanged {
                proved: TempoHardfork::T12,
                current: TempoHardfork::T13,
            })
        ));
        assert!(l1.read_q().is_empty());
    }

    #[tokio::test]
    async fn new_returns_error_when_startup_l1_read_fails() {
        let l1 = Asserter::new();
        let portal_address = Address::repeat_byte(0x11);
        let config = ZoneMonitorConfig {
            chain_spec: Arc::new(zone_chainspec::ZoneChainSpec {
                inner: tempo_chainspec::spec::DEV.clone(),
            }),
            outbox_address: Address::repeat_byte(0x22),
            inbox_address: Address::repeat_byte(0x33),
            poll_interval: Duration::from_secs(1),
            portal_address,
            batch_anchor_config: BatchAnchorConfig::default(),
            settlements: None,
            nonces: NonceLane::new(Address::ZERO),
            max_in_flight_batches: DEFAULT_MAX_IN_FLIGHT_SETTLEMENT_BATCHES,
        };

        l1.push_failure_msg("boom");

        let err = match ZoneMonitor::new_with_provider(
            config,
            TestZoneProvider::new(),
            mock_provider(l1.clone()),
            None,
            SharedWithdrawalStore::new(),
            Arc::new(Notify::new()),
            Arc::new(Notify::new()),
            None,
        )
        .await
        {
            Ok(_) => panic!("zone monitor startup should fail"),
            Err(err) => err,
        };

        assert!(
            err.to_string().contains(
                "failed to resolve portal-confirmed zone block during zone monitor startup"
            )
        );
        assert!(l1.read_q().is_empty());
    }

    #[tokio::test]
    async fn refill_withdrawal_cache_does_not_resync_the_portal_anchor() {
        let l1 = Asserter::new();
        let portal_hash = B256::with_last_byte(7);
        let zone = mock_zone_provider(portal_hash, 42, B256::repeat_byte(0x33));

        l1.push_success(&abi_encode_multicall(vec![
            abi_encode_u64(7),
            abi_encode_u64(7),
        ]));

        let monitor = test_monitor(l1.clone(), zone);
        let old_cursor = monitor.preparation_cursor;
        let old_last_submitted = monitor.submitted_zone_block();
        monitor.withdrawal_store.lock().add_withdrawal(
            3,
            abi::Withdrawal {
                token: Address::repeat_byte(0x10),
                senderTag: B256::repeat_byte(0x11),
                to: Address::repeat_byte(0x12),
                amount: 100,
                memo: B256::ZERO,
                gasLimit: 0,
                fallbackNonce: 1,
                callbackData: Default::default(),
                encryptedSender: Default::default(),
                senderOrg: 0,
            },
        );

        monitor.refill_withdrawal_cache().await;

        let store = monitor.withdrawal_store.lock();
        assert_eq!(store.batch_count(), 0);
        assert_eq!(monitor.preparation_cursor.block_hash, old_cursor.block_hash);
        assert_eq!(monitor.submitted_zone_block(), old_last_submitted);
        assert_eq!(
            monitor.preparation_cursor.processed_deposit_hash,
            old_cursor.processed_deposit_hash
        );
        assert!(l1.read_q().is_empty());
    }

    #[tokio::test]
    async fn preflight_hash_mismatch_invalidates_pipeline() {
        let l1 = Asserter::new();
        let portal_hash = B256::with_last_byte(7);
        l1.push_success(&abi_encode_b256(portal_hash));

        let mut monitor = test_monitor(l1.clone(), TestZoneProvider::new());
        let old_cursor = monitor.preparation_cursor;
        let batch_data = BatchData {
            zone_height: 20,
            tempo_block_number: 123,
            prev_block_hash: B256::repeat_byte(0x99),
            next_block_hash: B256::repeat_byte(0x55),
            prev_processed_deposit_hash: B256::repeat_byte(0x77),
            next_processed_deposit_hash: B256::repeat_byte(0x66),
            prev_deposit_number: 0,
            next_deposit_number: 0,
            prev_processed_token_count: 0,
            next_processed_token_count: 0,
            withdrawal_queue_hash: B256::ZERO,
            withdrawal_batch_index: 8,
        };

        let error = monitor
            .submit_ready_batch(
                ready_batch(batch_data.clone()),
                &sync::CancellationToken::new(),
            )
            .await
            .unwrap_err();

        assert!(
            error
                .to_string()
                .contains("invalidating prepared batch pipeline")
        );
        assert_eq!(monitor.submitted_zone_block(), 10);
        assert_eq!(monitor.preparation_cursor.block_hash, old_cursor.block_hash);
        assert_eq!(
            monitor.preparation_cursor.processed_deposit_hash,
            old_cursor.processed_deposit_hash
        );
        assert_ne!(
            monitor.preparation_cursor.block_hash,
            batch_data.next_block_hash
        );
        assert_ne!(
            monitor.preparation_cursor.processed_deposit_hash,
            batch_data.next_processed_deposit_hash
        );
        assert!(l1.read_q().is_empty());
    }

    #[test]
    fn restart_backoff_doubles_up_to_max() {
        let mut backoff = RestartBackoff::new();
        let delays: Vec<_> = (0..7).map(|_| backoff.next_delay()).collect();

        assert_eq!(
            delays,
            [200, 400, 800, 1_600, 3_200, 5_000, 5_000].map(Duration::from_millis)
        );
    }

    #[test]
    fn restart_backoff_resets_after_healthy_run() {
        let mut backoff = RestartBackoff::new();
        for expected in [200, 400, 800] {
            assert_eq!(backoff.next_delay(), Duration::from_millis(expected));
        }

        backoff.reset_after_run(MAX_RESTART_BACKOFF - Duration::from_millis(1));
        assert_eq!(backoff.next_delay(), Duration::from_millis(1_600));

        backoff.reset_after_run(MAX_RESTART_BACKOFF);
        assert_eq!(backoff.next_delay(), INITIAL_RESTART_BACKOFF);
    }
}
