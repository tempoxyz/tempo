//! Zone Engine — L1-event-driven block production for zone nodes.
//!
//! Advances the zone chain whenever new L1 blocks arrive in the deposit
//! queue, enabling full-speed sync during catch-up and instant reaction in
//! steady state.
//!
//! ## Block production flow
//!
//! ```text
//! L1Subscriber ──enqueue──► DepositQueue ──notify──► ZoneEngine
//!                                │                       │
//!                                │                   1. peek queue → L1 block
//!                                │                   2. build ZonePayloadAttributes
//!                                │                      (inner attrs + l1_block)
//!                                │                   3. FCU w/ payload attributes
//!                                │                       │
//!                                │                       ▼
//!                                │               reth payload service
//!                                │                       │
//!                                │               4. build payload
//!                                │                  (L1 data from attributes)
//!                                │                       │
//!                                │                       ▼
//!                                │                  ZoneEngine
//!                                │               5. resolve payload
//!                                │               6. newPayload
//!                                │               7. persist proofs (file + directory sync)
//!                                │               8. FCU (update head)
//!                                │                       │
//!                                ◄── confirm ◄───────────┘
//! ```
//!
//! The deposit queue uses a **peek / confirm** pattern: the engine peeks at
//! the next L1 block, wraps it into [`ZonePayloadAttributes`], and only
//! confirms (removes) the block after proof persistence and canonical forkchoice succeed.
//! A failed build, proof write, or forkchoice leaves the block in the queue for retry.
//!
//! The zone assumes **instant finality** — head, safe, and finalized all point
//! to the same block.
//!
//! With [`ZoneEngine::with_open_block`], the engine holds a live block open between steps 3 and 5:
//! the payload service rebuilds it on its interval with newly arrived pool transactions, each
//! rebuild re-executing the previous one first, and publishes every rebuild as unsealed receipts.
//! The engine seals it at a deadline counted from the imported Tempo header's timestamp, or as soon
//! as a later Tempo block is queued. The sealed block is an ordinary Zone block.

use alloy_consensus::BlockHeader as _;
use alloy_primitives::{Address, B256};
use alloy_rpc_types_engine::{ForkchoiceState, PayloadAttributes as EthPayloadAttributes};
use eyre::{OptionExt, WrapErr as _};
use reth_chainspec::EthereumHardforks;
use reth_node_builder::ConsensusEngineHandle;
use reth_payload_builder::PayloadBuilderHandle;
use reth_payload_primitives::{BuiltPayload, PayloadKind};
use reth_primitives_traits::SealedHeader;
use std::{
    sync::Arc,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use tempo_chainspec::spec::TempoHardforks as _;
use tempo_primitives::TempoHeader;
use tokio_util::sync::CancellationToken;
use tracing::{error, info};

use crate::deposit_allowlist::DepositAllowlist;

/// Builds a [`ZoneStateReader`] over the node's state provider.
pub fn zone_state_reader<P>(provider: P) -> ZoneStateReader
where
    P: reth_storage_api::StateProviderFactory + Send + Sync + 'static,
{
    ZoneStateReader(Arc::new(move |block_hash, f| {
        let mut state = provider.state_by_block_hash(block_hash)?;
        read_zone_state(&mut state, f);
        Ok(())
    }))
}

/// Runs `f` against committed zone state in a read-only, unmetered storage context, so node-side
/// code can call zone precompiles (inbox, registry) instead of computing their storage slots.
pub fn read_zone_state<S, R>(state: &mut S, f: impl FnOnce() -> R) -> R
where
    S: reth_storage_api::StateProvider,
{
    use tempo_evm::TempoStateAccess as _;
    state.with_read_only_storage_ctx(
        tempo_chainspec::hardfork::TempoHardfork::T15,
        tempo_precompiles::storage::StorageActions::disabled(),
        f,
    )
}

type ZoneStateFn = dyn Fn(B256, &mut dyn FnMut()) -> eyre::Result<()> + Send + Sync;

/// Runs code against committed zone state at a block hash; see [`read_zone_state`].
#[derive(Clone)]
pub struct ZoneStateReader(Arc<ZoneStateFn>);

impl ZoneStateReader {
    /// Runs `f` against zone state at `block_hash`.
    pub fn at<R>(&self, block_hash: B256, f: impl FnOnce() -> R) -> eyre::Result<R> {
        let mut f = Some(f);
        let mut out = None;
        (self.0)(block_hash, &mut || out = f.take().map(|f| f()))?;
        out.ok_or_else(|| eyre::eyre!("zone state reader did not run"))
    }
}

impl std::fmt::Debug for ZoneStateReader {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ZoneStateReader").finish_non_exhaustive()
    }
}
use zone_chainspec::ZoneChainSpec;
use zone_l1::{
    DepositQueue, EncryptionKeyRing, FinalizedTarget, L1BlockDeposits, L1BlockTracker, L1Deposit,
    fetch_range_len, state::L1StateProvider,
};
use zone_p2p::{LeadershipSchedule, P2pPeerId};
use zone_payload::{OpenBlock, TempoImport, ZonePayloadAttributes, ZonePayloadTypes};
use zone_sequencer::ProofCollectorHandle;

/// Default for how long (in milliseconds) after its imported Tempo header's timestamp a Zone block
/// is sealed.
///
/// A Tempo proposer stamps its header when its proposal window opens and keeps taking pool
/// transactions until its build budget runs out, about 480 ms later on a local 3-validator
/// network with 533 ms blocks. The Zone sees Tempo block N finalized about 556 ms after N's
/// timestamp, so `submitBatch` for the Zone block importing N makes Tempo block N+1 if it reaches
/// the Tempo pool within about 533 + 480 = 1013 ms of N's timestamp. Sealing at 800 ms leaves about
/// 210 ms for the canonical update, proof and submission (proving takes about 62 ms), and keeps
/// the block open for pool transactions for about 240 ms after the anchor arrives.
pub const DEFAULT_SEAL_AFTER_ANCHOR_MS: u64 = 800;

/// Interval on which the sequencer's payload job rebuilds the open Zone block with newly arrived
/// pool transactions, which bounds how long a transaction waits for its unsealed receipt.
///
/// Sealing takes the last completed rebuild, so a transaction that reaches the pool after the last
/// rebuild before the seal deadline waits for the next Zone block. A short interval keeps that
/// cutoff close to the deadline. A rebuild with no new pool transaction is skipped before it
/// executes anything.
pub const OPEN_BLOCK_REBUILD_INTERVAL: Duration = Duration::from_millis(10);

/// Local block production permit backed by the effective leadership schedule.
///
/// Full blocks require the leader assigned to their imported Tempo header. Although checkpoint-only
/// blocks are leader-neutral during validation, local production must stop at leadership boundaries
/// so promotion cannot race the outgoing leader's remaining blocks. An optimistic override is
/// open-ended until the next finalized portal transition supplies the ordinary-authority boundary.
#[derive(Debug, Clone)]
pub struct ProductionPermit {
    schedule: LeadershipSchedule,
    local_ed25519_public_key: P2pPeerId,
}

impl ProductionPermit {
    /// Create a permit for this node based on the shared leadership schedule.
    pub fn new(schedule: LeadershipSchedule, local_ed25519_public_key: P2pPeerId) -> Self {
        Self {
            schedule,
            local_ed25519_public_key,
        }
    }

    /// Decide whether this node may locally produce a block importing `tempo_anchor`.
    ///
    /// `None` authorizes production; `Some(exit)` is the reason the engine must stop.
    pub fn check(&self, tempo_anchor: u64) -> Option<EngineExit> {
        match self.schedule.leader_for(tempo_anchor) {
            None => Some(EngineExit::Fenced { tempo_anchor }),
            Some(record) if record.leader == self.local_ed25519_public_key => None,
            Some(record) => Some(EngineExit::Demoted {
                tempo_anchor,
                epoch: record.epoch,
            }),
        }
    }

    /// Record that the zone block embedding `tempo_anchor` is locally canonical.
    pub fn record_applied_anchor(&self, tempo_anchor: u64) {
        self.schedule.record_applied_anchor(tempo_anchor);
    }
}

/// Why the engine loop returned.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EngineExit {
    /// The cancellation token fired at a block boundary.
    Cancelled,
    /// The leadership permit assigns the next anchor to another node.
    Demoted { tempo_anchor: u64, epoch: u64 },
    /// No leadership record governs the anchor; production is fenced.
    Fenced { tempo_anchor: u64 },
}

/// A queue-backed block consumer that can drain all work currently available.
///
/// Kept separate from [`ZoneEngine`] so cancellation at the boundary between two advances can
/// be tested deterministically without mocking the Engine API and payload builder.
trait AvailableBlockDrain {
    type Block;

    /// Returns the next available block without consuming it.
    fn next_available(&self) -> eyre::Result<Option<Self::Block>>;

    /// Checks the leadership permit and bounds a checkpoint batch to the permitted prefix.
    ///
    /// `None` authorizes production; `Some(exit)` halts the drain with that reason.
    fn apply_permit(&self, block: &mut Self::Block) -> Option<EngineExit>;

    /// Returns whether a finalized Portal pause currently forbids producing another block.
    fn production_paused(&self) -> bool;

    /// Completes and consumes one block.
    async fn advance_one(
        &mut self,
        block: Self::Block,
        stop: &CancellationToken,
    ) -> eyre::Result<()>;
}

/// Drain available blocks until the queue is empty, cancellation is observed, the Portal is
/// paused, or the leadership permit halts production.
///
/// Cancellation, the pause, and the permit are checked only before starting a new advance. An
/// advance already in flight is always allowed to finish so its queue confirmation and canonical
/// head remain consistent.
async fn drain_all_available<D>(
    drain: &mut D,
    stop: &CancellationToken,
) -> eyre::Result<Option<EngineExit>>
where
    D: AvailableBlockDrain,
{
    loop {
        if stop.is_cancelled() {
            return Ok(Some(EngineExit::Cancelled));
        }
        let Some(mut block) = drain.next_available()? else {
            return Ok(None);
        };
        if let Some(exit) = drain.apply_permit(&mut block) {
            return Ok(Some(exit));
        }
        // The subscriber publishes a pause before enqueueing its block. Reading the gate after
        // selecting the candidate therefore stops before the pause block itself. The block stays
        // queued and is produced once the pause clears.
        if drain.production_paused() {
            return Ok(None);
        }
        drain.advance_one(block, stop).await?;
    }
}

/// Engine that drives L2 block production from L1 events.
///
/// Waits for L1 blocks in the [`DepositQueue`], then for each block:
/// 1. Peeks the L1 block from the queue
/// 2. Builds [`ZonePayloadAttributes`] wrapping inner Tempo attrs + L1 data
/// 3. Sends FCU with payload attributes to start a build
/// 4. Resolves the built payload
/// 5. Submits via `newPayload`
/// 6. Confirms the L1 block in the queue (removes it)
///
/// On failure the L1 block stays in the queue and is retried.
#[derive(Debug)]
pub struct ZoneEngine {
    /// Chain spec for hardfork checks when building attributes.
    chain_spec: Arc<ZoneChainSpec>,
    /// Engine API handle for FCU and newPayload.
    to_engine: ConsensusEngineHandle<ZonePayloadTypes>,
    /// Payload builder handle.
    payload_builder: PayloadBuilderHandle<ZonePayloadTypes>,
    /// Queue of L1 blocks with their deposits.
    deposit_queue: DepositQueue,
    /// Independently observed L1 blocks retained until their zone payload is accepted.
    l1_block_tracker: L1BlockTracker,
    /// Latest block header — used as parent for the next payload and as the
    /// head/safe/finalized hash in FCU (instant finality).
    last_header: SealedHeader<TempoHeader>,
    /// Address that receives block fees.
    fee_recipient: Address,
    /// Private keys bound to the Portal indexes used by deposits.
    encryption_keys: EncryptionKeyRing,
    /// ZonePortal address on L1 — used as context in HKDF key derivation.
    portal_address: Address,
    /// Cached L1 state, used to read the Portal's deposit checkpoints at each full import.
    l1_state: L1StateProvider,
    /// Optional per-anchor leadership permit. `None` runs the legacy single-sequencer mode.
    production_permit: Option<ProductionPermit>,
    /// Proof WAL writer invoked after execution and before canonicalization.
    proof_collector: Option<ProofCollectorHandle>,
    /// Depositors whose L1 deposits are credited. `None` credits every deposit.
    deposit_allowlist: Option<DepositAllowlist>,
    /// Committed zone state, read to resolve virtual deposit recipients for the allowlist.
    zone_state: Option<ZoneStateReader>,
    /// Holds each live Zone block open for pool transactions. `None` seals every block as soon as
    /// its first build finishes.
    seal_schedule: Option<SealSchedule>,
}

impl ZoneEngine {
    pub fn new(
        chain_spec: Arc<ZoneChainSpec>,
        to_engine: ConsensusEngineHandle<ZonePayloadTypes>,
        payload_builder: PayloadBuilderHandle<ZonePayloadTypes>,
        deposit_queue: DepositQueue,
        l1_block_tracker: L1BlockTracker,
        last_header: SealedHeader<TempoHeader>,
        fee_recipient: Address,
        encryption_keys: EncryptionKeyRing,
        portal_address: Address,
        l1_state: L1StateProvider,
        proof_collector: Option<ProofCollectorHandle>,
    ) -> Self {
        Self {
            chain_spec,
            to_engine,
            payload_builder,
            deposit_queue,
            l1_block_tracker,
            last_header,
            fee_recipient,
            encryption_keys,
            portal_address,
            l1_state,
            production_permit: None,
            proof_collector,
            deposit_allowlist: None,
            zone_state: None,
            seal_schedule: None,
        }
    }

    /// Keep each live Zone block open, rebuilding it with new pool transactions and publishing
    /// every rebuild to `open_block`, until `seal_after_anchor` past its imported Tempo header's
    /// timestamp. A block is sealed at once while later Tempo blocks are already queued.
    pub fn with_open_block(mut self, open_block: OpenBlock, seal_after_anchor: Duration) -> Self {
        self.seal_schedule = Some(SealSchedule {
            open_block,
            seal_after_anchor,
        });
        self
    }

    /// Bounce deposits whose L1 sender is not on `allowlist`. `None` credits every deposit.
    pub fn with_deposit_allowlist(mut self, allowlist: Option<DepositAllowlist>) -> Self {
        self.deposit_allowlist = allowlist;
        self
    }

    /// Enforce the per-anchor leadership permit before every advance.
    /// Sets the zone state reader the deposit allowlist uses for virtual deposits.
    pub fn with_zone_state(mut self, zone_state: ZoneStateReader) -> Self {
        self.zone_state = Some(zone_state);
        self
    }

    pub fn with_production_permit(mut self, permit: ProductionPermit) -> Self {
        self.production_permit = Some(permit);
        self
    }

    /// Runs the main Zone engine loop until cancelled or halted by the leadership permit.
    ///
    /// Without a permit this method only returns on cancellation. It:
    /// 1. Waits for L1 blocks to arrive in the deposit queue
    /// 2. Advances the zone chain for each available L1 block (no delay between blocks)
    /// 3. Sends periodic FCU heartbeats
    pub async fn run_until(mut self, stop: CancellationToken) -> EngineExit {
        let mut fcu_interval = tokio::time::interval(Duration::from_secs(1));
        fcu_interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

        // Send initial FCU to establish head
        if let Err(e) = self.update_forkchoice_state(self.last_header.hash()).await {
            error!(target: "zone::engine", "Error sending initial FCU: {:?}", e);
        }

        loop {
            tokio::select! {
                biased;
                () = stop.cancelled() => {
                    info!(target: "zone::engine", "ZoneEngine stopped at a block boundary");
                    return EngineExit::Cancelled;
                }
                // Wait for new L1 blocks in the deposit queue
                _ = self.deposit_queue.notified() => {
                    if let Some(exit) = self.advance_all_available(&stop).await {
                        return exit;
                    }
                }
                // Periodic FCU heartbeat — also drains any blocks we missed
                _ = fcu_interval.tick() => {
                    if let Some(exit) = self.advance_all_available(&stop).await {
                        return exit;
                    }
                    if let Err(e) = self.update_forkchoice_state(self.last_header.hash()).await {
                        error!(target: "zone::engine", "Error updating fork choice: {:?}", e);
                    }
                }
            }
        }
    }

    /// Runs the engine loop forever (legacy single-sequencer mode).
    pub async fn run(self) {
        self.run_until(CancellationToken::new()).await;
    }

    /// Returns the current forkchoice state.
    ///
    /// The zone has instant finality so head = safe = finalized.
    fn forkchoice_state(&self) -> ForkchoiceState {
        ForkchoiceState::same_hash(self.last_header.hash())
    }

    /// Send an FCU without payload attributes for the given head.
    async fn update_forkchoice_state(&self, head: B256) -> eyre::Result<()> {
        let state = ForkchoiceState::same_hash(head);
        let res = self.to_engine.fork_choice_updated(state, None).await?;

        if !res.is_valid() {
            eyre::bail!("Invalid fork choice update {state:?}: {res:?}");
        }

        Ok(())
    }

    /// Advance the chain for all available L1 blocks in the queue.
    ///
    /// During catch-up this processes blocks as fast as the EVM can execute
    /// them, with no timer delays between blocks.
    ///
    /// Returns `Some` when the loop must stop: cancellation, demotion, or fenced leadership.
    async fn advance_all_available(&mut self, stop: &CancellationToken) -> Option<EngineExit> {
        match drain_all_available(self, stop).await {
            Ok(Some(EngineExit::Cancelled)) | Ok(None) => None,
            Ok(Some(exit @ EngineExit::Demoted { .. })) => {
                info!(target: "zone::engine", ?exit, "Leadership permit revoked; stopping block production at the boundary");
                Some(exit)
            }
            Ok(Some(exit @ EngineExit::Fenced { .. })) => {
                error!(target: "zone::engine", ?exit, "No leadership record governs the next anchor; fencing block production");
                Some(exit)
            }
            Err(e) => {
                error!(target: "zone::engine", "Error advancing the chain: {:?}", e);
                tokio::time::sleep(Duration::from_millis(100)).await;
                None
            }
        }
    }

    /// Flags unlisted virtual deposits; see [`reject_unlisted_virtual`].
    fn reject_unlisted_virtual(
        &self,
        allowlist: &DepositAllowlist,
        prepared: &mut zone_l1::PreparedL1Block,
    ) -> eyre::Result<usize> {
        let Some(zone_state) = &self.zone_state else {
            eyre::bail!("the deposit allowlist needs zone state to check virtual deposits");
        };
        let parent = self.last_header.hash();
        let portal = self.portal_address;
        zone_state.at(parent, || {
            reject_unlisted_virtual(allowlist, portal, &mut prepared.queued_deposits)
        })?
    }

    /// Advance the chain by one block.
    ///
    /// Wraps the given L1 block into [`ZonePayloadAttributes`], sends FCU
    /// with those attributes, waits for the payload to be built, then submits
    /// via `newPayload`. Only confirms (removes) the L1 block from the
    /// deposit queue after witness persistence and canonicalization succeed.
    async fn advance(
        &mut self,
        available: AvailableTempoImport,
        stop: &CancellationToken,
    ) -> eyre::Result<()> {
        let AvailableTempoImport {
            l1_block,
            checkpoint_headers,
            wall_clock_timestamp_millis,
        } = available;
        let checkpoint_only = !checkpoint_headers.is_empty();
        let final_header = checkpoint_headers.last().unwrap_or(&l1_block.header);
        let l1_num_hash = final_header.num_hash();
        let anchor_timestamp_millis = final_header.timestamp_millis();

        let timestamp_millis = zone_timestamp_millis(
            final_header.timestamp_millis(),
            self.last_header.timestamp_millis(),
            wall_clock_timestamp_millis,
        );
        let timestamp_secs = timestamp_millis / 1000;
        let timestamp_millis_part = timestamp_millis % 1000;

        // `consumed` counts the owed entries a full import processes. The queue defers the rest.
        let (tempo_import, consumed) = if checkpoint_only {
            (TempoImport::CheckpointOnly(checkpoint_headers), 0)
        } else {
            let owed = self.deposit_queue.owed_deposit_count(l1_num_hash)?;
            let range_len = if self.chain_spec.tempo_hardfork_at(timestamp_secs).is_t15()
                && !self.portal_address.is_zero()
            {
                fetch_range_len(&self.l1_state, self.portal_address, l1_num_hash, owed).await?
            } else {
                owed
            };
            let portal_work = self
                .deposit_queue
                .operational_work(l1_num_hash, range_len)?;
            let senders = self.deposit_allowlist.as_ref().map(|_| {
                portal_work
                    .iter()
                    .flat_map(|block| &block.events.deposits)
                    .filter_map(|deposit| match deposit {
                        L1Deposit::Deposit(deposit) => Some(deposit.sender),
                        // Virtual deposits are rejected through `QueuedDeposit.rejected` below.
                        L1Deposit::WithdrawalBounceBack(_) | L1Deposit::ZoneVirtual(_) => None,
                    })
                    .collect::<Vec<_>>()
            });
            let mut prepared = L1BlockDeposits::prepare_many(
                portal_work,
                &self.encryption_keys,
                self.portal_address,
            )
            .await?;
            if let Some((allowlist, senders)) = self.deposit_allowlist.as_ref().zip(senders) {
                let rejected = allowlist.reject_unlisted(
                    &senders,
                    &prepared.recipients,
                    &mut prepared.decryptions,
                )?;
                let rejected = rejected + self.reject_unlisted_virtual(allowlist, &mut prepared)?;
                if rejected > 0 {
                    info!(target: "zone::engine", rejected, "Bouncing deposits whose sender or recipient is not on the allowlist");
                    metrics::counter!("zone_deposit_allowlist_rejected_total")
                        .increment(rejected as u64);
                }
            }
            (TempoImport::Full(Box::new(prepared)), range_len)
        };

        let attributes = ZonePayloadAttributes {
            inner: EthPayloadAttributes {
                timestamp: timestamp_secs,
                prev_randao: B256::ZERO,
                suggested_fee_recipient: self.fee_recipient,
                withdrawals: self
                    .chain_spec
                    .is_shanghai_active_at_timestamp(timestamp_secs)
                    .then(Default::default),
                parent_beacon_block_root: self
                    .chain_spec
                    .is_cancun_active_at_timestamp(timestamp_secs)
                    .then_some(B256::ZERO),
                slot_number: None,
                target_gas_limit: None,
            },
            timestamp_millis_part,
            tempo_import,
        };

        // Send FCU with payload attributes through the engine API to trigger
        // payload building. The forkchoice state points at the current head;
        // the attributes carry the L1 block data for the new zone block.
        let res = self
            .to_engine
            .fork_choice_updated(self.forkchoice_state(), Some(attributes))
            .await?;

        if res.is_invalid() {
            eyre::bail!("Invalid payload status");
        }

        let payload_id = res.payload_id.ok_or_eyre("No payload id")?;

        let block_number = self.last_header.number() + 1;
        let sealed = match &self.seal_schedule {
            Some(schedule) => {
                // Deposits are credited by the block's first build, so holding the block open
                // would only delay them. Only blocks without Tempo-side work wait for pool
                // transactions that can still make the next Tempo block's settlement.
                if !checkpoint_only && consumed == 0 {
                    self.hold_open(schedule, anchor_timestamp_millis, stop)
                        .await;
                } else if consumed > 0 {
                    metrics::counter!("zone_engine_open_block_sealed_for_deposits_total")
                        .increment(1);
                }
                schedule.open_block.seal(block_number)
            }
            None => None,
        };

        let Some(Ok(resolved)) = self
            .payload_builder
            .resolve_kind(payload_id, PayloadKind::WaitForPending)
            .await
        else {
            eyre::bail!("No payload");
        };
        // Resolving drops a rebuild still in flight, so the job can return a rebuild older than
        // the last one published. Each rebuild extends the one before it: submit the longer one,
        // which holds every transaction served as an unsealed receipt.
        let payload = match sealed {
            Some(sealed)
                if sealed.block().body().transactions.len()
                    > resolved.block().body().transactions.len() =>
            {
                sealed
            }
            _ => resolved,
        };

        let header = payload.block().sealed_header().clone();
        let block_number = header.number();
        let res = self.to_engine.new_payload(payload.into()).await?;

        if !res.is_valid() {
            eyre::bail!("Invalid payload for block {block_number}");
        }

        if let Some(collector) = &self.proof_collector {
            stop.run_until_cancelled(collector.collect_for_import(
                block_number,
                header.hash(),
                header.timestamp(),
            ))
            .await
            .ok_or_else(|| eyre::eyre!("engine stopped while waiting for witness persistence"))?
            .wrap_err_with(|| {
                format!("collect proofs before canonicalizing Zone block {block_number}")
            })?;
        }

        // FCU-with-attrs only canonicalized the previous head. Publish progress only once
        // the new head is canonical, so the role controller reads its updated checkpoint.
        self.update_forkchoice_state(header.hash()).await?;
        self.last_header = header;
        if let Some(schedule) = &self.seal_schedule {
            schedule.open_block.canonicalized(block_number);
        }

        // Consume the L1 input only after witness persistence and canonicalization succeed.
        if checkpoint_only {
            self.deposit_queue.defer_through(l1_num_hash)?;
        } else {
            self.deposit_queue
                .confirm_operational(l1_num_hash, consumed)?;
        }
        self.l1_block_tracker.prune_through(l1_num_hash.number);
        if let Some(permit) = &self.production_permit {
            permit.record_applied_anchor(l1_num_hash.number);
        }

        Ok(())
    }

    /// Lets the payload job keep rebuilding the open block until the schedule's deadline, a newly
    /// queued Tempo block, or cancellation. Returns at once while later Tempo blocks are queued.
    async fn hold_open(
        &self,
        schedule: &SealSchedule,
        anchor_timestamp_millis: u64,
        stop: &CancellationToken,
    ) {
        if self.deposit_queue.peek_headers(2).len() > 1 {
            return;
        }
        let now_millis = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |now| now.as_millis());
        let Some(wait) = seal_wait(
            anchor_timestamp_millis,
            schedule.seal_after_anchor,
            now_millis,
        ) else {
            metrics::counter!("zone_engine_open_block_skipped_total").increment(1);
            return;
        };
        let opened = Instant::now();
        tokio::select! {
            () = tokio::time::sleep(wait) => {}
            () = self.deposit_queue.notified() => {}
            () = stop.cancelled() => {}
        }
        metrics::histogram!("zone_engine_open_block_duration_seconds").record(opened.elapsed());
    }
}

/// When the engine seals a live Zone block; see [`ZoneEngine::with_open_block`].
#[derive(Debug)]
struct SealSchedule {
    /// Receives each rebuild from the payload builder; sealed before the job is resolved.
    open_block: OpenBlock,
    /// Seal deadline, counted from the imported Tempo header's timestamp.
    seal_after_anchor: Duration,
}

/// How long to keep a Zone block open: until `seal_after_anchor` past the anchor's timestamp, and
/// never longer than `seal_after_anchor` from `now_millis`, which bounds a Tempo clock running
/// ahead. `None` when the deadline has passed.
fn seal_wait(
    anchor_timestamp_millis: u64,
    seal_after_anchor: Duration,
    now_millis: u128,
) -> Option<Duration> {
    let deadline = u128::from(anchor_timestamp_millis) + seal_after_anchor.as_millis();
    let remaining = deadline.checked_sub(now_millis).filter(|ms| *ms > 0)?;
    Some(Duration::from_millis(u64::try_from(remaining).ok()?).min(seal_after_anchor))
}

impl AvailableBlockDrain for ZoneEngine {
    type Block = AvailableTempoImport;

    fn next_available(&self) -> eyre::Result<Option<Self::Block>> {
        let Some(l1_block) = self.deposit_queue.peek() else {
            return Ok(None);
        };
        let mut queued_headers = self
            .deposit_queue
            .peek_headers(zone_primitives::constants::MAX_TEMPO_HEADERS_PER_ZONE_BLOCK + 1);
        let latest_l1_header = self
            .deposit_queue
            .latest_header()
            .ok_or_eyre("L1 deposit queue lost its latest header")?;
        let wall_clock_timestamp_millis = SystemTime::now()
            .duration_since(UNIX_EPOCH)?
            .as_millis()
            .try_into()?;
        let decision = tempo_import_decision(
            &self.chain_spec,
            &queued_headers,
            &latest_l1_header,
            self.l1_block_tracker.finalized_l1_timestamp(),
            self.l1_block_tracker.finalized_target(),
            self.last_header.timestamp_millis(),
            wall_clock_timestamp_millis,
        );
        let checkpoint_headers = match decision {
            TempoImportDecision::WaitForHardforkMatch
            | TempoImportDecision::WaitForFinalizedTarget => return Ok(None),
            TempoImportDecision::ImportFull => Vec::new(),
            TempoImportDecision::ImportCheckpoints(count) => {
                queued_headers.truncate(count);
                queued_headers
            }
        };
        Ok(Some(AvailableTempoImport {
            l1_block,
            checkpoint_headers,
            wall_clock_timestamp_millis,
        }))
    }

    fn apply_permit(&self, block: &mut Self::Block) -> Option<EngineExit> {
        self.production_permit
            .as_ref()
            .and_then(|permit| block.apply_permit(permit))
    }

    fn production_paused(&self) -> bool {
        self.l1_block_tracker.portal_paused()
    }

    async fn advance_one(
        &mut self,
        block: Self::Block,
        stop: &CancellationToken,
    ) -> eyre::Result<()> {
        self.advance(block, stop).await
    }
}

#[derive(Debug)]
struct AvailableTempoImport {
    l1_block: L1BlockDeposits,
    checkpoint_headers: Vec<SealedHeader<TempoHeader>>,
    wall_clock_timestamp_millis: u64,
}

impl AvailableTempoImport {
    /// Fence local production at the first unowned anchor, splitting checkpoint batches when needed.
    ///
    /// The outgoing leader must leave the incoming leader's anchors queued. Otherwise, importing a
    /// checkpoint spanning the transition can promote the incoming leader while the outgoing engine
    /// is still draining its backlog, giving both engines different canonical parents.
    fn apply_permit(&mut self, permit: &ProductionPermit) -> Option<EngineExit> {
        if let Some(exit) = permit.check(self.l1_block.header.number()) {
            return Some(exit);
        }
        for (index, header) in self.checkpoint_headers.iter().enumerate() {
            if let Some(exit) = permit.check(header.number()) {
                if index == 0 {
                    return Some(exit);
                }
                self.checkpoint_headers.truncate(index);
                break;
            }
        }
        None
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TempoImportDecision {
    /// Wait until finalized L1 activates the hardfork required by the next Zone block.
    WaitForHardforkMatch,
    /// Wait until the subscriber confirms the queued finalized target did not advance.
    WaitForFinalizedTarget,
    /// Import the full block with `advanceTempo`.
    ImportFull,
    /// Import specified number of checkpoint headers with `advanceTempoHeaders`.
    ImportCheckpoints(usize),
}

fn tempo_import_decision(
    chain_spec: &ZoneChainSpec,
    queued_headers: &[SealedHeader<TempoHeader>],
    latest_l1_header: &SealedHeader<TempoHeader>,
    finalized_l1_timestamp: Option<u64>,
    finalized_target: Option<FinalizedTarget>,
    parent_timestamp_millis: u64,
    wall_clock_timestamp_millis: u64,
) -> TempoImportDecision {
    let Some(first_header) = queued_headers.first() else {
        return TempoImportDecision::ImportFull;
    };
    let first_l1_hardfork = chain_spec.tempo_hardfork_at(first_header.timestamp());
    let next_timestamp_millis = zone_timestamp_millis(
        first_header.timestamp_millis(),
        parent_timestamp_millis,
        wall_clock_timestamp_millis,
    );
    let zone_hardfork = chain_spec.tempo_hardfork_at(next_timestamp_millis / 1000);
    // Also consult finalized L1 observed outside the queue: after a long pause the lookahead can be
    // full of pre-fork headers, and the activation header cannot arrive until some are consumed.
    let l1_tip_hardfork = chain_spec.tempo_hardfork_at(
        latest_l1_header
            .timestamp()
            .max(finalized_l1_timestamp.unwrap_or_default()),
    );

    if !zone_hardfork.is_t13() {
        return TempoImportDecision::ImportFull;
    }
    // Zone execution must not activate a hardfork before L1. Wait whenever the prospective Zone
    // block is ahead of the latest queued L1 header, but allow L1 to be ahead while the Zone
    // imports the remaining pre-fork prefix under its currently active rules.
    if zone_hardfork > l1_tip_hardfork {
        return TempoImportDecision::WaitForHardforkMatch;
    }

    // During backfill, the subscriber announces its finalized target before filling the queue.
    // Until the announced target is visible, every queued header may be checkpointed because a
    // later header is known to exist for the required full block. Once the target is queued,
    // reserve it while the subscriber checks whether finalized advanced again. Only a stable
    // target may become the operational import.
    let target_is_visible = finalized_target.is_some_and(|target| {
        queued_headers
            .last()
            .is_some_and(|header| header.number() >= target.number)
    });
    let reserve_for_full = finalized_target.is_none() || target_is_visible;
    let checkpoint_count = queued_headers
        .len()
        .saturating_sub(usize::from(reserve_for_full))
        .min(zone_primitives::constants::MAX_TEMPO_HEADERS_PER_ZONE_BLOCK)
        // Never reserve a queue front from an older hardfork for a full import under newer Zone
        // rules. This also closes the small race where the hardfork successor is appended between
        // the bounded queue snapshot and tip read.
        .max(usize::from(first_l1_hardfork < zone_hardfork));
    if checkpoint_count == 0 {
        if target_is_visible && finalized_target.is_some_and(|target| !target.ready) {
            TempoImportDecision::WaitForFinalizedTarget
        } else {
            TempoImportDecision::ImportFull
        }
    } else {
        TempoImportDecision::ImportCheckpoints(checkpoint_count)
    }
}

/// Select a Zone timestamp that preserves the L1 lower bound without backdating user activity.
fn zone_timestamp_millis(
    l1_timestamp_millis: u64,
    parent_timestamp_millis: u64,
    wall_clock_timestamp_millis: u64,
) -> u64 {
    l1_timestamp_millis
        .max(wall_clock_timestamp_millis)
        .max(parent_timestamp_millis)
}

/// Sets `rejected` on every virtual deposit whose originator or resolved recipient the allowlist
/// does not admit, so `advanceTempo` refunds it. `read` reads committed zone storage at the parent
/// block, which is what `advanceTempo` (the block's first call) sees. Deposits the inbox refunds on
/// its own (unresolvable address) are only checked by originator. Returns the number rejected.
fn reject_unlisted_virtual(
    allowlist: &DepositAllowlist,
    portal: Address,
    queued_deposits: &mut [zone_l1::abi::QueuedDeposit],
) -> eyre::Result<usize> {
    let zone_id = zone_precompiles::address_registry::zone_id(portal);
    let inbox = zone_precompiles::inbox::ZoneInbox::new();
    let mut rejected = 0;
    for queued in queued_deposits {
        if queued.depositType != zone_l1::abi::DepositType::ZoneVirtual {
            continue;
        }
        let deposit = <zone_l1::abi::VirtualDeposit as alloy_sol_types::SolValue>::abi_decode(
            &queued.depositData,
        )
        .wrap_err("decode queued virtual deposit")?;
        // The same lookup `advanceTempo` runs, read from the parent block it executes on.
        let recipient = inbox
            .resolve_virtual_deposit(zone_id, deposit.destination, false)
            .map_err(|err| eyre::eyre!("resolve virtual deposit: {err:?}"))?
            .ok()
            .map(|resolved| resolved.recipient);
        if !allowlist.admits(deposit.originator, recipient) {
            queued.rejected = true;
            rejected += 1;
        }
    }
    Ok(rejected)
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy_primitives::U256;
    use alloy_rpc_types_engine::{ForkchoiceUpdated, PayloadId, PayloadStatus, PayloadStatusEnum};
    use commonware_cryptography::{Signer as _, ed25519::PrivateKey};
    use reth_chainspec::EthChainSpec as _;
    use reth_node_api::{BeaconEngineMessage, OnForkChoiceUpdated};
    use reth_payload_builder::{EthBuiltPayload, PayloadServiceCommand};
    use reth_primitives_traits::{RecoveredBlock, SealedBlock};
    use std::{
        collections::VecDeque,
        sync::atomic::{AtomicBool, Ordering},
    };
    use tempo_chainspec::hardfork::TempoHardfork;
    use tempo_payload_types::{EncodedBlock, TempoBuiltPayload};
    use tempo_primitives::TempoTxEnvelope;
    use test_case::{test_case, test_matrix};
    use tokio::sync::{mpsc, oneshot};
    use zone_chainspec::test_utils::set_tempo_fork;
    use zone_p2p::LeadershipState;

    /// An L1 state provider backed by a mock with no answers: any L1 read fails.
    fn mock_l1_state() -> L1StateProvider {
        use alloy_provider::{Provider as _, ProviderBuilder, mock::Asserter};
        L1StateProvider::new_raw(
            zone_l1::state::L1StateProviderConfig::default(),
            zone_l1::L1StateCache::default(),
            ProviderBuilder::new_with_network::<tempo_alloy::TempoNetwork>()
                .connect_mocked_client(Asserter::new())
                .erased(),
            tokio::runtime::Handle::current(),
        )
    }

    mod virtual_allowlist {
        use super::*;
        use alloy_sol_types::SolValue as _;
        use tempo_contracts::zones::ZoneDepositAddress;
        use zone_l1::abi::{DepositType, QueuedDeposit, VirtualDeposit};

        const KEY: B256 = B256::repeat_byte(0x5a);
        const LISTED: Address = Address::repeat_byte(0xa1);
        const UNLISTED: Address = Address::repeat_byte(0xb2);

        /// Runs `f` with key version 1 initialized and master IDs 0 → LISTED, 1 → UNLISTED.
        fn with_zone_state<R>(f: impl FnOnce() -> R) -> R {
            crate::test_utils::with_address_key(KEY, || {
                let mut registry = zone_precompiles::address_registry::ZoneAddressRegistry::new();
                registry
                    .register_master(0, LISTED, Address::ZERO, B256::ZERO)
                    .unwrap();
                registry
                    .register_master(0, UNLISTED, Address::ZERO, B256::ZERO)
                    .unwrap();
                f()
            })
        }

        fn address(master_id: u32) -> Address {
            let mut plaintext = [0u8; 6];
            plaintext[..4].copy_from_slice(&master_id.to_be_bytes());
            ZoneDepositAddress {
                zone_id: 0,
                version: 1,
                ciphertext: zone_precompiles::ff1::encrypt(&KEY.0, 1, 0, plaintext).into(),
            }
            .encode()
        }

        fn queued(originator: Address, destination: Address) -> QueuedDeposit {
            QueuedDeposit {
                depositType: DepositType::ZoneVirtual,
                rejected: false,
                depositData: VirtualDeposit {
                    token: Address::repeat_byte(0x20),
                    originator,
                    amount: 1,
                    destination,
                    hasMemo: false,
                    memo: B256::ZERO,
                }
                .abi_encode()
                .into(),
            }
        }

        #[test]
        fn flags_virtual_deposits_with_an_unlisted_originator_or_recipient() {
            let dir = tempfile::tempdir().unwrap();
            let allowlist = DepositAllowlist::load(
                dir.path().join("deposit-allowlist.json"),
                crate::deposit_allowlist::DepositAllowlistAdmin {
                    address: Address::repeat_byte(0xad),
                    zone_chain_id: 1,
                },
            )
            .unwrap();
            allowlist.replace(vec![LISTED]).unwrap();

            let mut deposits = vec![
                queued(LISTED, address(0)),   // listed → listed: credited
                queued(UNLISTED, address(0)), // unlisted originator
                queued(LISTED, address(1)),   // unlisted recipient
                queued(LISTED, address(7)),   // unregistered master: the inbox refunds it
                queued(UNLISTED, address(7)), // unresolvable, but unlisted originator
            ];
            let rejected = with_zone_state(|| {
                reject_unlisted_virtual(&allowlist, Address::ZERO, &mut deposits)
            })
            .unwrap();
            assert_eq!(rejected, 3);
            assert_eq!(
                deposits.iter().map(|d| d.rejected).collect::<Vec<_>>(),
                vec![false, true, true, false, true]
            );
        }

        #[test]
        fn uninitialized_allowlist_flags_nothing() {
            let dir = tempfile::tempdir().unwrap();
            let allowlist = DepositAllowlist::load(
                dir.path().join("deposit-allowlist.json"),
                crate::deposit_allowlist::DepositAllowlistAdmin {
                    address: Address::repeat_byte(0xad),
                    zone_chain_id: 1,
                },
            )
            .unwrap();
            let mut deposits = vec![queued(UNLISTED, address(1))];
            let rejected = with_zone_state(|| {
                reject_unlisted_virtual(&allowlist, Address::ZERO, &mut deposits)
            })
            .unwrap();
            assert_eq!(rejected, 0);
            assert!(!deposits[0].rejected);
        }
    }

    #[test]
    fn zone_timestamp_uses_l1_timestamp_as_a_lower_bound() {
        assert_eq!(zone_timestamp_millis(2_000, 999, 1_500), 2_000);
    }

    #[test]
    fn zone_timestamp_uses_wall_clock_during_catch_up() {
        assert_eq!(zone_timestamp_millis(1_000, 999, 2_000), 2_000);
    }

    #[test]
    fn zone_timestamp_allows_parent_timestamp_when_catching_up_in_same_millisecond() {
        assert_eq!(zone_timestamp_millis(1_000, 2_000, 2_000), 2_000);
    }

    #[test_case(1_000, 800, 1_300 => Some(Duration::from_millis(500)))]
    #[test_case(1_000, 800, 1_800 => None)]
    #[test_case(1_000, 800, 2_000 => None)]
    #[test_case(5_000, 800, 1_000 => Some(Duration::from_millis(800)))]
    #[test_case(1_000, 0, 1_000 => None)]
    fn seal_wait_counts_from_the_anchor_timestamp(
        anchor_timestamp_millis: u64,
        seal_after_anchor_millis: u64,
        now_millis: u128,
    ) -> Option<Duration> {
        seal_wait(
            anchor_timestamp_millis,
            Duration::from_millis(seal_after_anchor_millis),
            now_millis,
        )
    }

    /// Zone block 2 holding `transactions`, built on `parent`.
    fn built_payload(
        parent: &SealedHeader<TempoHeader>,
        transactions: Vec<TempoTxEnvelope>,
    ) -> TempoBuiltPayload {
        let senders = vec![Address::ZERO; transactions.len()];
        let block = SealedBlock::seal_slow(tempo_primitives::Block {
            header: TempoHeader {
                inner: alloy_consensus::Header {
                    parent_hash: parent.hash(),
                    number: 2,
                    timestamp: 100,
                    ..Default::default()
                },
                ..Default::default()
            },
            body: tempo_primitives::BlockBody {
                transactions,
                ..Default::default()
            },
        });
        let recovered = Arc::new(RecoveredBlock::new_sealed(block, senders));
        let executed = reth_payload_primitives::BuiltPayloadExecutedBlock {
            recovered_block: recovered.clone(),
            execution_output: Default::default(),
            hashed_state: Default::default(),
            trie_updates: Default::default(),
        };
        TempoBuiltPayload::new(
            EthBuiltPayload::new(recovered, U256::ZERO, None, None),
            Some(executed),
            Duration::ZERO,
            Duration::ZERO,
            0,
            EncodedBlock::default(),
        )
    }

    /// Resolving the job drops a rebuild still in flight, so it can return an older rebuild than
    /// the one already served as unsealed receipts. The engine submits the published rebuild, and
    /// stops serving it once the block is canonical.
    #[tokio::test]
    async fn seal_submits_the_published_rebuild_over_an_older_resolved_one() {
        let parent = header(1, 99);
        let anchor = SealedHeader::seal_slow(TempoHeader {
            inner: alloy_consensus::Header {
                parent_hash: B256::repeat_byte(0x99),
                number: 100,
                timestamp: 100,
                ..Default::default()
            },
            ..Default::default()
        });
        let queue = DepositQueue::default();
        let tracker = L1BlockTracker::default();
        assert!(queue.enqueue_sealed(anchor.clone(), Default::default()));
        tracker.record(anchor.num_hash()).unwrap();
        let available = AvailableTempoImport {
            l1_block: queue.peek().unwrap(),
            checkpoint_headers: Vec::new(),
            wall_clock_timestamp_millis: 100_000,
        };

        let tx = TempoTxEnvelope::Legacy(alloy_consensus::Signed::new_unhashed(
            alloy_consensus::TxLegacy::default(),
            alloy_primitives::Signature::test_signature(),
        ));
        let tx_hash = *alloy_consensus::transaction::TxHashRef::tx_hash(&tx);
        let resolved = built_payload(&parent, Vec::new());
        let published = built_payload(&parent, vec![tx]);
        let published_hash = published.block().hash();
        let open_block = OpenBlock::default();
        assert!(open_block.publish(100, &published));

        let (to_engine, mut engine_rx) = mpsc::unbounded_channel();
        let (to_builder, mut builder_rx) = mpsc::unbounded_channel();
        let mut engine = ZoneEngine::new(
            Arc::new(t13_spec(0)),
            ConsensusEngineHandle::new(to_engine),
            PayloadBuilderHandle::new(to_builder),
            queue.clone(),
            tracker,
            parent.clone(),
            Address::ZERO,
            EncryptionKeyRing::default(),
            Address::ZERO,
            mock_l1_state(),
            None,
        )
        .with_open_block(open_block.clone(), Duration::ZERO);

        let execution_layer = async {
            let Some(BeaconEngineMessage::ForkchoiceUpdated {
                payload_attrs: Some(_),
                tx,
                ..
            }) = engine_rx.recv().await
            else {
                panic!("expected a payload-building forkchoice update");
            };
            let (id_tx, id_rx) = oneshot::channel();
            id_tx.send(Ok(PayloadId::new([1; 8]))).unwrap();
            tx.send(Ok(OnForkChoiceUpdated::updated_with_pending_payload_id(
                PayloadStatus::from_status(PayloadStatusEnum::Valid),
                id_rx,
            )))
            .unwrap();

            let Some(PayloadServiceCommand::Resolve(_, _, tx)) = builder_rx.recv().await else {
                panic!("expected the payload job to be resolved");
            };
            assert!(
                tx.send(Some(Box::pin(std::future::ready(Ok(resolved)))))
                    .is_ok()
            );
            let Some(BeaconEngineMessage::NewPayload { payload, tx, .. }) = engine_rx.recv().await
            else {
                panic!("expected newPayload");
            };
            tx.send(Ok(PayloadStatus::from_status(PayloadStatusEnum::Valid)))
                .unwrap();
            let Some(BeaconEngineMessage::ForkchoiceUpdated {
                payload_attrs: None,
                tx,
                ..
            }) = engine_rx.recv().await
            else {
                panic!("expected the canonicalizing forkchoice update");
            };
            tx.send(Ok(OnForkChoiceUpdated::valid(PayloadStatus::from_status(
                PayloadStatusEnum::Valid,
            ))))
            .unwrap();
            payload.block.hash()
        };
        let stop = CancellationToken::new();
        let (result, submitted) = tokio::time::timeout(Duration::from_secs(5), async {
            tokio::join!(engine.advance(available, &stop), execution_layer)
        })
        .await
        .expect("engine handshake must finish");

        result.unwrap();
        assert_eq!(submitted, published_hash);
        assert_eq!(engine.last_header.hash(), published_hash);
        assert_eq!(open_block.transaction(tx_hash), None);
    }

    fn t13_spec(activation: u64) -> ZoneChainSpec {
        let mut genesis = tempo_chainspec::spec::DEV.genesis().clone();
        set_tempo_fork(&mut genesis, TempoHardfork::T13, activation);
        genesis.config.chain_id =
            zone_primitives::constants::zone_chain_id(tempo_chainspec::spec::DEV.chain_id(), 1)
                .unwrap();
        ZoneChainSpec::from_genesis(genesis).unwrap()
    }

    fn header(number: u64, timestamp: u64) -> SealedHeader<TempoHeader> {
        SealedHeader::seal_slow(TempoHeader {
            inner: alloy_consensus::Header {
                number,
                timestamp,
                ..Default::default()
            },
            ..Default::default()
        })
    }

    fn finalized_target(number: u64, ready: bool) -> Option<FinalizedTarget> {
        Some(FinalizedTarget { number, ready })
    }

    #[test_matrix([false, true], [PayloadStatusEnum::Valid, PayloadStatusEnum::Syncing])]
    #[tokio::test]
    async fn canonicalization_precedes_recovery_progress(
        checkpoint_only: bool,
        canonical_status: PayloadStatusEnum,
    ) {
        let outgoing = PrivateKey::from_seed(1).public_key();
        let incoming = PrivateKey::from_seed(2).public_key();
        let applied_anchor = if checkpoint_only { 98 } else { 99 };
        let parent = header(1, applied_anchor);
        let first = header(99, 99);
        let anchor = SealedHeader::seal_slow(TempoHeader {
            inner: alloy_consensus::Header {
                parent_hash: first.hash(),
                number: 100,
                timestamp: 100,
                ..Default::default()
            },
            ..Default::default()
        });
        let schedule = LeadershipSchedule::seeded(LeadershipState::new(1, outgoing, 0));
        schedule.record_applied_anchor(applied_anchor);
        assert!(schedule.install_forced_recovery(2, incoming.clone(), parent.hash(), 99));
        assert!(
            schedule
                .publish(LeadershipState::new(2, incoming.clone(), 100))
                .unwrap()
        );
        let recovery = schedule.forced_recovery().unwrap();
        assert_eq!(recovery.portal_activation_tempo_block, Some(100));
        let applied_epoch = schedule.locally_applied_epoch();
        let changed = schedule.subscribe();

        let queue = DepositQueue::default();
        let tracker = L1BlockTracker::default();
        if checkpoint_only {
            assert!(queue.enqueue_sealed(first.clone(), Default::default()));
            tracker.record(first.num_hash()).unwrap();
        }
        assert!(queue.enqueue_sealed(anchor.clone(), Default::default()));
        tracker.record(anchor.num_hash()).unwrap();
        let queued_anchor = queue.peek().unwrap().header.num_hash();
        let observations = [99, 100].map(|number| tracker.observed_hash(number));
        let available = AvailableTempoImport {
            l1_block: queue.peek().unwrap(),
            checkpoint_headers: if checkpoint_only {
                vec![first, anchor.clone()]
            } else {
                Vec::new()
            },
            wall_clock_timestamp_millis: 100_000,
        };
        let built_block = SealedBlock::seal_slow(tempo_primitives::Block {
            header: TempoHeader {
                inner: alloy_consensus::Header {
                    parent_hash: parent.hash(),
                    number: 2,
                    timestamp: 100,
                    ..Default::default()
                },
                ..Default::default()
            },
            body: Default::default(),
        });
        let built_header = built_block.sealed_header().clone();
        let payload = TempoBuiltPayload::new(
            EthBuiltPayload::new(
                Arc::new(RecoveredBlock::new_sealed(built_block, Vec::new())),
                U256::ZERO,
                None,
                None,
            ),
            None,
            Duration::ZERO,
            Duration::ZERO,
            0,
            EncodedBlock::default(),
        );
        let (to_engine, mut engine_rx) = mpsc::unbounded_channel();
        let (to_builder, mut builder_rx) = mpsc::unbounded_channel();
        let mut engine = ZoneEngine::new(
            Arc::new(t13_spec(0)),
            ConsensusEngineHandle::new(to_engine),
            PayloadBuilderHandle::new(to_builder),
            queue.clone(),
            tracker.clone(),
            parent.clone(),
            Address::ZERO,
            EncryptionKeyRing::default(),
            Address::ZERO,
            mock_l1_state(),
            None,
        )
        .with_production_permit(ProductionPermit::new(schedule.clone(), incoming.clone()));

        let execution_layer = async {
            let Some(BeaconEngineMessage::ForkchoiceUpdated {
                state,
                payload_attrs: Some(_),
                tx,
                ..
            }) = engine_rx.recv().await
            else {
                panic!("expected a payload-building forkchoice update");
            };
            assert_eq!(state, ForkchoiceState::same_hash(parent.hash()));
            let payload_id = PayloadId::new([1; 8]);
            let (id_tx, id_rx) = oneshot::channel();
            id_tx.send(Ok(payload_id)).unwrap();
            tx.send(Ok(OnForkChoiceUpdated::updated_with_pending_payload_id(
                PayloadStatus::from_status(PayloadStatusEnum::Valid),
                id_rx,
            )))
            .unwrap();

            let Some(PayloadServiceCommand::Resolve(id, kind, tx)) = builder_rx.recv().await else {
                panic!("expected the built payload to be resolved");
            };
            assert_eq!(id, payload_id);
            assert_eq!(kind, PayloadKind::WaitForPending);
            assert!(
                tx.send(Some(Box::pin(std::future::ready(Ok(payload)))))
                    .is_ok()
            );
            let Some(BeaconEngineMessage::NewPayload { tx, .. }) = engine_rx.recv().await else {
                panic!("expected newPayload before canonicalization");
            };
            tx.send(Ok(PayloadStatus::from_status(PayloadStatusEnum::Valid)))
                .unwrap();

            let Some(BeaconEngineMessage::ForkchoiceUpdated {
                state,
                payload_attrs: None,
                tx,
                ..
            }) = engine_rx.recv().await
            else {
                panic!("expected the canonicalizing forkchoice update");
            };
            assert_eq!(state, ForkchoiceState::same_hash(built_header.hash()));

            // Withhold the FCU reply: the controller still reads the previous checkpoint here.
            let before_fcu = (
                schedule.forced_recovery(),
                changed.has_changed().unwrap(),
                queue.peek().map(|block| block.header.num_hash()),
                [99, 100].map(|number| tracker.observed_hash(number)),
                schedule.locally_applied_epoch(),
                schedule.leader_for(99).unwrap().leader,
            );
            tx.send(Ok(OnForkChoiceUpdated::valid(PayloadStatus::from_status(
                canonical_status.clone(),
            ))))
            .unwrap();
            before_fcu
        };
        let stop = CancellationToken::new();
        let (result, (pending_recovery, notified, queued, observed, epoch, leader)) =
            tokio::time::timeout(Duration::from_secs(5), async {
                tokio::join!(engine.advance(available, &stop), execution_layer)
            })
            .await
            .expect("engine handshake must finish");

        // Assert after replying, so the VALID case also proves that FCU succeeds.
        assert_eq!(pending_recovery, Some(recovery.clone()));
        assert!(
            !notified,
            "recovery must not wake the controller before FCU"
        );
        assert_eq!(queued, Some(queued_anchor));
        assert_eq!(observed, observations);
        assert_eq!(epoch, applied_epoch);
        assert_eq!(leader, incoming);

        if canonical_status == PayloadStatusEnum::Valid {
            result.unwrap();
            assert_eq!(engine.last_header, built_header);
            assert!(queue.peek().is_none());
            assert_eq!(
                [99, 100].map(|number| tracker.observed_hash(number)),
                [None, None]
            );
            assert_eq!(schedule.forced_recovery(), None);
            assert_eq!(schedule.locally_applied_epoch(), Some(2));
            assert!(changed.has_changed().unwrap());
        } else {
            assert_eq!(
                result.unwrap_err().to_string(),
                format!(
                    "Invalid fork choice update {:?}: {:?}",
                    ForkchoiceState::same_hash(built_header.hash()),
                    ForkchoiceUpdated::new(PayloadStatus::from_status(canonical_status)),
                )
            );
            assert_eq!(engine.last_header, parent);
            assert_eq!(queue.peek().unwrap().header.num_hash(), queued_anchor);
            assert_eq!(
                [99, 100].map(|number| tracker.observed_hash(number)),
                observations
            );
            assert_eq!(schedule.forced_recovery(), Some(recovery));
            assert_eq!(schedule.locally_applied_epoch(), applied_epoch);
            assert!(!changed.has_changed().unwrap());
        }
    }

    #[test]
    fn checkpoint_import_stops_at_each_leadership_boundary() {
        let outgoing = PrivateKey::from_seed(1).public_key();
        let incoming = PrivateKey::from_seed(2).public_key();
        let schedule = LeadershipSchedule::seeded(LeadershipState::new(1, outgoing.clone(), 0));
        schedule
            .publish(LeadershipState::new(2, incoming.clone(), 100))
            .unwrap();
        schedule
            .publish(LeadershipState::new(3, outgoing.clone(), 105))
            .unwrap();
        let outgoing_permit = ProductionPermit::new(schedule.clone(), outgoing);
        let incoming_permit = ProductionPermit::new(schedule, incoming);
        let mut available = AvailableTempoImport {
            l1_block: L1BlockDeposits {
                header: header(90, 90),
                events: Default::default(),
            },
            checkpoint_headers: (90..=110).map(|number| header(number, number)).collect(),
            wall_clock_timestamp_millis: SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_millis()
                .try_into()
                .unwrap(),
        };

        // B cannot skip A's unimported prefix, even though the queued tip belongs to A again.
        assert_eq!(
            available.apply_permit(&incoming_permit),
            Some(EngineExit::Demoted {
                tempo_anchor: 90,
                epoch: 1,
            })
        );
        assert_eq!(available.checkpoint_headers.len(), 21);
        assert_eq!(available.apply_permit(&outgoing_permit), None);
        assert_eq!(available.checkpoint_headers.len(), 10);
        assert_eq!(available.checkpoint_headers.last().unwrap().number(), 99);

        // After A's prefix is canonical, only B can produce the next checkpoint batch.
        available.l1_block.header = header(100, 100);
        available.checkpoint_headers = (100..=110).map(|number| header(number, number)).collect();
        assert_eq!(
            available.apply_permit(&outgoing_permit),
            Some(EngineExit::Demoted {
                tempo_anchor: 100,
                epoch: 2,
            })
        );
        assert_eq!(available.checkpoint_headers.len(), 11);
        assert_eq!(available.apply_permit(&incoming_permit), None);
        assert_eq!(available.checkpoint_headers.len(), 5);
        assert_eq!(available.checkpoint_headers.last().unwrap().number(), 104);

        // Once A owns the entire suffix, batching can proceed without truncation.
        available.l1_block.header = header(105, 105);
        available.checkpoint_headers = (105..=110).map(|number| header(number, number)).collect();
        assert_eq!(available.apply_permit(&outgoing_permit), None);
        assert_eq!(available.checkpoint_headers.len(), 6);
    }

    #[test]
    fn uninitialized_leadership_fences_checkpoint_import() {
        let permit = ProductionPermit::new(
            LeadershipSchedule::uninitialized(),
            PrivateKey::from_seed(1).public_key(),
        );
        let mut available = AvailableTempoImport {
            l1_block: L1BlockDeposits {
                header: header(90, 90),
                events: Default::default(),
            },
            checkpoint_headers: vec![header(90, 90), header(91, 91)],
            wall_clock_timestamp_millis: SystemTime::now()
                .duration_since(SystemTime::UNIX_EPOCH)
                .unwrap()
                .as_millis() as u64,
        };
        assert_eq!(
            available.apply_permit(&permit),
            Some(EngineExit::Fenced { tempo_anchor: 90 })
        );
        assert_eq!(available.checkpoint_headers.len(), 2);
    }

    #[test]
    fn t13_boundary_waits_for_l1_then_checkpoints_the_t12_prefix() {
        let spec = t13_spec(100);
        let t12 = header(1, 99);
        let t13 = header(2, 100);

        assert_eq!(
            tempo_import_decision(
                &spec,
                std::slice::from_ref(&t12),
                &t12,
                None,
                finalized_target(1, true),
                98_000,
                100_000
            ),
            TempoImportDecision::WaitForHardforkMatch
        );
        // A full lookahead of T12 headers: finalized L1 observed outside the queue proves activation.
        assert_eq!(
            tempo_import_decision(
                &spec,
                std::slice::from_ref(&t12),
                &t12,
                Some(100),
                finalized_target(2, false),
                98_000,
                100_000
            ),
            TempoImportDecision::ImportCheckpoints(1)
        );
        assert_eq!(
            tempo_import_decision(
                &spec,
                std::slice::from_ref(&t12),
                &t13,
                None,
                None,
                98_000,
                100_000,
            ),
            TempoImportDecision::ImportCheckpoints(1)
        );
        assert_eq!(
            tempo_import_decision(
                &spec,
                &[t12, t13.clone()],
                &t13,
                None,
                finalized_target(2, false),
                98_000,
                100_000,
            ),
            TempoImportDecision::ImportCheckpoints(1)
        );
        assert_eq!(
            tempo_import_decision(
                &spec,
                std::slice::from_ref(&t13),
                &t13,
                None,
                finalized_target(2, true),
                99_000,
                100_000
            ),
            TempoImportDecision::ImportFull
        );
    }

    #[test]
    fn pre_t13_zone_block_imports_the_t12_front_normally() {
        let spec = t13_spec(100);
        let t12 = header(1, 99);
        assert_eq!(
            tempo_import_decision(
                &spec,
                std::slice::from_ref(&t12),
                &t12,
                None,
                finalized_target(1, true),
                98_000,
                99_000
            ),
            TempoImportDecision::ImportFull
        );
    }

    #[test]
    fn hardfork_gate_does_not_wait_when_l1_is_ahead_of_the_zone() {
        let spec = t13_spec(100);
        let t12 = header(1, 99);
        let t13 = header(2, 100);

        assert_eq!(
            tempo_import_decision(
                &spec,
                &[t12],
                &t13,
                None,
                finalized_target(2, true),
                98_000,
                99_000,
            ),
            TempoImportDecision::ImportFull
        );
    }

    #[test]
    fn checkpoint_batching_uses_announced_finalized_target() {
        let spec = t13_spec(100);

        // Backfill has announced 100 missing blocks, but only the first is verified and queued.
        // It must remain a checkpoint-only import instead of becoming a premature full block.
        let first = header(100, 100);
        assert_eq!(
            tempo_import_decision(
                &spec,
                std::slice::from_ref(&first),
                &first,
                None,
                finalized_target(199, false),
                99_000,
                100_000,
            ),
            TempoImportDecision::ImportCheckpoints(1)
        );

        // Once all 100 are queued, reserve the target header for the full operational import and
        // fold the preceding 99 headers into one checkpoint-only block.
        let headers = (100..=199)
            .map(|number| header(number, number))
            .collect::<Vec<_>>();
        assert_eq!(
            tempo_import_decision(
                &spec,
                &headers,
                headers.last().unwrap(),
                None,
                finalized_target(199, false),
                99_000,
                100_000,
            ),
            TempoImportDecision::ImportCheckpoints(99)
        );

        let target = header(199, 199);
        assert_eq!(
            tempo_import_decision(
                &spec,
                std::slice::from_ref(&target),
                &target,
                None,
                finalized_target(199, false),
                99_000,
                100_000,
            ),
            TempoImportDecision::WaitForFinalizedTarget
        );
        assert_eq!(
            tempo_import_decision(
                &spec,
                std::slice::from_ref(&target),
                &target,
                None,
                finalized_target(199, true),
                99_000,
                100_000,
            ),
            TempoImportDecision::ImportFull
        );
    }

    struct PausedDrain {
        pending: VecDeque<u64>,
        advanced: Vec<u64>,
        first_started: Option<oneshot::Sender<()>>,
        release_first: Option<oneshot::Receiver<()>>,
        /// Blocks (by value) the permit rejects, with the exit it produces.
        denied: Vec<(u64, EngineExit)>,
        portal_paused: Arc<AtomicBool>,
    }

    impl AvailableBlockDrain for PausedDrain {
        type Block = u64;

        fn next_available(&self) -> eyre::Result<Option<Self::Block>> {
            Ok(self.pending.front().copied())
        }

        fn apply_permit(&self, block: &mut Self::Block) -> Option<EngineExit> {
            self.denied
                .iter()
                .find(|(denied, _)| *denied == *block)
                .map(|(_, exit)| exit.clone())
        }

        fn production_paused(&self) -> bool {
            self.portal_paused.load(Ordering::Relaxed)
        }

        async fn advance_one(
            &mut self,
            block: Self::Block,
            _stop: &CancellationToken,
        ) -> eyre::Result<()> {
            if let Some(started) = self.first_started.take() {
                let _ = started.send(());
                self.release_first
                    .take()
                    .expect("first advance has a release signal")
                    .await
                    .expect("test releases the first advance");
            }

            assert_eq!(self.pending.pop_front(), Some(block));
            self.advanced.push(block);
            Ok(())
        }
    }

    #[tokio::test]
    async fn cancellation_finishes_the_in_flight_block_without_draining_the_backlog() {
        let stop = CancellationToken::new();
        let task_stop = stop.clone();
        let (first_started, started) = oneshot::channel();
        let (release, release_first) = oneshot::channel();
        let mut drain = PausedDrain {
            pending: VecDeque::from([1, 2, 3]),
            advanced: Vec::new(),
            first_started: Some(first_started),
            release_first: Some(release_first),
            denied: Vec::new(),
            portal_paused: Arc::default(),
        };

        let task = tokio::spawn(async move {
            let exit = drain_all_available(&mut drain, &task_stop)
                .await
                .expect("drain succeeds");
            (drain, exit)
        });

        started.await.expect("the first block starts");
        stop.cancel();
        release
            .send(())
            .expect("the first block is still in flight");

        let (drain, exit) = task.await.expect("drain task succeeds");
        assert_eq!(exit, Some(EngineExit::Cancelled));
        assert_eq!(drain.advanced, [1]);
        assert_eq!(drain.pending, [2, 3]);
    }

    #[tokio::test]
    async fn demotion_halts_production_exactly_at_the_activation_boundary() {
        let stop = CancellationToken::new();
        let mut drain = PausedDrain {
            pending: VecDeque::from([1, 2, 3]),
            advanced: Vec::new(),
            first_started: None,
            release_first: None,
            denied: vec![(
                3,
                EngineExit::Demoted {
                    tempo_anchor: 3,
                    epoch: 7,
                },
            )],
            portal_paused: Arc::default(),
        };

        let exit = drain_all_available(&mut drain, &stop)
            .await
            .expect("drain succeeds");
        assert_eq!(
            exit,
            Some(EngineExit::Demoted {
                tempo_anchor: 3,
                epoch: 7,
            })
        );
        // The permitted prefix is produced; the demoted anchor is never consumed.
        assert_eq!(drain.advanced, [1, 2]);
        assert_eq!(drain.pending, [3]);
    }

    #[tokio::test]
    async fn ungoverned_anchor_fences_production() {
        let stop = CancellationToken::new();
        let mut drain = PausedDrain {
            pending: VecDeque::from([5]),
            advanced: Vec::new(),
            first_started: None,
            release_first: None,
            denied: vec![(5, EngineExit::Fenced { tempo_anchor: 5 })],
            portal_paused: Arc::default(),
        };

        let exit = drain_all_available(&mut drain, &stop)
            .await
            .expect("drain succeeds");
        assert_eq!(exit, Some(EngineExit::Fenced { tempo_anchor: 5 }));
        assert!(drain.advanced.is_empty());
        assert_eq!(drain.pending, [5]);
    }

    #[tokio::test]
    async fn portal_pause_finishes_the_in_flight_block_then_retains_the_backlog() {
        let stop = CancellationToken::new();
        let (first_started, started) = oneshot::channel();
        let (release, release_first) = oneshot::channel();
        let portal_paused = Arc::new(AtomicBool::new(false));
        let mut drain = PausedDrain {
            pending: VecDeque::from([1, 2, 3]),
            advanced: Vec::new(),
            first_started: Some(first_started),
            release_first: Some(release_first),
            denied: Vec::new(),
            portal_paused: portal_paused.clone(),
        };

        let task = tokio::spawn(async move {
            let exit = drain_all_available(&mut drain, &stop)
                .await
                .expect("drain succeeds");
            (drain, exit)
        });

        started.await.expect("the first block starts");
        portal_paused.store(true, Ordering::Relaxed);
        release
            .send(())
            .expect("the first block is still in flight");

        // A pause does not stop the engine loop; the backlog stays queued.
        let (mut drain, exit) = task.await.expect("drain task succeeds");
        assert_eq!(exit, None);
        assert_eq!(drain.advanced, [1]);
        assert_eq!(drain.pending, [2, 3]);

        // Resume or expiry clears the gate and the next drain catches up.
        portal_paused.store(false, Ordering::Relaxed);
        let exit = drain_all_available(&mut drain, &CancellationToken::new())
            .await
            .expect("drain succeeds");
        assert_eq!(exit, None);
        assert_eq!(drain.advanced, [1, 2, 3]);
        assert!(drain.pending.is_empty());
    }

    #[test]
    fn production_permit_is_a_single_schedule_lookup() {
        let me = PrivateKey::from_seed(1).public_key();
        let other = PrivateKey::from_seed(2).public_key();
        let schedule = LeadershipSchedule::seeded(LeadershipState::new(1, me.clone(), 0));
        schedule
            .publish(LeadershipState::new(2, other.clone(), 100))
            .unwrap();
        let permit = ProductionPermit::new(schedule, me.clone());

        assert_eq!(permit.check(0), None);
        assert_eq!(permit.check(99), None);
        assert_eq!(
            permit.check(100),
            Some(EngineExit::Demoted {
                tempo_anchor: 100,
                epoch: 2
            })
        );
        assert_eq!(
            permit.check(u64::MAX),
            Some(EngineExit::Demoted {
                tempo_anchor: u64::MAX,
                epoch: 2
            })
        );

        let recovery_schedule = LeadershipSchedule::seeded(LeadershipState::new(7, me, 0));
        assert!(recovery_schedule.install_forced_recovery(
            8,
            other.clone(),
            B256::repeat_byte(0x11),
            51
        ));
        recovery_schedule
            .publish(LeadershipState::new(8, other.clone(), 60))
            .unwrap();
        let recovery_permit = ProductionPermit::new(recovery_schedule, other);
        assert_eq!(
            recovery_permit.check(50),
            Some(EngineExit::Demoted {
                tempo_anchor: 50,
                epoch: 7
            })
        );
        assert_eq!(recovery_permit.check(51), None);
        assert_eq!(recovery_permit.check(59), None);
        assert_eq!(recovery_permit.check(60), None);

        let uninitialized = ProductionPermit::new(
            LeadershipSchedule::uninitialized(),
            PrivateKey::from_seed(1).public_key(),
        );
        assert_eq!(
            uninitialized.check(0),
            Some(EngineExit::Fenced { tempo_anchor: 0 })
        );
    }
}
