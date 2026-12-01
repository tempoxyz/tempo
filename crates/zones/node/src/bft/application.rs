//! The zone application simplex drives through marshal.
//!
//! The term leader builds each block exactly as [`ZoneEngine`] does, every voter validates it
//! like a follower importing a peer block, and blocks become canonical, with their deposit queue
//! work and proofs, only once marshal reports them finalized.
//!
//! Blocks above the finalized tip are only executed. Building or validating on such a parent
//! applies its unfinalized ancestors' Tempo imports to a copy of the deposit queue, so the live
//! queue follows finalized blocks alone.

use std::{num::NonZeroUsize, sync::Arc, time::Duration};

use alloy_consensus::BlockHeader as _;
use alloy_eips::NumHash;
use alloy_primitives::Address;
use alloy_rpc_types_engine::ForkchoiceState;
use commonware_actor::Feedback;
use commonware_consensus::{
    Heightable as _, Reporter,
    marshal::{Identifier, Update, ancestry::Ancestry},
    simplex::types::Context,
};
use commonware_cryptography::{Digested, ed25519::PublicKey};
use commonware_utils::{Acknowledgement as _, acknowledgement::Exact};
use eyre::{OptionExt as _, WrapErr as _};
use futures::StreamExt as _;
use parking_lot::Mutex;
use reth_node_api::{ConsensusEngineHandle, PayloadTypes as _};
use reth_payload_builder::PayloadBuilderHandle;
use reth_payload_primitives::BuiltPayload as _;
use reth_primitives_traits::SealedBlock;
use std::time::SystemTime;
use tempo_evm::consensus::validate_body_against_header;
use tokio::sync::mpsc;
use tracing::{debug, info, warn};
use zone_chainspec::ZoneChainSpec;
use zone_l1::{
    DepositQueue, EncryptionKeyRing, L1BlockTracker, TempoStateExt as _, state::L1StateProvider,
};
use zone_p2p::{LeadershipSchedule, LeadershipState};
use zone_payload::ZonePayloadTypes;
use zone_sequencer::{ProofCollectorHandle, ZoneSequencerProvider};

use super::{
    block::{Block, Digest},
    engine::{Leaders, Mailbox, Scheme},
};
use crate::{
    deposit_allowlist::DepositAllowlist,
    engine::{AvailableBlockDrain as _, ZoneEngine, ZoneStateReader},
    follower::{
        DecodedTempoImport, decode_advance_tempo, reconcile_canonical_import,
        validate_block_timestamp, validate_full_portal_inputs, validate_l1_checkpoint_range,
    },
};

/// How often a waiting proposal or verification looks again.
const RETRY_INTERVAL: Duration = Duration::from_millis(100);

/// Everything the application reads and drives on the local node.
pub(crate) struct Config<P> {
    pub(crate) provider: P,
    pub(crate) chain_spec: Arc<ZoneChainSpec>,
    pub(crate) engine: ConsensusEngineHandle<ZonePayloadTypes>,
    pub(crate) payload_builder: PayloadBuilderHandle<ZonePayloadTypes>,
    /// Deposit queue that follows finalized blocks.
    pub(crate) deposit_queue: DepositQueue,
    pub(crate) l1_block_tracker: L1BlockTracker,
    pub(crate) encryption_keys: EncryptionKeyRing,
    pub(crate) portal_address: Address,
    pub(crate) l1_state: L1StateProvider,
    /// Receives the fees of blocks this node proposes.
    pub(crate) fee_recipient: Address,
    pub(crate) deposit_allowlist: Option<DepositAllowlist>,
    pub(crate) zone_state: ZoneStateReader,
    /// Persists each finalized block's witness before it becomes canonical.
    pub(crate) proof_collector: Option<ProofCollectorHandle>,
    /// Published with the proposer of each finalized block, which makes it the leader for
    /// settlement, transaction forwarding, and role status.
    pub(crate) schedule: LeadershipSchedule,
}

/// The marshal-standard application of one zone member.
pub(crate) struct ZoneApplication<P> {
    inner: Arc<Inner<P>>,
}

struct Inner<P> {
    config: Config<P>,
    leaders: Leaders,
    marshal: Mailbox,
    /// Last finalized block whose import the live deposit queue reflects.
    finalized: Mutex<NumHash>,
    finalized_blocks: mpsc::Sender<(Digested<Block>, Exact)>,
}

/// Why a proposal is not voted for.
enum Rejection {
    /// The proposal can never become valid on its parent.
    Invalid(eyre::Report),
    /// The verdict depends on local state that may still change.
    Retry(eyre::Report),
}

impl<P> Clone for ZoneApplication<P> {
    fn clone(&self) -> Self {
        Self {
            inner: self.inner.clone(),
        }
    }
}

impl<P> ZoneApplication<P>
where
    P: ZoneSequencerProvider + Send + Sync,
{
    /// Creates the application and the task that applies finalized blocks.
    ///
    /// The canonical head is taken as the finalized tip, since only finalized blocks are
    /// canonicalized. `max_pending_acks` must match marshal's.
    pub(crate) fn new(
        config: Config<P>,
        leaders: Leaders,
        max_pending_acks: NonZeroUsize,
        marshal: Mailbox,
    ) -> eyre::Result<(
        Self,
        impl Future<Output = eyre::Result<()>> + Send + 'static,
    )> {
        let head = config.provider.best_block_number()?;
        let head = config
            .provider
            .sealed_header(head)?
            .ok_or_eyre("canonical head header is missing")?
            .num_hash();
        let (finalized_blocks, finalized_rx) = mpsc::channel(max_pending_acks.get());
        let application = Self {
            inner: Arc::new(Inner {
                config,
                leaders,
                marshal,
                finalized: Mutex::new(head),
                finalized_blocks,
            }),
        };
        let task = application.clone().apply_finalized(finalized_rx);
        Ok((application, task))
    }

    async fn apply_finalized(
        self,
        mut blocks: mpsc::Receiver<(Digested<Block>, Exact)>,
    ) -> eyre::Result<()> {
        while let Some((block, ack)) = blocks.recv().await {
            self.apply_finalized_block(block.inner()).await?;
            ack.acknowledge();
        }
        eyre::bail!("marshal stopped reporting finalized blocks")
    }

    /// Makes a finalized block canonical, filling any gap from marshal's archive first.
    ///
    /// Marshal delivers at least once, and after a restart it may resume above the local head
    /// when the execution layer lost unpersisted blocks.
    async fn apply_finalized_block(&self, block: &Block) -> eyre::Result<()> {
        let config = &self.inner.config;
        let number = block.height().get();
        let finalized = *self.inner.finalized.lock();
        if number <= finalized.number {
            let canonical = config
                .provider
                .sealed_header(number)?
                .ok_or_eyre("canonical header below the finalized tip is missing")?
                .hash();
            eyre::ensure!(
                canonical == block.sealed_block().hash(),
                "finalized block {number} conflicts with local canonical block {canonical}"
            );
            return Ok(());
        }
        for height in finalized.number + 1..number {
            let missing = self
                .inner
                .marshal
                .get_block(Identifier::Height(
                    commonware_consensus::types::Height::new(height),
                ))
                .await
                .ok_or_else(|| eyre::eyre!("marshal has no finalized block at height {height}"))?;
            self.canonicalize(missing.inner()).await?;
        }
        self.canonicalize(block).await
    }

    async fn canonicalize(&self, block: &Block) -> eyre::Result<()> {
        let config = &self.inner.config;
        let sealed = block.sealed_block();
        let (number, hash) = (sealed.number(), sealed.hash());
        let finalized = *self.inner.finalized.lock();
        eyre::ensure!(
            sealed.parent_hash() == finalized.hash,
            "finalized block {number} does not extend the finalized tip {}",
            finalized.hash
        );
        let import = decode_advance_tempo(sealed)?;
        let anchor = last_anchor(&import);
        config.l1_block_tracker.wait_for(anchor).await?;

        let status = config
            .engine
            .new_payload(ZonePayloadTypes::block_to_payload(sealed.clone(), None))
            .await?;
        eyre::ensure!(
            status.is_valid(),
            "execution rejected finalized block {number} ({hash}): {status:?}"
        );
        if let Some(collector) = &config.proof_collector {
            collector
                .collect_for_import(number, hash, sealed.timestamp())
                .await
                .wrap_err_with(|| format!("collect proofs for finalized block {number}"))?;
        }
        let forkchoice = config
            .engine
            .fork_choice_updated(ForkchoiceState::same_hash(hash), None)
            .await?;
        eyre::ensure!(
            forkchoice.is_valid(),
            "execution rejected forkchoice for finalized block {number}: {forkchoice:?}"
        );

        {
            // Held across both updates so a proposal never copies the queue of one block
            // together with the finalized tip of another.
            let mut finalized = self.inner.finalized.lock();
            reconcile_canonical_import(&config.deposit_queue, &import)
                .wrap_err_with(|| format!("advance the deposit queue past block {number}"))?;
            *finalized = NumHash::new(number, hash);
        }
        config.l1_block_tracker.prune_through(anchor.number);

        // Blocks finalized only as ancestors of a later finalization carry no certificate, so
        // their proposer is unknown. Leadership then changes at the next certified block.
        if let Some(finalization) = self.inner.marshal.get_finalization(block.height()).await {
            let leader = self.inner.leaders.leader(finalization.proposal.round);
            publish_leader(&config.schedule, leader, import.leader_anchor()?)?;
        }
        config.schedule.record_applied_anchor(anchor.number);
        info!(target: "zone::consensus", number, ?hash, "Applied finalized zone block");
        Ok(())
    }

    /// Builds a block on `parent` once the deposit queue has a Tempo import for it.
    async fn build(
        &self,
        parent: &Digested<Block>,
        ancestry: impl Ancestry<Block>,
    ) -> eyre::Result<Block> {
        let config = &self.inner.config;
        let unfinalized = self.unfinalized_imports(parent, ancestry).await?;
        let parent = parent.inner().sealed_block();
        let finalized = self.inner.finalized.lock().hash;
        // The allowlist reads zone state at the parent, which must be canonical for that.
        let forkchoice = ForkchoiceState {
            head_block_hash: parent.hash(),
            safe_block_hash: finalized,
            finalized_block_hash: finalized,
        };
        let status = config.engine.fork_choice_updated(forkchoice, None).await?;
        eyre::ensure!(
            status.is_valid(),
            "execution rejected the proposal parent: {status:?}"
        );

        loop {
            if !config.l1_block_tracker.portal_paused() {
                let engine = ZoneEngine::new(
                    config.chain_spec.clone(),
                    config.engine.clone(),
                    config.payload_builder.clone(),
                    self.queue_after(&unfinalized)?,
                    config.l1_block_tracker.clone(),
                    parent.sealed_header().clone(),
                    config.fee_recipient,
                    config.encryption_keys.clone(),
                    config.portal_address,
                    config.l1_state.clone(),
                    None,
                )
                .with_deposit_allowlist(config.deposit_allowlist.clone())
                .with_zone_state(config.zone_state.clone())
                .with_finalized_hash(finalized);
                if let Some(available) = engine.next_available()? {
                    let built = engine.build(available).await?;
                    let block = built.payload.block().clone();
                    self.execute(&block)
                        .await
                        .map_err(|rejection| match rejection {
                            Rejection::Invalid(err) | Rejection::Retry(err) => err,
                        })?;
                    return Ok(Block::new(block));
                }
            }
            tokio::select! {
                () = config.deposit_queue.notified() => {}
                () = tokio::time::sleep(RETRY_INTERVAL) => {}
            }
        }
    }

    /// Validates `block` on `parent` like a follower importing a peer block, then executes it.
    async fn check_proposal(
        &self,
        block: &Digested<Block>,
        parent: &Digested<Block>,
        ancestry: impl Ancestry<Block>,
    ) -> Result<(), Rejection> {
        let config = &self.inner.config;
        let sealed = block.inner().sealed_block();
        let number = sealed.number();
        let import = decode_advance_tempo(sealed).map_err(Rejection::Invalid)?;
        let checkpoint = self.tempo_checkpoint(parent).map_err(Rejection::Retry)?;
        validate_l1_checkpoint_range(import.headers(), checkpoint.number, checkpoint.hash, number)
            .map_err(Rejection::Invalid)?;
        let anchor = last_anchor(&import);
        config
            .l1_block_tracker
            .wait_for(anchor)
            .await
            .map_err(Rejection::Invalid)?;

        let unfinalized = self
            .unfinalized_imports(parent, ancestry)
            .await
            .map_err(Rejection::Retry)?;
        let queue = self.queue_after(&unfinalized).map_err(Rejection::Invalid)?;
        if let DecodedTempoImport::Full {
            deposits,
            enabled_tokens,
            ..
        } = &import
        {
            validate_full_portal_inputs(&queue, anchor, deposits, enabled_tokens)
                .map_err(Rejection::Invalid)?;
        }
        validate_body_against_header(sealed.body(), sealed.header())
            .map_err(|err| Rejection::Invalid(err.into()))?;
        // A block from a fast clock becomes valid once the local clock catches up.
        validate_block_timestamp(sealed.header().timestamp_millis(), SystemTime::now())
            .map_err(Rejection::Retry)?;
        self.execute(sealed).await
    }

    async fn execute(&self, block: &SealedBlock<tempo_primitives::Block>) -> Result<(), Rejection> {
        let status = self
            .inner
            .config
            .engine
            .new_payload(ZonePayloadTypes::block_to_payload(block.clone(), None))
            .await
            .map_err(|err| Rejection::Retry(err.into()))?;
        if status.is_valid() {
            Ok(())
        } else if status.is_invalid() {
            Err(Rejection::Invalid(eyre::eyre!(
                "execution rejected block {}: {status:?}",
                block.number()
            )))
        } else {
            Err(Rejection::Retry(eyre::eyre!(
                "execution could not validate block {} yet: {status:?}",
                block.number()
            )))
        }
    }

    /// The Tempo checkpoint after `block`: the last header it imports.
    fn tempo_checkpoint(&self, block: &Digested<Block>) -> eyre::Result<NumHash> {
        let sealed = block.inner().sealed_block();
        if sealed.number() == 0 {
            return Ok(self
                .inner
                .config
                .provider
                .state_by_block_hash(sealed.hash())?
                .tempo_num_hash()?);
        }
        Ok(last_anchor(&decode_advance_tempo(sealed)?))
    }

    /// Decodes the Tempo imports of `tip` and its ancestors above the finalized tip, oldest
    /// first, once the local L1 view has observed each of them.
    ///
    /// `ancestry` yields `tip`'s ancestors, newest first.
    async fn unfinalized_imports(
        &self,
        tip: &Digested<Block>,
        mut ancestry: impl Ancestry<Block>,
    ) -> eyre::Result<Vec<DecodedTempoImport>> {
        let finalized = *self.inner.finalized.lock();
        let mut current = tip.clone();
        let mut imports = Vec::new();
        while current.height().get() > finalized.number {
            imports.push(decode_advance_tempo(current.inner().sealed_block())?);
            current = ancestry
                .next()
                .await
                .ok_or_eyre("ancestry ended above the finalized tip")?;
        }
        eyre::ensure!(
            current.height().get() == finalized.number
                && current.inner().sealed_block().hash() == finalized.hash,
            "block {} does not extend the finalized tip {}",
            current.height(),
            finalized.number
        );
        imports.reverse();
        for import in &imports {
            self.inner
                .config
                .l1_block_tracker
                .wait_for(last_anchor(import))
                .await?;
        }
        Ok(imports)
    }

    /// A copy of the deposit queue with `imports` applied.
    ///
    /// Imports the live queue already applied are reconciled as no-ops, so the finalized tip
    /// may advance after `imports` were collected.
    fn queue_after(&self, imports: &[DecodedTempoImport]) -> eyre::Result<DepositQueue> {
        let queue = self.inner.config.deposit_queue.snapshot();
        for import in imports {
            reconcile_canonical_import(&queue, import)?;
        }
        Ok(queue)
    }
}

impl<E, P> commonware_consensus::Application<E> for ZoneApplication<P>
where
    E: Send,
    P: ZoneSequencerProvider + Send + Sync,
{
    type SigningScheme = Scheme;
    type Context = Context<Digest, PublicKey>;
    type Block = Block;
    type Input = ();

    async fn propose(
        &mut self,
        (_, context): (E, Self::Context),
        mut ancestry: impl Ancestry<Block>,
        (): (),
    ) -> Option<Digested<Block>> {
        let parent = ancestry.next().await?;
        match self.build(&parent, ancestry).await {
            Ok(block) => {
                debug!(target: "zone::consensus", round = %context.round, number = block.height().get(), "Proposed zone block");
                Some(block.into())
            }
            Err(err) => {
                warn!(target: "zone::consensus", round = %context.round, %err, "Failed to build a zone block");
                None
            }
        }
    }

    async fn verify(
        &mut self,
        (_, context): (E, Self::Context),
        ancestry: impl Ancestry<Block>,
    ) -> bool {
        loop {
            let mut attempt = ancestry.clone();
            let (Some(block), Some(parent)) = (attempt.next().await, attempt.next().await) else {
                return false;
            };
            match self.check_proposal(&block, &parent, attempt).await {
                Ok(()) => return true,
                Err(Rejection::Invalid(err)) => {
                    warn!(target: "zone::consensus", round = %context.round, leader = %context.leader, %err, "Rejected zone block proposal");
                    return false;
                }
                Err(Rejection::Retry(err)) => {
                    debug!(target: "zone::consensus", round = %context.round, %err, "Zone block proposal not verifiable yet");
                    tokio::time::sleep(RETRY_INTERVAL).await;
                }
            }
        }
    }
}

impl<P> Reporter for ZoneApplication<P>
where
    P: Send + Sync + 'static,
{
    type Activity = Update<Block, Exact>;

    fn report(&mut self, activity: Self::Activity) -> Feedback {
        let Update::Block(block, ack) = activity else {
            return Feedback::Ok;
        };
        // Marshal hands out at most `max_pending_acks` blocks, so the channel never fills.
        match self.inner.finalized_blocks.try_send((block, ack)) {
            Ok(()) => Feedback::Ok,
            Err(mpsc::error::TrySendError::Full(_)) => {
                tracing::error!(target: "zone::consensus", "Finalized block queue is full");
                Feedback::Backoff
            }
            Err(mpsc::error::TrySendError::Closed(_)) => Feedback::Closed,
        }
    }
}

fn last_anchor(import: &DecodedTempoImport) -> NumHash {
    import
        .headers()
        .last()
        .expect("decoded Tempo imports are nonempty")
        .num_hash()
}

/// Publishes `leader` from `activation` unless it already leads.
///
/// Records count leadership changes on this node, so their epochs are local.
fn publish_leader(
    schedule: &LeadershipSchedule,
    leader: PublicKey,
    activation: u64,
) -> eyre::Result<()> {
    let latest = schedule.latest();
    if latest
        .as_ref()
        .is_some_and(|record| record.leader == leader)
    {
        return Ok(());
    }
    let epoch = latest.map_or(0, |record| record.epoch + 1);
    info!(target: "zone::consensus", %leader, epoch, activation, "Consensus leader changed");
    schedule.publish(LeadershipState::new(epoch, leader, activation))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use commonware_cryptography::{Signer as _, ed25519::PrivateKey};

    fn key(seed: u64) -> PublicKey {
        PrivateKey::from_seed(seed).public_key()
    }

    #[test]
    fn publishes_only_leader_changes_at_their_first_anchor() {
        let schedule = LeadershipSchedule::seeded(LeadershipState::new(0, key(1), 0));

        publish_leader(&schedule, key(1), 10).unwrap();
        assert_eq!(schedule.latest(), Some(LeadershipState::new(0, key(1), 0)));

        publish_leader(&schedule, key(2), 20).unwrap();
        assert_eq!(schedule.leader_for(19).unwrap().leader, key(1));
        assert_eq!(
            schedule.leader_for(20),
            Some(LeadershipState::new(1, key(2), 20))
        );

        publish_leader(&schedule, key(1), 30).unwrap();
        assert_eq!(
            schedule.leader_for(30),
            Some(LeadershipState::new(2, key(1), 30))
        );
    }
}
