//! Tempo's block building and verification.

use std::time::{Duration, Instant};

use alloy_consensus::BlockHeader;
use alloy_primitives::Bytes;
use commonware_codec::{DecodeExt as _, Encode as _, ReadExt as _};
use commonware_consensus::{
    Heightable as _,
    marshal::ancestry::Ancestry,
    simplex::{elector::RoundRobin, scheme::bls12381_threshold::vrf::Scheme, types::Context},
    types::{Epocher as _, FixedEpocher, Height, Round},
};
use commonware_cryptography::{
    Digested, Digestible as _,
    bls12381::{dkg::feldman_desmedt::Output, primitives::variant::MinSig},
    ed25519::PublicKey,
};
use commonware_runtime::{
    Clock, Spawner,
    telemetry::metrics::{Counter, MetricsExt as _},
};
use commonware_utils::SystemTimeExt as _;
use eyre::{OptionExt as _, WrapErr as _, ensure, eyre};
use futures::{FutureExt as _, StreamExt as _, channel::oneshot};
use rand_core::Rng;
use reth_consensus_common::validation::validate_header_extra_data;
use reth_primitives_traits::BlockBody as _;
use tempo_chainspec::TempoHardforks as _;
use tempo_dkg_onchain_artifacts::OnchainDkgOutcome;
use tempo_evm::consensus::TEMPO_MAXIMUM_EXTRA_DATA_SIZE;
use tempo_payload_types::{
    Estimator, ProposalKey, ProposalTiming, TempoPayloadAttributes, ValidationLatencyWorkload,
};
use tempo_primitives::{TempoConsensusContext, TempoHeader};
use tempo_telemetry_util::display_duration;
use tempo_transaction_pool::SpeculationParent;
use tracing::{Level, debug, info, instrument, warn};

use super::parent_state::TempoParentState;
use crate::{
    consensus::{Digest, block::Block},
    epoch::SchemeProvider,
    executor::DeferredCeremonyOutput,
    feed::FeedStateHandle,
};

pub(in crate::consensus) struct Config<TContext> {
    /// Registers the application's metrics; spawns its work.
    pub(in crate::consensus) context: TContext,

    /// This node's ed25519 public key, used to look up the fee recipient from
    /// the validator config v2 contract.
    pub(in crate::consensus) public_key: PublicKey,

    /// The benchmark schedule, if the next leader is known before notarization.
    pub(in crate::consensus) round_robin: Option<RoundRobin>,

    /// Lets the certified feed reuse benchmark proposals by digest.
    pub(in crate::consensus) benchmark_feed: Option<FeedStateHandle>,

    /// Local signing shares and committee order for each active epoch.
    pub(in crate::consensus) scheme_provider: SchemeProvider,

    pub(in crate::consensus) executor: crate::executor::Mailbox,

    pub(in crate::consensus) dkg_manager: crate::dkg::manager::Mailbox,

    /// Reads the part of a boundary block's DKG outcome that comes from the
    /// post-state of its parent.
    pub(in crate::consensus) parent_state: TempoParentState,

    /// Proposal pacing and execution feedback shared with the payload builder.
    pub(in crate::consensus) estimator: Estimator,

    /// The estimator's gauges, shared with [`crate::consensus::estimator::Reporter`].
    pub(in crate::consensus) estimator_metrics: crate::consensus::estimator::Metrics,

    /// The epoch strategy used by tempo, to map block heights to epochs.
    pub(in crate::consensus) epoch_strategy: FixedEpocher,
}

/// Tempo's block builder and verifier, see the module documentation.
#[derive(Clone)]
pub(crate) struct Inner {
    public_key: PublicKey,
    round_robin: Option<RoundRobin>,
    benchmark_feed: Option<FeedStateHandle>,
    scheme_provider: SchemeProvider,
    epoch_strategy: FixedEpocher,
    /// Shared proposal pacing and execution feedback.
    estimator: Estimator,
    estimator_metrics: crate::consensus::estimator::Metrics,

    executor: crate::executor::Mailbox,
    dkg_manager: crate::dkg::manager::Mailbox,
    parent_state: TempoParentState,

    metrics: Metrics,
}

impl Inner {
    pub(in crate::consensus) fn new<TContext: commonware_runtime::Metrics>(
        config: Config<TContext>,
    ) -> Self {
        Self {
            public_key: config.public_key,
            round_robin: config.round_robin,
            benchmark_feed: config.benchmark_feed,
            scheme_provider: config.scheme_provider,
            epoch_strategy: config.epoch_strategy,
            estimator: config.estimator,
            estimator_metrics: config.estimator_metrics,
            executor: config.executor,
            dkg_manager: config.dkg_manager,
            parent_state: config.parent_state,
            metrics: Metrics::init(&config.context),
        }
    }

    /// Builds a block on `parent` through the executor and paces its return.
    #[instrument(
        skip_all,
        fields(
            epoch = %context.round.epoch(),
            view = %context.round.view(),
            parent.view = %context.parent.0,
            parent.digest = %context.parent.1,
            parent.height = %parent.height(),
        ),
        err(level = Level::WARN),
    )]
    async fn build<TContext: Clock + Spawner>(
        &self,
        runtime: &TContext,
        context: Context<Digest, PublicKey>,
        parent: &Digested<Block>,
        propose_start: Instant,
    ) -> eyre::Result<Block> {
        self.executor
            .report_pending_head(context.round, context.parent)?;

        // After a skipped term, epoch change or restart we may not have predicted
        // this parent. The pool ignores repeats of the same sealed block.
        self.speculate_on(parent.inner(), runtime.current().epoch_millis());

        let Context {
            round,
            leader,
            parent: (parent_view, parent_digest),
        } = context;

        let (extra_data, ceremony_output) = if self.is_boundary(parent.height().next()) {
            // The boundary block carries the DKG outcome. Consensus supplies
            // the ceremony output, and the payload builder fills in the rest
            // from the parent state.
            //
            // The DKG actor reads no chain state, so it starts on the
            // ceremony output now, while the executor works on the parent.
            let ceremony = self.dkg_manager.subscribe_dkg_ceremony(parent.clone());
            (
                Bytes::default(),
                Some(deferred_ceremony_output(parent.digest(), ceremony)),
            )
        } else {
            // Regular block: try to include DKG dealer log.
            let extra_data = match self.dkg_manager.get_dealer_log(round.epoch()).await {
                Err(error) => {
                    warn!(
                        %error,
                        "failed getting signed dealer log for current epoch \
                        because actor dropped response channel",
                    );
                    Bytes::default()
                }
                Ok(None) => Bytes::default(),
                Ok(Some(log)) => {
                    info!(
                        "received signed dealer log; will include in payload \
                            builder attributes"
                    );
                    log.encode().into()
                }
            };
            (extra_data, None)
        };

        // The proposal window opens at the clock reading the header timestamp is taken
        // from: block times are measured between header timestamps, so pacing from any
        // earlier instant would charge the preparation above twice, here and in the
        // previous proposer's network sample.
        let window_opened = Instant::now();
        let mut epoch_millis = runtime.current().epoch_millis();

        // Use current timestamp but make sure that if parent's timestamp is in the future, we account for that.
        if epoch_millis <= parent.inner().timestamp_millis() {
            self.metrics.parent_ahead_of_local_time.metric().inc();
            epoch_millis = parent.inner().timestamp_millis() + 1
        };

        // Match the stamped header so a lagging local clock does not inflate network samples.
        let window_opened_millis = epoch_millis;
        let (timestamp, timestamp_millis_part) = (epoch_millis / 1000, epoch_millis % 1000);

        let consensus_context = Some(TempoConsensusContext {
            epoch: round.epoch().get(),
            view: round.view().get(),
            parent_view: parent_view.get(),
            proposer: crate::utils::public_key_to_tempo_primitive(&leader),
        });

        let proposer_public_key = crate::utils::public_key_to_b256(&self.public_key);
        // Charge preparation only through the peer-timeout cap, not twice to
        // adjacent proposers' windows.
        let proposal_budget = self.estimator.start_proposal(
            window_opened,
            window_opened.saturating_duration_since(propose_start),
        );
        let return_budget = proposal_budget.return_budget();
        let build_budget = return_budget.saturating_sub(window_opened.elapsed());
        let mut attrs = TempoPayloadAttributes::new(
            Some(proposer_public_key),
            timestamp,
            timestamp_millis_part,
            extra_data,
            consensus_context,
        )
        .with_payload_build_budget(build_budget);
        // Never predict across a committee change. The checked proposal is
        // still announced below, including when early preparation was skipped.
        let height = parent.height().next();
        if self.round_robin.is_some()
            && !self.is_boundary(height)
            && height
                .get()
                .checked_add(1)
                .is_some_and(|next| !self.is_boundary(Height::new(next)))
            && self.leads_child(round, height)
        {
            attrs.local_child_clock = Some(window_opened);
        }

        // Subscribe to the payload build. The executor owns the build job
        // and runs it to completion; dropping the receiver (for example
        // because the proposal was cancelled) tells it that the payload is
        // no longer wanted.
        let payload_build_start = Instant::now();
        let payload = self
            .executor
            .build_proposal(
                Context {
                    round,
                    leader,
                    parent: (parent_view, parent_digest),
                },
                attrs,
                ceremony_output,
            )?
            .await
            .wrap_err(
                "executor dropped the payload channel: the build failed (the \
                executor logs the cause) or the executor shut down",
            )?;

        let payload_build_elapsed = payload_build_start.elapsed();
        let payload_validation_work_elapsed = payload.validation_work_duration;
        let validation_latency_elapsed = payload.validation_latency_duration;
        let proposal = payload.block;
        proposal.prepare_broadcast(runtime);
        if self.leads_child(round, proposal.height()) {
            self.speculate_on(&proposal, runtime.current().epoch_millis());
        }
        let proposal_elapsed = window_opened.elapsed();
        // Reserve the full validation estimate when pacing an early-finished proposal.
        let return_after = return_budget.saturating_sub(validation_latency_elapsed);
        let return_delay = return_after.saturating_sub(proposal_elapsed);
        // Sample eligibility follows the builder's capped replay reserve, so builds that
        // return on its schedule are not mistaken for overruns when validators are slower.
        let sampling_replay_reserve =
            validation_latency_elapsed.min(payload_validation_work_elapsed);
        // Add replay before comparing budgets so a saturated target cannot hide excess work.
        let spent = return_budget.max(proposal_elapsed.saturating_add(sampling_replay_reserve));
        debug!(
            proposal.digest = %proposal.digest(),
            return_budget = %display_duration(return_budget),
            preparation = %display_duration(window_opened.saturating_duration_since(propose_start)),
            proposal_elapsed = %display_duration(proposal_elapsed),
            build_time = %display_duration(payload_build_elapsed),
            payload_validation_work = %display_duration(payload_validation_work_elapsed),
            validation_latency_time = %display_duration(validation_latency_elapsed),
            return_time = %display_duration(return_delay),
            "sleeping before returning proposal"
        );
        runtime
            .sleep(return_after.saturating_sub(window_opened.elapsed()))
            .await;

        // Record both clocks at return; the estimator owns sampling eligibility.
        let recorded = self.estimator.on_proposal_returned(
            Instant::now(),
            proposal_budget,
            ProposalTiming {
                key: ProposalKey {
                    epoch: round.epoch().get(),
                    view: round.view().get(),
                },
                window_opened_millis,
                returned_millis: runtime.current().epoch_millis(),
                elapsed: spent,
            },
        );
        if !recorded {
            debug!(
                proposal.digest = %proposal.digest(),
                overrun = %display_duration(spent.saturating_sub(return_budget)),
                "proposal overran its return budget; taking no network sample"
            );
        }

        self.estimator_metrics
            .observe(&self.estimator.snapshot(Instant::now()));

        Ok(proposal)
    }

    /// Warm only the next view. The incoming leader starts on the outgoing
    /// leader's last proposal, not at the start of the outgoing term.
    fn leads_child(&self, round: Round, height: Height) -> bool {
        self.round_robin.as_ref().is_some_and(|elector| {
            self.scheme_provider
                .leads_child(elector, round, self.is_boundary(height))
        })
    }

    /// Start preparing a child while this proposal is being broadcast or verified.
    fn speculate_on(&self, block: &Block, observed_millis: u64) {
        let data = block.execution_data();
        self.parent_state.node.pool.speculate_on(SpeculationParent {
            block: data.block,
            access_list: data.block_access_list,
            proposer: crate::utils::public_key_to_b256(&self.public_key),
            observed_millis,
        });
    }

    /// Returns whether T15 is active at `timestamp`, in seconds. From T15,
    /// execution checks the DKG outcome of a boundary block against the
    /// parent state, consensus compares only the ceremony output, and the
    /// outcome must take up all of the block's extra data.
    fn is_t15(&self, timestamp: u64) -> bool {
        self.parent_state
            .node
            .chain_spec()
            .tempo_hardfork_at(timestamp)
            .is_t15()
    }

    /// Returns whether the block at `height` is the last block of its epoch,
    /// which carries the DKG outcome.
    fn is_boundary(&self, height: Height) -> bool {
        self.epoch_strategy
            .containing(height)
            .expect("epoch strategy is for all heights")
            .last()
            == height
    }

    /// Checks the DKG data in the `extra_data` of a proposal's header before
    /// it is handed to the execution layer. Commonware's `Deferred` wrapper
    /// already checked the consensus context the header claims.
    ///
    /// For a boundary block, this only decodes the DKG outcome and returns it.
    /// [`Self::verify_boundary_outcome`] compares it after execution.
    #[instrument(skip_all, err(Display))]
    async fn verify_header(
        &self,
        block: &Block,
        context: &Context<Digest, PublicKey>,
    ) -> eyre::Result<Option<OnchainDkgOutcome>> {
        let round = context.round;
        let proposer = &context.leader;

        if self.is_boundary(block.height()) {
            let proposed_outcome =
                read_boundary_outcome(block.header(), self.is_t15(block.header().timestamp()))
                    .wrap_err(
                        "failed decoding extra data header as DKG ceremony \
                        outcome; cannot verify end of epoch block",
                    )?;
            return Ok(Some(proposed_outcome));
        }

        if !block.header().extra_data().is_empty() {
            let bytes = block.header().extra_data().clone();
            let dealer = match self
                .dkg_manager
                .verify_dealer_log(round.epoch(), block.header().timestamp(), bytes)
                .await
            {
                Ok(dealer) => dealer.ok_or_eyre("invalid DKG dealer log")?,
                Err(reason) => {
                    warn!(%reason, "DKG dealer log verification unavailable; abstaining");
                    return std::future::pending().await;
                }
            };
            ensure!(
                &dealer == proposer,
                "proposer `{proposer}` is not the dealer `{dealer}` of the dealing \
                in the block",
            );
        }

        Ok(None)
    }

    /// Checks that a boundary block contains the DKG outcome that this node
    /// calculates for the block's `parent`.
    ///
    /// The DKG actor gives the ceremony output, and the rest of the outcome is
    /// read from the parent's state. The engine has that state once it has
    /// executed the boundary block, also when the parent is on a fork that is
    /// not canonical. So call this only after the executor has accepted the
    /// boundary block. If this node cannot calculate the outcome, that says
    /// nothing about the block. The future then stays pending and the vote is
    /// not cast.
    ///
    /// `ceremony` is the request for the ceremony output on `parent`.
    #[instrument(skip_all, err(Display))]
    async fn verify_boundary_outcome(
        &self,
        parent: &Block,
        ceremony: oneshot::Receiver<Output<MinSig, PublicKey>>,
        proposed_outcome: &OnchainDkgOutcome,
    ) -> eyre::Result<()> {
        info!("verifying that the boundary block contains the correct DKG outcome");
        let output = match ceremony.await {
            Ok(output) => output,
            Err(reason) => {
                warn!(%reason, "DKG ceremony output unavailable; abstaining");
                return std::future::pending().await;
            }
        };
        let our_outcome =
            match self
                .parent_state
                .boundary_outcome(&self.epoch_strategy, parent, output)
            {
                Ok(outcome) => outcome,
                Err(reason) => {
                    warn!(%reason, "DKG outcome unavailable; abstaining");
                    return std::future::pending().await;
                }
            };
        if &our_outcome != proposed_outcome {
            // Emit the log here so that it's structured. The error would be annoying to read.
            warn!(
                our.epoch = %our_outcome.epoch,
                our.players = ?our_outcome.players(),
                our.next_players = ?our_outcome.next_players(),
                our.sharing = ?our_outcome.sharing(),
                our.is_next_full_dkg = ?our_outcome.is_next_full_dkg,
                proposed.epoch = %proposed_outcome.epoch,
                proposed.players = ?proposed_outcome.players(),
                proposed.next_players = ?proposed_outcome.next_players(),
                proposed.sharing = ?proposed_outcome.sharing(),
                proposed.is_next_full_dkg = ?proposed_outcome.is_next_full_dkg,
                "our public dkg outcome does not match what's stored \
                in the block",
            );
            return Err(eyre!(
                "our public dkg outcome does not match what's \
                stored in the block header extra_data field; they must \
                match so that the end-of-block is valid",
            ));
        }
        Ok(())
    }

    /// From T15, checks that the boundary block carries the DKG ceremony
    /// output this node calculates for its parent. Execution has already
    /// checked the rest of the outcome against the parent state.
    ///
    /// If this node cannot calculate the output, that says nothing about the
    /// block. The future then stays pending and the vote is not cast.
    ///
    /// `ceremony` is the request for the ceremony output on the parent.
    #[instrument(skip_all, err(Display))]
    async fn verify_boundary_output(
        &self,
        ceremony: oneshot::Receiver<Output<MinSig, PublicKey>>,
        proposed_outcome: &OnchainDkgOutcome,
    ) -> eyre::Result<()> {
        info!("verifying that the boundary block contains the correct DKG ceremony output");
        let output = match ceremony.await {
            Ok(output) => output,
            Err(reason) => {
                warn!(%reason, "DKG ceremony output unavailable; abstaining");
                return std::future::pending().await;
            }
        };
        ensure!(
            output == proposed_outcome.output,
            "our DKG ceremony output does not match the one stored in the \
            block header extra_data field",
        );
        Ok(())
    }
}

impl<TContext> commonware_consensus::Application<TContext> for Inner
where
    TContext: Rng + Spawner + commonware_runtime::Metrics + Clock,
{
    type SigningScheme = Scheme<PublicKey, MinSig>;
    type Context = Context<Digest, PublicKey>;
    type Block = Block;
    type Input = ();

    /// Builds a block on the parent the wrapper resolved. A build that fails
    /// skips the proposal; the executor logs the cause.
    async fn propose(
        &mut self,
        (runtime, context): (TContext, Self::Context),
        mut ancestry: impl Ancestry<Block>,
        (): (),
    ) -> Option<Digested<Block>> {
        let propose_start = Instant::now();
        let parent = ancestry.next().await?;
        match self.build(&runtime, context, &parent, propose_start).await {
            Ok(block) => {
                let digest = block.digest();
                info!(proposal.digest = %digest, "constructed proposal");
                let proposal = Digested::precomputed(block, digest);
                if let Some(feed) = &self.benchmark_feed {
                    feed.remember_proposal(&proposal);
                }
                Some(proposal)
            }
            Err(_logged) => None,
        }
    }

    /// Decides whether this node votes for the block. The wrapper has already
    /// checked that the block belongs to the round's epoch and extends the
    /// context's parent. A verdict the executor cannot reach leaves the vote
    /// uncast: the future stays pending until consensus cancels it.
    #[instrument(
        skip_all,
        fields(
            epoch = %context.round.epoch(),
            view = %context.round.view(),
            parent.view = %context.parent.0,
            parent.digest = %context.parent.1,
            proposer = %context.leader,
            digest = tracing::field::Empty,
        ),
    )]
    async fn verify(
        &mut self,
        (runtime, context): (TContext, Self::Context),
        mut ancestry: impl Ancestry<Block>,
    ) -> bool {
        // The consensus parent remains a convergence target even if this
        // proposal's header is invalid or its verification cannot complete
        // with our current local state.
        if let Err(error) = self
            .executor
            .report_pending_head(context.round, context.parent)
        {
            warn!(%error, "executor could not record the consensus parent; abstaining");
            return std::future::pending().await;
        }

        let Some(block) = ancestry.next().await else {
            warn!("ancestry ended before yielding the block to verify; abstaining");
            return std::future::pending().await;
        };
        tracing::Span::current().record("digest", tracing::field::display(block.digest()));

        // Only a boundary block needs its parent. The DKG actor reads no chain
        // state, so it can work on the ceremony output of a boundary block
        // while the header is checked and the block is executed.
        let boundary = if self.is_boundary(block.height()) {
            let Some(parent) = ancestry.next().await else {
                warn!("ancestry ended before yielding the parent; abstaining");
                return std::future::pending().await;
            };
            let ceremony = self.dkg_manager.subscribe_dkg_ceremony(parent.clone());
            Some((parent, ceremony))
        } else {
            None
        };

        let proposed_outcome = match self.verify_header(block.inner(), &context).await {
            Ok(proposed_outcome) => proposed_outcome,
            Err(reason) => {
                warn!(%reason, "header could not be verified; failing block");
                return false;
            }
        };

        // Without the sidecar the proposed post-state only exists once execution
        // completes. Announcing it before then loses a round on StateForHashNotFound.
        let leads_child = self.leads_child(context.round, block.height());
        let early = block.inner().has_access_list();
        if leads_child && early {
            self.speculate_on(block.inner(), runtime.current().epoch_millis());
        }
        match self.executor.verify_block(context, block.clone()).await {
            Ok(Some(duration)) => {
                if leads_child && !early {
                    self.speculate_on(block.inner(), runtime.current().epoch_millis());
                }
                self.estimator.on_block_verified(
                    block.height().get(),
                    ValidationLatencyWorkload::new(
                        block.inner().block().gas_used(),
                        block.inner().block().body().transaction_count(),
                    ),
                    duration,
                );
                // The EL has checked timestamp encoding and parent ordering.
                // Only the local clock gates voting: this delays
                // certification, while notarization may happen earlier.
                wait_until_timestamp(&runtime, block.inner().timestamp_millis()).await;
            }
            Ok(None) => return false,
            Err(error) => {
                warn!(%error, "executor could not verify the block; abstaining");
                return std::future::pending().await;
            }
        }

        // Only a boundary block carries a DKG outcome. Compare it after
        // `verify_block`: our outcome reads the parent's state, which the
        // engine has only once it has executed the block.
        let verified = match proposed_outcome {
            None => true,
            Some(outcome) => {
                let (parent, ceremony) =
                    boundary.expect("`verify_header` decodes an outcome only for a boundary block");
                if self.is_t15(block.inner().header().timestamp()) {
                    // Execution has checked the rest of the outcome against
                    // the parent state.
                    self.verify_boundary_output(ceremony, &outcome)
                        .await
                        .is_ok()
                } else {
                    self.verify_boundary_outcome(parent.inner(), ceremony, &outcome)
                        .await
                        .is_ok()
                }
            }
        };
        if verified && let Some(feed) = &self.benchmark_feed {
            feed.remember_proposal(&block);
        }
        verified
    }
}

/// Decodes the DKG outcome in a boundary block's `extra_data` after checking its size.
/// (+T15) With `strict`, the outcome must take up all of the extra data.
fn read_boundary_outcome(header: &TempoHeader, strict: bool) -> eyre::Result<OnchainDkgOutcome> {
    validate_header_extra_data(header, TEMPO_MAXIMUM_EXTRA_DATA_SIZE)?;
    let mut extra_data = commonware_codec::Copying(header.extra_data().as_ref());
    let outcome = if strict {
        OnchainDkgOutcome::decode(extra_data)?
    } else {
        OnchainDkgOutcome::read(&mut extra_data)?
    };
    Ok(outcome)
}

/// Waits for a validated block's timestamp without making a validity decision.
async fn wait_until_timestamp(runtime: &impl Clock, timestamp: u64) {
    while runtime.current().epoch_millis() < timestamp {
        runtime
            .sleep_until(std::time::UNIX_EPOCH + Duration::from_millis(timestamp))
            .await;
    }
}

#[derive(Clone)]
struct Metrics {
    parent_ahead_of_local_time: Counter,
}

impl Metrics {
    fn init<TContext: commonware_runtime::Metrics>(context: &TContext) -> Self {
        Self {
            parent_ahead_of_local_time: context.counter(
                "parent_ahead_of_local_time",
                "number of times the parent block timestamp was ahead of local time when proposing",
            ),
        }
    }
}

/// Defers the DKG ceremony output on the parent `parent_digest` until the
/// executor has delivered that parent. The payload builder fills in the rest
/// of the boundary block's outcome from the parent state.
///
/// `ceremony` is the request for the ceremony output on that parent.
fn deferred_ceremony_output(
    parent_digest: Digest,
    ceremony: oneshot::Receiver<Output<MinSig, PublicKey>>,
) -> DeferredCeremonyOutput {
    DeferredCeremonyOutput::new(move |parent| {
        async move {
            ensure!(
                parent.digest() == parent_digest,
                "the executor built on `{}`, but the DKG ceremony was requested \
                for `{parent_digest}`",
                parent.digest(),
            );
            let output = ceremony
                .await
                .wrap_err("failed getting public dkg ceremony outcome")?;
            info!(
                output.network_identity = %output.public().public(),
                output.dealers = ?output.dealers(),
                output.players = ?output.players(),
                "received DKG ceremony output; will include in payload builder attributes",
            );
            Ok(output)
        }
        .boxed()
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use commonware_runtime::{Runner as _, deterministic};
    use reth_consensus::ConsensusError;

    #[test_case::test_case(false ; "pre-T15")]
    #[test_case::test_case(true ; "T15")]
    fn boundary_outcome_rejects_oversized_extra_data(strict: bool) {
        let header = TempoHeader {
            inner: alloy_consensus::Header {
                extra_data: vec![0; TEMPO_MAXIMUM_EXTRA_DATA_SIZE + 1].into(),
                ..Default::default()
            },
            ..Default::default()
        };
        let err = read_boundary_outcome(&header, strict).unwrap_err();
        assert!(
            matches!(
                err.downcast_ref(),
                Some(ConsensusError::ExtraDataExceedsMax { .. })
            ),
            "unexpected error: {err:?}"
        );
    }

    #[test]
    fn future_header_waits_for_local_clock_before_certification() {
        deterministic::Runner::default().start(|context| async move {
            let now = context.current().epoch_millis();
            let mut verification = std::pin::pin!(wait_until_timestamp(&context, now + 100));
            assert!(verification.as_mut().now_or_never().is_none());
            context.sleep(Duration::from_millis(99)).await;
            assert!(verification.as_mut().now_or_never().is_none());
            context.sleep(Duration::from_millis(1)).await;
            verification.await;
            // A validator whose clock has caught up reaches the same verdict.
            assert!(
                wait_until_timestamp(&context, now + 100)
                    .now_or_never()
                    .is_some()
            );
        });
    }
}
