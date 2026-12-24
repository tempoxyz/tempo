use alloy_consensus::BlockHeader as _;
use commonware_codec::{Copying, DecodeExt as _, ReadExt as _};
use commonware_consensus::{
    Epochable as _, Heightable as _, marshal,
    simplex::types::Activity,
    types::{Epoch, Epocher as _, Height, Round},
};
use commonware_cryptography::Digested;
use commonware_runtime::{Clock, ContextCell, Metrics, Spawner, Storage, spawn_cell};
use commonware_utils::Acknowledgement as _;
use eyre::{OptionExt as _, Report, WrapErr as _, ensure};
use rand_core::{CryptoRng, Rng};
use tempo_chainspec::NetworkIdentity;
use tempo_dkg_onchain_artifacts::OnchainDkgOutcome;
use tempo_node::rpc::consensus::{CertifiedBlock, Event};
use tokio::{select, sync::mpsc};
use tracing::{debug, info, instrument, warn};

use super::{Config, ExecutionProvider, Mailbox, Marshal, ingress::Message};
use crate::{
    consensus::Block,
    finalization_verifier::{
        CertificateVerificationError, Error as VerificationError, FinalizationVerifier,
    },
    gossip::{Certificate, CertificateError},
    gossip_v2,
};

mod state;

pub(super) use state::State;

#[instrument(skip_all, err)]
pub(super) async fn try_init<TContext, P, M>(
    mut context: TContext,
    config: Config<P, M>,
) -> eyre::Result<super::Initialized<TContext, P, M>>
where
    TContext: Clock + Spawner + Metrics + Storage + CryptoRng,
    P: ExecutionProvider + 'static,
    M: Marshal + 'static,
{
    let state = State::init(context.child("state"), &config.partition_prefix).await?;

    let tip = config
        .finalized_tip
        .as_ref()
        .map(|(height, certificate)| (*height, certificate));

    let network_identity = crate::startup::verify_finalized_tip(
        &mut context,
        &config.network_identity,
        state.identity(),
        tip,
        config.last_finalized_height,
        &config.scheme_provider,
    )?;

    // Marshal resumes from the floor, so bound the floor's epoch like the DKG
    // manager does: an execution layer that lags the floor must not hide it.
    let floor_epoch = config
        .epoch_strategy
        .containing(config.last_finalized_height.next())
        .expect("strategy valid for all heights and epochs")
        .epoch();
    crate::startup::ensure_outcome_within_tip_epoch(floor_epoch, tip.map(|(_, tip)| tip))
        .wrap_err_with(|| {
            format!(
                "the finalized floor at height `{}`",
                config.last_finalized_height
            )
        })?;

    let (tx, rx) = mpsc::unbounded_channel();
    let mailbox = Mailbox(tx);

    // Use the last boundary block available in the execution layer as the
    // trusted starting point.
    //
    // TODO: Provide a certificate with the latest boundary to not just trust
    // but also verify.
    let mut last_finalized_number = config.execution_provider.finalized_block_number()?;
    // The execution layer can be finalized past the consensus tip, such as after
    // restoring a newer execution snapshot. Start no later than the tip epoch's
    // last block so the outcome stays within the epoch after the tip's.
    if let Some((_, tip)) = tip {
        let tip_epoch_last = config
            .epoch_strategy
            .last(tip.proposal.round.epoch())
            .expect("strategy valid for all heights and epochs");
        last_finalized_number = last_finalized_number.min(tip_epoch_last.get());
    }

    let epoch_info = config
        .epoch_strategy
        .containing(Height::new(last_finalized_number))
        .expect("strategy valid for all heights and epochs");

    let (startup_execution_boundary, boundary_outcome_epoch) =
        if epoch_info.last().get() == last_finalized_number {
            (epoch_info.last(), epoch_info.epoch().next())
        } else if let Some(previous) = epoch_info.epoch().previous() {
            (
                config
                    .epoch_strategy
                    .last(previous)
                    .expect("strategy valid for all heights and epochs"),
                epoch_info.epoch(),
            )
        } else {
            (Height::zero(), Epoch::zero())
        };

    let boundary_header = config
        .execution_provider
        .finalized_header_by_number(startup_execution_boundary.get())
        .and_then(|header| header.ok_or_eyre("execution layer did not have header"))
        .wrap_err_with(|| {
            format!(
                "cannot establish baseline - unable to read the header \
                from the last boundary block at height `{startup_execution_boundary}` \
                from the execution layer"
            )
        })?;

    let claimed_epoch =
        OnchainDkgOutcome::read(&mut commonware_codec::Copying(boundary_header.extra_data().as_ref()))
            .wrap_err_with(|| {
                format!(
                    "the last boundary (`{startup_execution_boundary}`) block header did not contain a DKG outcome"
                )
            })?
            .epoch();
    ensure!(
        claimed_epoch == boundary_outcome_epoch,
        "the last boundary (`{startup_execution_boundary}`) contains an outcome for epoch \
         `{claimed_epoch}`, expected epoch `{boundary_outcome_epoch}`",
    );

    let verifier = FinalizationVerifier::new(network_identity, config.epoch_strategy.clone())
        .with_scheme_provider(config.scheme_provider.clone());
    let outcome = verifier
        .decode_dkg_outcome_and_register_boundary(boundary_header.extra_data().as_ref())
        .wrap_err_with(|| {
            format!(
                "the last boundary (`{startup_execution_boundary}`) block header did not contain a DKG outcome"
            )
        })?;

    let actor = Driver {
        context: ContextCell::new(context),
        state,
        config,
        mailbox: rx,
        startup_execution_boundary,
        current_epoch: outcome.epoch(),
        epoch_sync_target: None,
        verifier,
        latest_verified_round: Round::zero(),
    };

    Ok((actor, mailbox))
}

pub(crate) struct Driver<TContext: Clock + Metrics + Storage, P, M> {
    state: State<TContext>,
    context: ContextCell<TContext>,
    config: Config<P, M>,
    mailbox: mpsc::UnboundedReceiver<Message>,
    startup_execution_boundary: Height,
    current_epoch: Epoch,
    epoch_sync_target: Option<Epoch>,
    verifier: FinalizationVerifier,
    latest_verified_round: Round,
}

impl<C, P, M> Driver<C, P, M>
where
    C: Clock + Rng + CryptoRng + Spawner + Metrics + Storage,
    P: ExecutionProvider + 'static,
    M: Marshal + 'static,
{
    pub(crate) fn start(mut self) -> commonware_runtime::Handle<()> {
        spawn_cell!(self.context, self.run())
    }

    async fn run(mut self) {
        if self.install_scheme_for_latest_epoch().await.is_err() {
            return;
        }

        loop {
            select!(
                biased;

                Some(message) = self.mailbox.recv() => {
                    match message {
                        Message::Event(event) => {
                            let Event::Finalized {
                                block: certified, ..
                            } = *event
                            else {
                                continue;
                            };

                            // Emits an event on error.
                            let _: Result<_, _> = self.process_event(certified).await;
                        }
                        Message::Finalized(update) => {
                            if self.process_update(update).await.is_err() {
                                return;
                            }
                        }
                        Message::Certificate { certificate, response } => {
                            let result = self.process_certificate(*certificate).await;
                            let _ = response.send(result);
                        }
                        Message::CertificateV2 { certificate, response } => {
                            let result = self.process_certificate_v2(certificate).await;
                            let _ = response.send(result);
                        }
                    }
                }
            );
        }
    }

    /// Fills in the missing scheme if the execution layer did not persist.
    ///
    /// Only nodes whose consensus state is ahead of the execution layer from
    /// before acknowledgements waited on persistence need this.
    ///
    /// TODO: remove after the next release, as the consensus layer now only
    /// progresses on reth's persistence.
    #[instrument(skip_all, err(Display))]
    async fn install_scheme_for_latest_epoch(&mut self) -> eyre::Result<()> {
        let last_finalized_height = self.config.last_finalized_height;
        let floor_epoch_info = self
            .config
            .epoch_strategy
            .containing(last_finalized_height)
            .expect("strategy is valid for all heights and epochs");

        // A floor inside epoch `E` needs the scheme from `last(E-1)`. A floor at
        // `last(E)` has already processed that boundary and needs the scheme for
        // `E+1` it carries.
        let floor_boundary_height = if floor_epoch_info.last() == last_finalized_height {
            Some(last_finalized_height)
        } else {
            floor_epoch_info.epoch().previous().map(|previous| {
                self.config
                    .epoch_strategy
                    .last(previous)
                    .expect("strategy is valid for all heights and epochs")
            })
        };

        if let Some(last_consensus_boundary) = floor_boundary_height
            && last_consensus_boundary > self.startup_execution_boundary
        {
            let boundary_epoch = self
                .config
                .epoch_strategy
                .containing(last_consensus_boundary)
                .expect("strategy is valid for all heights and epochs")
                .epoch();

            let Some(boundary_block) = self.config.marshal.get_block(last_consensus_boundary).await
            else {
                let execution_boundary = self.startup_execution_boundary;
                warn!(
                    "cannot install scheme; consensus layer boundary `{last_consensus_boundary}` is ahead \
                    of execution layer boundary `{execution_boundary}`, but the consensus layer does not have \
                    the boundary block. The node likely previously skipped \
                    epoch boundaries via the network identity and will continue to try use it to verify finalizations"
                );

                return Ok(());
            };

            let extra_data = boundary_block.inner().header().extra_data();
            let claimed_epoch =
                OnchainDkgOutcome::read(&mut commonware_codec::Copying(extra_data.as_ref()))
                    .wrap_err_with(|| {
                        format!(
                            "the boundary block at height `{last_consensus_boundary}` \
                            contained no or a malformed DKG outcome"
                        )
                    })?
                    .epoch();
            ensure!(
                claimed_epoch == boundary_epoch.next(),
                "the boundary block at height `{last_consensus_boundary}` contains an outcome for \
                 epoch `{claimed_epoch}`, expected the next epoch `{}`",
                boundary_epoch.next(),
            );

            let onchain_outcome = self
                .verifier
                .decode_dkg_outcome_and_register_boundary(extra_data.as_ref())
                .wrap_err_with(|| {
                    format!(
                        "the boundary block at height `{last_consensus_boundary}` \
                        contained no or a malformed DKG outcome"
                    )
                })?;

            self.current_epoch = self.current_epoch.max(onchain_outcome.epoch());
        } else {
            debug!("no gap detected");
        }

        Ok(())
    }

    #[instrument(skip_all, err)]
    async fn observe_boundary_identity(&mut self, outcome: &OnchainDkgOutcome) -> eyre::Result<()> {
        let trusted_identity = self.verifier.network_identity();
        let identity_epoch = self
            .state
            .identity()
            .map_or(trusted_identity.from_epoch, |identity| {
                trusted_identity.from_epoch.max(identity.from_epoch)
            });

        // Scheme registration has already rejected conflicting keys within the same epoch.
        if outcome.epoch >= identity_epoch {
            let identity = NetworkIdentity {
                from_epoch: outcome.epoch().get(),
                identity: *outcome.network_identity(),
            };

            self.state.observe(identity.clone()).await?;

            // Retire the previous fallback in memory too. Otherwise a missing later epoch would
            // still verify against the identity this boundary rotated away from until restart.
            let previous = self.verifier.network_identity().clone();
            if self.verifier.advance_network_identity(identity.clone()) {
                info!(
                    previous_from_epoch = previous.from_epoch,
                    previous_network_identity = %previous.identity,
                    from_epoch = identity.from_epoch,
                    network_identity = %identity.identity,
                    "retired the network identity fallback after an authenticated full DKG rotation",
                );
            }
        }

        Ok(())
    }

    #[instrument(
        skip_all,
        fields(
            height = certified.block.number(),
            digest = %certified.digest,
        ),
        err(Display)
    )]
    async fn process_event(&mut self, certified: CertifiedBlock) -> eyre::Result<()> {
        let finalization = match self
            .verifier
            .decode_and_verify(&mut self.context, &certified)
        {
            Ok(finalization) => finalization,
            Err(
                error @ VerificationError::CertificateVerification(
                    CertificateVerificationError::FallbackVerificationFailed,
                ),
            ) => {
                debug!(%error, "failed to verify finalization certificate");
                let target_epoch = self
                    .config
                    .epoch_strategy
                    .containing(Height::new(certified.block.number()))
                    .expect("strategy valid for all heights and epochs")
                    .epoch();

                if target_epoch > self.current_epoch {
                    self.epoch_sync_target = Some(
                        self.epoch_sync_target
                            .map_or(target_epoch, |pending| pending.max(target_epoch)),
                    );
                    self.hint_current_epoch_boundary().await;
                }
                return Ok(());
            }
            Err(VerificationError::CertificateVerification(
                CertificateVerificationError::Invalid,
            )) => return Ok(()),
            Err(error) => return Err(Report::new(error)),
        };

        let consensus_block = match Block::try_from_execution_block(certified.block) {
            Ok(block) => Digested::from(block),
            Err(error) => {
                warn!(%error, "upstream finalized block failed validation");
                return Ok(());
            }
        };

        let round = finalization.round();
        self.latest_verified_round = self.latest_verified_round.max(round);

        let _ = self.config.marshal.certified(round, consensus_block).await;
        self.config
            .marshal
            .report(Activity::Finalization(finalization))
            .await;

        Ok(())
    }

    /// Decodes a certificate gossiped over `tempo/2` in the layout of its
    /// scheme, verifies it, and applies it if valid.
    ///
    /// Unlike [`Self::process_certificate`], this reports a certificate for a
    /// round that is already verified as [`gossip_v2::CertificateError::Stale`],
    /// because `tempo/2` credits a peer only for a certificate that was checked.
    #[instrument(skip_all, fields(round = %certificate.round()))]
    async fn process_certificate_v2(
        &mut self,
        certificate: gossip_v2::wire::Certificate,
    ) -> eyre::Result<(), gossip_v2::CertificateError> {
        // Every epoch this node can follow uses the threshold scheme, so a
        // certificate of another scheme cannot be the one its epoch needs.
        let certificate = match certificate.scheme() {
            gossip_v2::wire::Scheme::Bls12381Threshold => {
                match Certificate::decode(Copying(certificate.finalization())) {
                    Ok(certificate) => certificate,
                    Err(error) => {
                        debug!(%error, "certificate does not decode in the layout of its scheme");
                        return Err(gossip_v2::CertificateError::Invalid);
                    }
                }
            }
            scheme @ gossip_v2::wire::Scheme::MlDsa65 => {
                debug!(
                    ?scheme,
                    "certificate is of a scheme that no followed epoch uses"
                );
                return Err(gossip_v2::CertificateError::Invalid);
            }
        };

        if certificate.round() <= self.latest_verified_round {
            return Err(gossip_v2::CertificateError::Stale);
        }

        self.process_certificate(certificate)
            .await
            .map_err(|error| match error {
                CertificateError::Invalid => gossip_v2::CertificateError::Invalid,
                CertificateError::NeedsScheme { epoch } => {
                    gossip_v2::CertificateError::NeedsScheme { epoch }
                }
            })
    }

    /// Verifies a gossiped certificate and applies it if valid.
    #[instrument(skip_all, fields(round = %certificate.round(), digest = %certificate.proposal.payload))]
    async fn process_certificate(
        &mut self,
        certificate: Certificate,
    ) -> eyre::Result<(), CertificateError> {
        if certificate.round() <= self.latest_verified_round {
            return Ok(());
        }

        match self
            .verifier
            .verify_certificate(&mut self.context, &certificate)
        {
            Ok(()) => {}
            Err(CertificateVerificationError::Invalid) => {
                debug!(
                    epoch = %certificate.epoch(),
                    digest = %certificate.proposal.payload,
                    "certificate failed verification against a registered scheme",
                );
                return Err(CertificateError::Invalid);
            }
            Err(CertificateVerificationError::IdentityUnavailable { .. }) => {
                return Err(CertificateError::NeedsScheme {
                    epoch: certificate.epoch(),
                });
            }
            Err(CertificateVerificationError::FallbackVerificationFailed) => {
                debug!(
                    epoch = %certificate.epoch(),
                    digest = %certificate.proposal.payload,
                    "certificate failed verification against the network identity fallback",
                );

                let target_epoch = certificate.epoch();
                if target_epoch > self.current_epoch {
                    self.epoch_sync_target = Some(
                        self.epoch_sync_target
                            .map_or(target_epoch, |pending| pending.max(target_epoch)),
                    );

                    self.hint_current_epoch_boundary().await;
                }

                return Err(CertificateError::NeedsScheme {
                    epoch: certificate.epoch(),
                });
            }
        }

        let round = certificate.round();

        self.latest_verified_round = self.latest_verified_round.max(round);

        // Reporting to marshal is the only step. Marshal resolves the block the
        // certificate names, and only once it has durably persisted that pair
        // does it emit a tip update that moves the execution layer's forkchoice.
        self.config
            .marshal
            .report(Activity::Finalization(certificate))
            .await;

        Ok(())
    }

    async fn hint_current_epoch_boundary(&self) {
        // A failed built-in identity may mean it has rotated. Ask marshal for
        // the local epoch boundary, which contains the next scheme. Do not take
        // the height from the certificate because an unauthenticated peer could
        // make the node fetch any height.
        let boundary_height = self
            .config
            .epoch_strategy
            .last(self.current_epoch)
            .expect("strategy is valid for all heights and epochs");

        debug!(
            current_epoch = %self.current_epoch,
            %boundary_height,
            "hinting current epoch boundary after the network identity fallback failed",
        );
        // NOTE: Repeated hints are intentional. The follow resolver coalesces
        // active requests for the same boundary height.
        self.config.marshal.hint_finalized(boundary_height).await;
    }

    #[instrument(skip_all, err)]
    async fn process_update(&mut self, update: marshal::Update<Block>) -> eyre::Result<()> {
        // Marshal sends its startup tip and each finalization it stores. These
        // durable tips recover the latest verified round and provide later progress.
        let (block, ack) = match update {
            marshal::Update::Block(block, ack) => (block, ack),
            marshal::Update::Tip(round, _, _) => {
                self.latest_verified_round = self.latest_verified_round.max(round);
                return Ok(());
            }
        };

        let epoch_info = self
            .config
            .epoch_strategy
            .containing(block.height())
            .expect("strategy valid for all heights");

        if epoch_info.last() == block.height() {
            let onchain_outcome = self
                .verifier
                .decode_dkg_outcome_and_register_boundary(
                    block.inner().header().extra_data().as_ref(),
                )
                .expect("boundary blocks must contain DKG outcomes");

            // Prevent an outcome from advancing the persisted trust anchor to an arbitrary epoch.
            assert_eq!(
                onchain_outcome.epoch(),
                epoch_info.epoch().next(),
                "boundary outcome must describe the next epoch",
            );

            let configured_identity = &self.config.network_identity;
            if onchain_outcome.epoch >= configured_identity.from_epoch
                && configured_identity.identity != *onchain_outcome.network_identity()
            {
                warn!(
                    configured_from_epoch = configured_identity.from_epoch,
                    configured_network_identity = %configured_identity.identity,
                    onchain_epoch = %onchain_outcome.epoch,
                    onchain_network_identity = %onchain_outcome.network_identity(),
                    "Network identity differs from the onchain DKG outcome!!! Update the binary with the latest network identity"
                );
            }

            self.observe_boundary_identity(&onchain_outcome).await?;
            self.current_epoch = self.current_epoch.max(onchain_outcome.epoch());

            if self
                .epoch_sync_target
                .is_some_and(|target| self.current_epoch >= target)
            {
                self.epoch_sync_target = None;
            } else if self.epoch_sync_target.is_some() {
                // Advance one boundary at a time. Each processed boundary
                // authenticates the scheme needed to verify the next one.
                self.hint_current_epoch_boundary().await;
            }
        }

        // Always acknowledge last. Marshal waits for every consumer before it
        // sends the next update. Dropping the acknowledgement means shutdown,
        // so an early return would stop block delivery.
        ack.acknowledge();
        Ok(())
    }
}
