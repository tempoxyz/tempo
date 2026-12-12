//! The application supplies only empty payloads and a fixed participant set.
//! Dealer logs, ceremony outputs and private shares come from Tempo's DKG manager.

use std::{collections::VecDeque, sync::Arc, time::Duration};

use alloy_primitives::Bytes;
use commonware_codec::Encode as _;
use commonware_consensus::{
    Application, CertifiableBlock as _, Heightable as _,
    marshal::ancestry::Ancestry,
    simplex::{scheme::bls12381_threshold::vrf::Scheme, types::Context},
    types::{Epoch, Height},
};
use commonware_cryptography::{
    Digested,
    bls12381::primitives::{group::Share, sharing::Sharing, variant::MinSig},
    ed25519::PublicKey,
};
use commonware_runtime::{Clock as _, deterministic};
use commonware_utils::ordered;
use eyre::{OptionExt as _, ensure};
use futures::{FutureExt as _, StreamExt as _, channel::oneshot};
use parking_lot::Mutex;
use tempo_chainspec::{TempoChainSpec, spec::DEV};
use tempo_dkg_onchain_artifacts::{CeremonyOutput, OnchainDkgOutcome};
use tempo_payload_types::TempoPayloadAttributes;
use tempo_primitives::TempoHeader;

use crate::{
    consensus::{Digest, block::Block},
    dkg::manager,
    dst::executor::Features,
    executor::{
        self, DeferredCeremonyOutput,
        harness::{FakeExecution, make_block_with_parent_view},
    },
    storage::FinalizedBlocksProvider,
    utils::public_key_to_tempo_primitive,
};

/// The next leader is chosen by Simplex, not by the tape's validator selector.
/// Let the driver set the timing of that exact request before the simulated sleep.
#[derive(Default)]
pub(super) enum BoundaryGate {
    #[default]
    Idle,
    Armed,
    /// A missing override keeps the leader's local setting.
    Held(oneshot::Sender<Option<Duration>>),
}

#[derive(Clone)]
pub(super) struct Builder {
    /// Executor for this validator.
    pub(super) mailbox: executor::Mailbox,
    /// Heights in each epoch, including its closing block.
    pub(super) epoch_len: u64,
    /// Stop proposing after this many boundaries.
    pub(super) epochs: u64,
    /// Source of dealer logs and per-parent ceremony outputs.
    pub(super) manager: manager::Mailbox,
    /// The participant set that the fake parent state returns.
    pub(super) committee: ordered::Set<PublicKey>,
    /// One optional interception shared across all validators.
    pub(super) gate: Arc<Mutex<BoundaryGate>>,
    /// Local delay for requests without an override.
    pub(super) ceremony_delay: Arc<Mutex<Duration>>,
    /// Counters shared by the four validators.
    pub(super) events: Arc<Mutex<Features>>,
}

impl Builder {
    /// The non-cryptographic fields are the same for every parent state.
    pub(super) fn outcome(&self, epoch: Epoch, output: CeremonyOutput) -> OnchainDkgOutcome {
        OnchainDkgOutcome {
            epoch: epoch.next().get(),
            output,
            next_players: self.committee.clone(),
            is_next_full_dkg: false,
        }
    }
}

impl Application<deterministic::Context> for Builder {
    type SigningScheme = Scheme<PublicKey, MinSig>;
    type Context = Context<Digest, PublicKey>;
    type Block = Block;
    type Input = ();

    async fn propose(
        &mut self,
        (runtime, context): (deterministic::Context, Self::Context),
        mut ancestry: impl Ancestry<Block>,
        (): (),
    ) -> Option<Digested<Block>> {
        self.mailbox
            .report_pending_head(context.round, context.parent)
            .expect("executor is running");
        // Keep voting without proposing past the target. The nullification votes
        // let a lagging validator learn that the previous epoch has ended.
        if context.round.epoch().get() >= self.epochs {
            return None;
        }
        let parent = ancestry.next().await?;
        assert_eq!(parent.inner().digest(), context.parent.1);
        let height = parent.height().next().get();
        let proposer = public_key_to_tempo_primitive(&context.leader);
        let expected = make_block_with_parent_view(
            context.round,
            context.parent.0.get(),
            height,
            context.parent.1,
            proposer,
        );
        let (extra, deferred) = if (height + 1).is_multiple_of(self.epoch_len) {
            let receive = self.manager.subscribe_dkg_ceremony(parent.clone());
            let events = self.events.clone();
            let delay = self.ceremony_delay.clone();
            let gate = self.gate.clone();
            let digest = context.parent.1;
            self.events.lock().boundary_builds += 1;
            let wait = DeferredCeremonyOutput::new(move |block| {
                async move {
                    ensure!(block.inner().digest() == digest, "wrong DKG parent");
                    events.lock().ceremonies += 1;
                    let decision = {
                        let mut gate = gate.lock();
                        if matches!(*gate, BoundaryGate::Armed) {
                            let (tx, rx) = oneshot::channel();
                            *gate = BoundaryGate::Held(tx);
                            Some(rx)
                        } else {
                            None
                        }
                    };
                    let timing = if let Some(decision) = decision {
                        runtime
                            .timeout(Duration::from_millis(1500), decision)
                            .await??
                    } else {
                        None
                    };
                    if timing.is_some() {
                        events.lock().held_ceremonies += 1;
                    }
                    let delay = timing.unwrap_or_else(|| *delay.lock());
                    if delay > super::LEADER_TIMEOUT {
                        events.lock().late_ceremonies += 1;
                    }
                    runtime.sleep(delay).await;
                    Ok(receive.await?)
                }
                .boxed()
            });
            (Bytes::new(), Some(wait))
        } else {
            // As in the node, an epoch transition can leave no log to include.
            let log = match self.manager.get_dealer_log(context.round.epoch()).await {
                Ok(log) => log,
                Err(reason) => {
                    tracing::debug!(%reason, "no dealer log available for this proposal");
                    None
                }
            };
            (log.map_or_else(Bytes::new, |log| log.encode().into()), None)
        };
        let attrs = TempoPayloadAttributes::new(None, 0, 0, extra, expected.consensus_context);
        let receive = self
            .mailbox
            .build_proposal(context, attrs, deferred)
            .expect("executor is running");
        let Ok(payload) = receive.await else {
            self.events.lock().failed_builds += 1;
            return None;
        };
        let block = Block::try_from_execution_block(payload.into_execution_data().block)
            .expect("well formed payload");
        assert_eq!(
            block.context(),
            expected.context(),
            "wrong proposal context"
        );
        assert_eq!(block.height(), expected.height(), "wrong proposal height");
        self.events.lock().delivered_builds += 1;
        Some(Digested::from(block))
    }

    async fn verify(
        &mut self,
        (_, context): (deterministic::Context, Self::Context),
        mut ancestry: impl Ancestry<Block>,
    ) -> bool {
        self.mailbox
            .report_pending_head(context.round, context.parent)
            .expect("executor is running");
        let block = ancestry.next().await.expect("proposal");
        assert_eq!(block.inner().context(), context);
        let boundary = (block.height().get() + 1).is_multiple_of(self.epoch_len);
        let extra = block.inner().header().inner.extra_data.clone();
        let epoch = context.round.epoch();
        let pending = if boundary {
            let Some(parent) = ancestry.next().await else {
                return std::future::pending().await;
            };
            Some(self.manager.subscribe_dkg_ceremony(parent))
        } else {
            if !extra.is_empty() {
                let Ok(dealer) = self
                    .manager
                    .verify_dealer_log(epoch, 0, extra.clone())
                    .await
                else {
                    // The DKG task drops stale requests at an epoch change. Abstain
                    // until Simplex cancels this vote, just like the node.
                    self.events.lock().dropped_verifications += 1;
                    return std::future::pending().await;
                };
                if dealer.as_ref() != Some(&context.leader) {
                    self.events.lock().rejected_verifications += 1;
                    return false;
                }
                self.events.lock().dealer_logs += 1;
            }
            None
        };
        match self.mailbox.verify_block(context, block).await {
            Ok(Some(_)) => {
                if let Some(receiver) = pending {
                    let Ok(output) = receiver.await else {
                        return std::future::pending().await;
                    };
                    if self.outcome(epoch, output).encode().as_ref() != extra.as_ref() {
                        self.events.lock().rejected_verifications += 1;
                        return false;
                    }
                }
                self.events.lock().accepted_verifications += 1;
                true
            }
            Ok(None) => {
                self.events.lock().rejected_verifications += 1;
                false
            }
            Err(_) => {
                self.events.lock().dropped_verifications += 1;
                std::future::pending().await
            }
        }
    }
}

impl manager::ExecutionLayer for FakeExecution {
    fn chain_spec(&self) -> Arc<TempoChainSpec> {
        DEV.clone()
    }

    fn finalized_header(&self, height: Height) -> eyre::Result<Option<TempoHeader>> {
        Ok(FinalizedBlocksProvider::header_by_height(
            self,
            height.get(),
        )?)
    }
}

/// A DKG instruction consumed by the network driver, in emission order.
pub(super) enum Transition {
    Enter(Epoch, Box<Scheme<PublicKey, MinSig>>),
    Exit(Epoch),
}

/// A single node emits one enter and one exit per finished epoch.
#[derive(Clone, Default)]
pub(super) struct Epochs(pub(super) Arc<Mutex<VecDeque<Transition>>>);

impl manager::EpochManager for Epochs {
    fn enter(
        &mut self,
        epoch: Epoch,
        public: Sharing<MinSig>,
        share: Option<Share>,
        participants: ordered::Set<PublicKey>,
    ) -> eyre::Result<()> {
        let scheme = match share {
            Some(share) => Scheme::signer(crate::config::NAMESPACE, participants, public, share)
                .ok_or_eyre("invalid DKG share")?,
            None => Scheme::verifier(crate::config::NAMESPACE, participants, public),
        };
        self.0
            .lock()
            .push_back(Transition::Enter(epoch, Box::new(scheme)));
        Ok(())
    }

    fn exit(&mut self, epoch: Epoch) -> eyre::Result<()> {
        self.0.lock().push_back(Transition::Exit(epoch));
        Ok(())
    }
}
