//! [`Engine`] drives the application and is modelled after commonware's [`alto`] toy blockchain.
//!
//! [`alto`]: https://github.com/commonwarexyx/alto

use std::{
    num::{NonZeroU32, NonZeroUsize},
    sync::Arc,
    time::Duration,
};

use commonware_broadcast::buffered;
use commonware_consensus::{
    Reporters, marshal,
    types::{FixedEpocher, ViewDelta},
};
#[cfg(not(feature = "pq-consensus"))]
use commonware_cryptography::bls12381::primitives::group::Share;
use commonware_cryptography::{
    Signer as _,
    ed25519::{PrivateKey, PublicKey},
};
use commonware_p2p::{AddressableManager, Blocker, Receiver, Sender};
use commonware_parallel::Sequential;
use commonware_runtime::{
    Clock, ContextCell, Handle, Metrics, Network, Spawner, Storage, buffer::paged::CacheRef,
    spawn_cell,
};
use commonware_utils::NZDuration;
use eyre::{OptionExt as _, WrapErr as _, ensure};
use rand_core::{CryptoRng, Rng};
use tempo_node::TempoFullNode;
use tracing::info;

#[cfg(not(feature = "pq-consensus"))]
use crate::dkg;
use crate::{
    VerificationMode, alias,
    consensus::application,
    epoch::{self, SchemeProvider},
    peer_manager, storage,
};

use super::block::Block;

// A bunch of constants to configure commonwarexyz singletons and copied over form alto.

/// To better support peers near tip during network instability, we multiply
/// the consensus activity timeout by this factor.
const SYNCER_ACTIVITY_TIMEOUT_MULTIPLIER: u64 = 10;

/// Settings for [`Engine`].
///
// XXX: Mostly a one-to-one copy of alto for now. We also put the context in here
// because there doesn't really seem to be a point putting it into an extra initializer.
pub struct Builder<TBlocker, TPeerManager> {
    pub execution_node: Option<Arc<TempoFullNode>>,

    /// Reads the state of blocks that the execution node's engine has
    /// executed, including blocks on forks. Get it from the
    /// [`tempo_node::TempoNode`] that launched `execution_node`.
    pub executed_state: tempo_node::ExecutedState,

    /// Trusted network identity to register before initializing consensus actors.
    #[cfg(not(feature = "pq-consensus"))]
    pub network_identity: tempo_chainspec::NetworkIdentity,

    /// The static validator set that votes in every epoch.
    #[cfg(feature = "pq-consensus")]
    pub validator_set: tempo_pq_consensus::devnet::NodeValidatorSet,

    pub blocker: TBlocker,
    pub peer_manager: TPeerManager,

    pub partition_prefix: String,
    pub signer: PrivateKey,
    #[cfg(not(feature = "pq-consensus"))]
    pub share: Option<Share>,

    pub mailbox_size: NonZeroUsize,
    pub max_peers: NonZeroU32,
    pub deque_size: usize,
    pub verification_mode: VerificationMode,

    /// Maximum time to wait for the leader's proposal before timing out a view.
    ///
    /// This is a liveness timeout, not the normal block pacing target.
    pub time_to_propose: Duration,
    pub time_to_collect_notarizations: Duration,
    pub time_to_retry_nullify_broadcast: Duration,
    pub time_for_peer_response: Duration,
    pub views_to_track: u64,
    /// Leader inactivity window after which a view is skipped early. Must
    /// exceed `time_to_collect_notarizations` and `time_to_retry_nullify_broadcast`.
    pub inactive_time_before_leader_skip: Duration,
    /// Proposal pacing with learned network reservations and shared execution feedback.
    /// Allowances pace returns, not time out required payload work.
    pub estimator: tempo_payload_types::Estimator,
    pub fcu_heartbeat_interval: Duration,

    pub feed_state: crate::feed::FeedStateHandle,
    pub gossip: Option<crate::gossip::Config>,

    /// Number of recently finalized blocks retained in the prunable archive
    /// passed to the marshal actor. Older blocks are served from reth.
    pub finalized_blocks_retention: u64,
}

impl<TBlocker, TPeerManager> Builder<TBlocker, TPeerManager>
where
    TBlocker: Blocker<PublicKey = PublicKey> + Sync,
    TPeerManager: AddressableManager<PublicKey = PublicKey> + Sync,
{
    pub fn with_execution_node(mut self, execution_node: Arc<TempoFullNode>) -> Self {
        self.execution_node = Some(execution_node);
        self
    }

    /// Initializes the engine.
    pub async fn try_init<TContext>(
        self,
        context: TContext,
    ) -> eyre::Result<Engine<TContext, TBlocker, TPeerManager>>
    where
        TContext: Clock
            + governor::clock::Clock
            + Rng
            + CryptoRng
            + Spawner
            + Storage
            + Metrics
            + Network,
    {
        let execution_node = self
            .execution_node
            .clone()
            .ok_or_eyre("execution_node must be set using with_execution_node()")?;
        ensure!(
            self.executed_state.is_launched(),
            "the engine of the execution node is not launched; `executed_state` \
            must come from the `TempoNode` that launched `execution_node`",
        );

        let epoch_length = execution_node
            .chain_spec()
            .info
            .epoch_length()
            .ok_or_eyre("chainspec did not contain epochLength; cannot go on without it")?;

        let epoch_strategy = FixedEpocher::new(epoch_length);

        info!(
            identity = %self.signer.public_key(),
            "using public ed25519 verifying key derived from provided private ed25519 signing key",
        );

        let page_cache_ref = CacheRef::new(
            storage::BUFFER_POOL_PAGE_SIZE,
            storage::BUFFER_POOL_CAPACITY,
        );

        #[cfg(not(feature = "pq-consensus"))]
        let scheme_provider = SchemeProvider::new();
        #[cfg(feature = "pq-consensus")]
        let scheme_provider = {
            let signing_key = tempo_pq_consensus::devnet::derive_signing_key(&self.signer);
            let scheme = match self
                .validator_set
                .signer(crate::config::NAMESPACE, signing_key)
            {
                Ok(scheme) => scheme,
                Err(tempo_pq_consensus::scheme::Error::NotAParticipant) => {
                    info!("not in the static validator set; following consensus as a verifier");
                    self.validator_set
                        .verifier(crate::config::NAMESPACE)
                        .wrap_err("failed creating the SLH-DSA verifier")?
                }
                Err(error) => {
                    return Err(eyre::Report::new(error))
                        .wrap_err("failed creating the SLH-DSA signer");
                }
            };
            info!(
                validators = self.validator_set.validators().len(),
                commitment = %self.validator_set.commitment(),
                "running consensus with SLH-DSA certificates from a static validator set",
            );
            SchemeProvider::new(scheme)
        };

        let max_pending_acks = alias::marshal::max_pending_acks(&execution_node)?;

        // Boxed because marshal's init future is deeply nested: inlining it into
        // callers such as tempo-e2e's `TestingNode::start_inner` makes computing
        // their layout exceed rustc's default query depth (recursion limit 128).
        let alias::marshal::Initialized {
            actor: marshal,
            mailbox: marshal_mailbox,
            finalized_floor,
            finalized_tip,
            finalized_tip_certificate,
        } = Box::pin(alias::marshal::init(
            context.child("marshal"),
            page_cache_ref.clone(),
            execution_node.clone(),
            alias::marshal::Config {
                mailbox_size: self.mailbox_size,
                partition_prefix: self.partition_prefix.clone(),
                view_retention_timeout: ViewDelta::new(
                    self.views_to_track
                        .saturating_mul(SYNCER_ACTIVITY_TIMEOUT_MULTIPLIER),
                ),
                max_pending_acks,
                finalized_blocks_retention: self.finalized_blocks_retention,
                epoch_strategy: epoch_strategy.clone(),
                scheme_provider: scheme_provider.clone(),
            },
        ))
        .await
        .wrap_err("failed to initialize marshal")?;

        // Without a DKG manager to authenticate the archive tip, check it
        // against the static validator set here.
        #[cfg(feature = "pq-consensus")]
        if let Some(certificate) = &finalized_tip_certificate {
            use commonware_consensus::Epochable as _;
            use commonware_cryptography::certificate::Provider as _;
            ensure!(
                certificate.verify(
                    &mut context.child("verify_tip"),
                    &*scheme_provider
                        .scheme(certificate.epoch())
                        .expect("the static scheme provider covers every epoch"),
                    &Sequential,
                ),
                "the finalized tip certificate in the archive failed verification \
                against the static validator set",
            );
        }

        let (peer_manager, peer_manager_mailbox) = peer_manager::init(
            context.child("peer_manager"),
            peer_manager::Config {
                execution_node: execution_node.clone(),
                oracle: self.peer_manager.clone(),
                epoch_strategy: epoch_strategy.clone(),
                max_peers: self.max_peers,
            },
        );

        let (executor, executor_mailbox) = crate::executor::init(
            context.child("executor"),
            crate::executor::Config {
                execution_node: execution_node.clone(),
                finalized_floor,
                finalized_tip,
                marshal: marshal_mailbox.clone(),
                fcu_heartbeat_interval: self.fcu_heartbeat_interval,
                public_key: Some(self.signer.public_key()),
                finalized_reporter: peer_manager_mailbox.clone(),
            },
        )
        .wrap_err("failed initialization executor actor")?;

        let (broadcast, broadcast_mailbox) = buffered::Engine::new(
            context.child("broadcast"),
            buffered::Config {
                public_key: self.signer.public_key(),
                mailbox_size: self.mailbox_size,
                deque_size: self.deque_size,
                peer_provider: peer_manager_mailbox.clone(),
                priority: true,
                codec_config: (),
                blocker: self.blocker.clone(),
                strategy: Sequential,
            },
        );

        // XXX: All hard-coded values here are the same as prior to commonware
        // making the resolver configurable in
        // https://github.com/commonwarexyz/monorepo/commit/92870f39b4a9e64a28434b3729ebff5aba67fb4e
        let resolver_config = commonware_consensus::marshal::resolver::p2p::Config {
            public_key: self.signer.public_key(),
            peer_provider: peer_manager_mailbox.clone(),
            mailbox_size: self.mailbox_size,
            blocker: self.blocker.clone(),
            fetch_timeout: NZDuration!(Duration::from_secs(2)),
            fetch_retry_delay: Duration::from_millis(100),
            priority_requests: false,
            priority_responses: false,
        };

        let (feed, feed_mailbox) = crate::feed::init(
            context.child("feed"),
            marshal_mailbox.clone(),
            self.feed_state,
        );

        // SLH-DSA certificates exceed the `tempo/1` frame limit.
        #[cfg(feature = "pq-consensus")]
        if self.gossip.is_some() {
            tracing::warn!(
                "certificate gossip over tempo/1 is disabled with SLH-DSA consensus: \
                certificates exceed its frame limit"
            );
        }
        // Validator gossip is publish-only. Marshal sends durable tips to the
        // actor, and the transport discards inbound frames.
        let (gossip_actor, gossip_mailbox) = self
            .gossip
            .filter(|_| cfg!(not(feature = "pq-consensus")))
            .map(|gossip_config| {
                crate::gossip::init(
                    context.child("gossip"),
                    crate::gossip::actor::Config {
                        verify_rate: gossip_config.verify_rate,
                        transport: gossip_config.transport,
                        epoch_strategy: epoch_strategy.clone(),
                        finalized_floor,
                        peer_control: execution_node.network.clone(),
                        driver: crate::gossip::PublishOnlySink,
                        marshal: marshal_mailbox.clone(),
                    },
                )
            })
            .unzip();

        #[cfg(not(feature = "pq-consensus"))]
        let (dkg_manager, dkg_manager_mailbox) = dkg::manager::init(
            context.child("dkg_manager"),
            dkg::manager::Config {
                epoch_strategy: epoch_strategy.clone(),
                execution_node: dkg::manager::TempoExecutionLayer {
                    node: execution_node.clone(),
                },
                initial_share: self.share.clone(),
                finalized_tip: finalized_tip_certificate
                    .map(|certificate| (finalized_tip.1, certificate)),
                network_identity: self.network_identity,
                scheme_provider: scheme_provider.clone(),
                last_finalized_height: finalized_floor,
                marshal: marshal_mailbox.clone(),
                namespace: crate::config::NAMESPACE.to_vec(),
                me: self.signer.clone(),
                blocker: self.blocker.clone(),
                partition_prefix: format!("{}_dkg_manager", self.partition_prefix),
            },
        )
        .await
        .wrap_err("failed initializing dkg manager")?;

        #[cfg(feature = "pq-consensus")]
        let (dkg_manager, dkg_manager_mailbox) = crate::pq::init(
            context.child("static_epoch_driver"),
            crate::pq::Config {
                epoch_strategy: epoch_strategy.clone(),
                last_finalized_height: finalized_floor,
                ceremony_output: genesis_ceremony_output(&execution_node, &self.validator_set)?,
            },
        );

        let application = application::Inner::new(application::Config {
            context: context.child("application"),
            public_key: self.signer.public_key(),
            executor: executor_mailbox.clone(),
            dkg_manager: dkg_manager_mailbox.clone(),
            parent_state: application::TempoParentState {
                node: execution_node.clone(),
                executed_state: self.executed_state.clone(),
            },
            estimator: self.estimator.clone(),
            epoch_strategy: epoch_strategy.clone(),
        });
        let application = application::Factory::new(
            &context,
            application,
            marshal_mailbox.clone(),
            epoch_strategy.clone(),
            execution_node.chain_spec(),
            self.verification_mode,
        );

        let epoch_manager_config = epoch::manager::Config {
            application,
            execution_node: execution_node.clone(),
            blocker: self.blocker.clone(),
            page_cache: page_cache_ref,
            epoch_strategy,
            time_for_peer_response: self.time_for_peer_response,
            time_to_propose: self.time_to_propose,
            mailbox_size: self.mailbox_size,
            marshal: marshal_mailbox,
            scheme_provider,
            time_to_collect_notarizations: self.time_to_collect_notarizations,
            time_to_retry_nullify_broadcast: self.time_to_retry_nullify_broadcast,
            partition_prefix: format!("{}_epoch_manager", self.partition_prefix),
            views_to_track: ViewDelta::new(self.views_to_track),
            inactive_time_before_leader_skip: self.inactive_time_before_leader_skip,
        };

        Ok(Engine {
            context: ContextCell::new(context),

            broadcast,
            broadcast_mailbox,

            dkg_manager,
            dkg_manager_mailbox,

            executor,
            executor_mailbox,

            resolver_config,
            marshal,

            epoch_manager_config,

            peer_manager,

            feed,
            feed_mailbox,
            gossip_mailbox,
            gossip_actor,
        })
    }
}

/// Reads the ceremony output of the genesis DKG outcome, which every boundary
/// block repeats without a DKG, and checks that the genesis players are the
/// static validator set, which the peer manager connects to.
#[cfg(feature = "pq-consensus")]
fn genesis_ceremony_output(
    execution_node: &TempoFullNode,
    validator_set: &tempo_pq_consensus::devnet::NodeValidatorSet,
) -> eyre::Result<tempo_dkg_onchain_artifacts::CeremonyOutput> {
    use alloy_consensus::BlockHeader as _;
    use commonware_codec::ReadExt as _;
    use reth_ethereum::chainspec::EthChainSpec as _;

    let chain_spec = execution_node.chain_spec();
    let outcome = tempo_dkg_onchain_artifacts::OnchainDkgOutcome::read(
        &mut commonware_codec::Copying(chain_spec.genesis_header().extra_data().as_ref()),
    )
    .wrap_err("the genesis header does not carry a DKG outcome")?;
    ensure!(
        outcome
            .players()
            .iter()
            .eq(validator_set.validators().keys().iter()),
        "the validator file lists `{:?}`, but the genesis DKG players are `{:?}`",
        validator_set.validators().keys(),
        outcome.players(),
    );
    Ok(outcome.output)
}

pub struct Engine<TContext, TBlocker, TPeerManager>
where
    TContext:
        Clock + governor::clock::Clock + Rng + CryptoRng + Metrics + Network + Spawner + Storage,
    TBlocker: Blocker<PublicKey = PublicKey>,
    TPeerManager: AddressableManager<PublicKey = PublicKey>,
{
    context: ContextCell<TContext>,

    /// broadcasts messages to and caches messages from untrusted peers.
    broadcast:
        buffered::Engine<TContext, PublicKey, Block, peer_manager::Mailbox, TBlocker, Sequential>,
    broadcast_mailbox: buffered::Mailbox<PublicKey, Block>,

    #[cfg(not(feature = "pq-consensus"))]
    dkg_manager: dkg::manager::Actor<TContext, TBlocker>,
    #[cfg(feature = "pq-consensus")]
    dkg_manager: crate::pq::Actor<TContext>,
    dkg_manager_mailbox: alias::EpochDriverMailbox,

    /// Responsible for keeping the consensus layer state and execution layer
    /// states in sync. Drives the chain state of the execution layer by sending
    /// forkchoice-updates.
    executor: crate::executor::Actor<
        TContext,
        Arc<TempoFullNode>,
        crate::alias::marshal::Mailbox,
        peer_manager::Mailbox,
    >,
    executor_mailbox: crate::executor::Mailbox,

    /// Resolver config that will be passed to the marshal actor upon start.
    resolver_config: marshal::resolver::p2p::Config<PublicKey, peer_manager::Mailbox, TBlocker>,

    /// Listens to consensus events and syncs blocks from the network to the
    /// local node.
    marshal: crate::alias::marshal::Actor<TContext>,

    epoch_manager_config: epoch::manager::Config<TContext, TBlocker>,

    peer_manager: peer_manager::Actor<TContext, TPeerManager, TempoFullNode>,

    feed: crate::feed::Actor<TContext>,
    feed_mailbox: crate::feed::Mailbox,
    gossip_mailbox: Option<crate::gossip::Mailbox>,
    /// Publish-only certificate gossip for validators.
    gossip_actor: Option<
        crate::gossip::Actor<
            TContext,
            crate::gossip::PublishOnlySink,
            crate::gossip::NetworkPeerControl,
        >,
    >,
}

impl<TContext, TBlocker, TPeerManager> Engine<TContext, TBlocker, TPeerManager>
where
    TContext:
        Clock + governor::clock::Clock + Rng + CryptoRng + Metrics + Network + Spawner + Storage,
    TBlocker: Blocker<PublicKey = PublicKey> + Sync,
    TPeerManager: AddressableManager<PublicKey = PublicKey> + Sync,
{
    pub fn start(
        mut self,
        votes_network: (
            impl Sender<PublicKey = PublicKey>,
            impl Receiver<PublicKey = PublicKey>,
        ),
        certificates_network: (
            impl Sender<PublicKey = PublicKey>,
            impl Receiver<PublicKey = PublicKey>,
        ),
        resolver_network: (
            impl Sender<PublicKey = PublicKey>,
            impl Receiver<PublicKey = PublicKey>,
        ),
        broadcast_network: (
            impl Sender<PublicKey = PublicKey>,
            impl Receiver<PublicKey = PublicKey>,
        ),
        marshal_network: (
            impl Sender<PublicKey = PublicKey>,
            impl Receiver<PublicKey = PublicKey>,
        ),
        dkg_channel: (
            impl Sender<PublicKey = PublicKey>,
            impl Receiver<PublicKey = PublicKey>,
        ),
    ) -> Handle<eyre::Result<()>> {
        spawn_cell!(
            self.context,
            self.run(
                votes_network,
                certificates_network,
                resolver_network,
                broadcast_network,
                marshal_network,
                dkg_channel,
            )
        )
    }

    async fn run(
        self,
        votes_channel: (
            impl Sender<PublicKey = PublicKey>,
            impl Receiver<PublicKey = PublicKey>,
        ),
        certificates_channel: (
            impl Sender<PublicKey = PublicKey>,
            impl Receiver<PublicKey = PublicKey>,
        ),
        resolver_channel: (
            impl Sender<PublicKey = PublicKey>,
            impl Receiver<PublicKey = PublicKey>,
        ),
        broadcast_channel: (
            impl Sender<PublicKey = PublicKey>,
            impl Receiver<PublicKey = PublicKey>,
        ),
        marshal_channel: (
            impl Sender<PublicKey = PublicKey>,
            impl Receiver<PublicKey = PublicKey>,
        ),
        dkg_channel: (
            impl Sender<PublicKey = PublicKey>,
            impl Receiver<PublicKey = PublicKey>,
        ),
    ) -> eyre::Result<()> {
        let peer_manager = self.peer_manager.start();

        let broadcast = self.broadcast.start(broadcast_channel);
        let resolver = marshal::resolver::p2p::init(
            self.context.child("p2p"),
            self.resolver_config,
            marshal_channel,
        );

        let executor = self.executor.start();

        let reporters = Reporters::from((
            self.executor_mailbox,
            Reporters::from((
                self.dkg_manager_mailbox,
                Reporters::<crate::feed::Mailbox, crate::gossip::Mailbox>::from((
                    self.feed_mailbox,
                    self.gossip_mailbox,
                )),
            )),
        ));

        let marshal = self.marshal.start(
            Reporters::from((self.epoch_manager_config.application.clone(), reporters)),
            self.broadcast_mailbox,
            resolver,
        );

        let (epoch_manager, epoch_manager_mailbox) = epoch::manager::init(
            self.context.child("epoch_manager"),
            self.epoch_manager_config,
        );
        let epoch_manager =
            epoch_manager.start(votes_channel, certificates_channel, resolver_channel);

        let feed = self.feed.start();
        let gossip_task = self.gossip_actor.map(crate::gossip::Actor::start);

        #[cfg(not(feature = "pq-consensus"))]
        let dkg_manager = self.dkg_manager.start(epoch_manager_mailbox, dkg_channel);
        // Without a DKG nothing is sent on its channel.
        #[cfg(feature = "pq-consensus")]
        let dkg_manager = {
            drop(dkg_channel);
            self.dkg_manager.start(epoch_manager_mailbox)
        };

        let mut tasks = vec![
            broadcast,
            epoch_manager,
            executor,
            feed,
            marshal,
            dkg_manager,
            peer_manager,
        ];

        if let Some(gossip_task) = gossip_task {
            tasks.push(gossip_task);
        }

        // Even a clean actor exit (e.g. marshal losing an acknowledgement) must
        // stop the engine. Selection also aborts siblings when canceled.
        Handle::select(tasks)
            .await
            // TODO: look into adding error context so that we know which
            // component failed.
            .wrap_err("one of the consensus engine's actors failed")
    }
}
