//! Tests for follow mode.
//!
//! Followers sync through an in-process upstream or through devp2p gossip.
//! With a silent upstream, only peers can supply new certificates.

use std::{net::SocketAddr, sync::Arc, time::Duration};

use alloy::consensus::BlockHeader as _;
use alloy_provider::{Provider as _, RootProvider};
use commonware_consensus::types::FixedEpocher;
use commonware_cryptography::{Signer as _, ed25519::PrivateKey};
use commonware_macros::test_traced;
use commonware_math::algebra::Random as _;
use commonware_runtime::{
    Clock, Handle, Metrics as RuntimeMetrics, Pacer, Runner as _, Spawner, Storage,
    deterministic::{self, Context, Runner},
};
use futures::{channel::oneshot, future::join_all};
use rand_core::CryptoRng;
use reth_ethereum::{
    network::{
        Peers as _,
        api::{PeerKind, PeersInfo as _},
    },
    provider::BlockIdReader as _,
};
use tempo_alloy::TempoNetwork;
use tempo_consensus::{
    GossipVersion,
    feed::FeedStateHandle,
    follow::{self, upstream::in_process},
};
use tempo_e2e::{
    Setup, TestingNode, connect_execution_peers,
    execution_runtime::{ExecutionNode, ExecutionRuntimeHandle, test_db_args},
    metrics::{MetricScope, MetricsExt, wait_for_height, wait_for_metrics},
    setup_validators,
};
use tempo_node::rpc::consensus::{ConsensusFeed as _, Event, Query, types::Response};
use test_case::test_case;

static EPOCH_LENGTH: u64 = 10;

#[tokio::test]
#[test_traced]
async fn follower_rpc_survives_execution_node_handle_drop() {
    let _ = tempo_eyre::install();

    let setup = Setup::new().how_many_signers(1).epoch_length(EPOCH_LENGTH);
    let cfg = deterministic::Config::default().with_seed(setup.seed);
    let (addr_tx, addr_rx) = oneshot::channel::<SocketAddr>();
    let (done_tx, done_rx) = oneshot::channel::<()>();

    let executor_handle = std::thread::spawn(move || {
        let executor = Runner::from(cfg);
        executor.start(|mut context| async move {
            let (mut validators, execution_runtime) = setup_validators(&mut context, setup).await;
            validators[0].start(&context).await;

            let follower = Follower::builder()
                .runtime(execution_runtime.handle())
                .follow(&mut context, &validators[0])
                .await;

            let http_addr = follower
                .execution_node
                .node
                .add_ons_handle
                .rpc_server_handles
                .rpc
                .http_local_addr()
                .unwrap();

            let Follower {
                execution_node,
                _handle,
                ..
            } = follower;
            let ExecutionNode {
                node,
                runtime: _runtime,
                exit_fut: _exit_fut,
                gossip: _gossip,
                gossip_v2: _gossip_v2,
                executed_state: _executed_state,
            } = execution_node;

            // Production drops this owner after starting the follower engine. The engine must
            // retain every lifetime-sensitive handle needed to keep RPC available.
            drop(node);
            addr_tx.send(http_addr).unwrap();

            let _ = done_rx.await;
            drop(_handle);
        });
    });

    let http_addr = addr_rx.await.unwrap();
    let client =
        RootProvider::<TempoNetwork>::new_http(format!("http://{http_addr}").parse().unwrap());
    client.get_chain_id().await.unwrap();

    done_tx.send(()).unwrap();
    executor_handle.join().unwrap();
}

trait FeedStateProvider {
    fn feed_state(&self) -> FeedStateHandle;

    fn execution_node(&self) -> Arc<tempo_node::TempoFullNode>;
}

impl<TContext: Clock> FeedStateProvider for TestingNode<TContext> {
    fn feed_state(&self) -> FeedStateHandle {
        self.feed_state.clone()
    }

    fn execution_node(&self) -> Arc<tempo_node::TempoFullNode> {
        self.execution_node
            .as_ref()
            .expect("upstream execution node must be running")
            .node
            .clone()
            .into()
    }
}

impl FeedStateProvider for Follower {
    fn feed_state(&self) -> FeedStateHandle {
        self.feed.clone()
    }

    fn execution_node(&self) -> Arc<tempo_node::TempoFullNode> {
        self.execution_node.node.clone().into()
    }
}

impl<T: FeedStateProvider> FeedStateProvider for &T {
    fn feed_state(&self) -> FeedStateHandle {
        (*self).feed_state()
    }

    fn execution_node(&self) -> Arc<tempo_node::TempoFullNode> {
        (*self).execution_node()
    }
}

/// The upstream a follower runs against.
///
/// `follow::Config` is generic over one upstream actor, so both choices have to
/// meet in a single type. They share the same [`follow::upstream::Mailbox`], so
/// nothing else in the engine configuration changes with the choice.
enum TestUpstream<TContext> {
    InProcess(follow::upstream::in_process::Actor<TContext>),
    /// Reports no events. The engine treats an exited actor as a failed
    /// subsystem, so this parks rather than returning.
    Silent(TContext),
}

impl<TContext> follow::upstream::UpstreamActor for TestUpstream<TContext>
where
    TContext: Clock + RuntimeMetrics + Spawner,
{
    fn start(self, reporter: impl commonware_consensus::Reporter<Activity = Event>) -> Handle<()> {
        match self {
            Self::InProcess(actor) => follow::upstream::UpstreamActor::start(actor, reporter),
            Self::Silent(context) => context.spawn(|_| std::future::pending()),
        }
    }
}

#[derive(Default)]
struct FollowerBuilder {
    name: Option<String>,
    partition_prefix: Option<String>,
    runtime: Option<ExecutionRuntimeHandle>,
    donor: Option<TestingNode<Context>>,
    with_gossip: bool,
    with_gossip_v2: bool,
    silent_upstream: bool,
}

impl FollowerBuilder {
    fn new() -> Self {
        Self::default()
    }

    fn runtime(self, runtime: ExecutionRuntimeHandle) -> Self {
        Self {
            runtime: Some(runtime),
            ..self
        }
    }

    /// Announces the given versions of the gossip subprotocol with ingest
    /// enabled, so gossiped certificates reach the follower's driver.
    fn gossip_versions(self, versions: &[GossipVersion]) -> Self {
        Self {
            with_gossip: versions.contains(&GossipVersion::V1),
            with_gossip_v2: versions.contains(&GossipVersion::V2),
            ..self
        }
    }

    /// Replaces the in-process upstream with one that emits no events and
    /// answers no requests.
    fn silent_upstream(self) -> Self {
        Self {
            silent_upstream: true,
            ..self
        }
    }

    /// Fully consume a stopped validator and donate its consensus partition
    /// (`uid`) and execution-layer state to the follower being built.
    ///
    /// The donor must already be stopped; both `consensus_handle` and
    /// `execution_node` must be `None`.
    fn donor(self, donor: TestingNode<Context>) -> Self {
        assert!(
            donor.consensus_handle.is_none(),
            "donor consensus must be stopped before donation"
        );
        assert!(
            donor.execution_node.is_none(),
            "donor execution must be stopped before donation"
        );

        Self {
            partition_prefix: Some(donor.uid.clone()),
            donor: Some(donor),
            ..self
        }
    }

    async fn follow<TContext>(
        self,
        context: &mut TContext,
        upstream: impl FeedStateProvider,
    ) -> Follower
    where
        TContext: Clock + CryptoRng + RuntimeMetrics + Pacer + Spawner + Storage,
    {
        let Self {
            name,
            partition_prefix,
            runtime,
            donor,
            with_gossip,
            with_gossip_v2,
            silent_upstream,
        } = self;
        let runtime = runtime.expect("must pass a runtime handle to start a follower");

        let name = name.unwrap_or_else(|| {
            format!(
                "follower_{}",
                PrivateKey::random(&mut *context).public_key()
            )
        });

        let partition_prefix = partition_prefix.unwrap_or_else(|| name.clone());
        let feed_state = FeedStateHandle::new();

        let config = tempo_e2e::ExecutionNodeConfig {
            secret_key: alloy_primitives::B256::random(),
            validator_key: None,
            feed_state: Some(feed_state.clone()),
            share_sparse_trie_with_payload_builder: false,
            // A follower is the only mode with a driver that can verify an
            // inbound certificate, so it is also the only one that ingests.
            gossip: with_gossip.then(|| tempo_e2e::execution_runtime::gossip_config(true)),
            gossip_v2: with_gossip_v2.then(|| tempo_e2e::execution_runtime::gossip_v2_config(true)),
            estimator: None,
        };

        let (spawn_name, db, rocksdb) = if let Some(donor) = donor {
            (
                donor.execution_node_name,
                donor
                    .execution_database
                    .expect("donor must have an execution database"),
                donor.execution_rocksdb,
            )
        } else {
            let db_path = runtime.nodes_dir().join(&name).join("db");
            std::fs::create_dir_all(&db_path)
                .expect("failed to create follower database directory");
            let db = reth_db::init_db(db_path, test_db_args()).expect("reth db init");
            (name.clone(), db, None)
        };

        let mut node = runtime
            .spawn_node(&spawn_name, config, db, rocksdb)
            .await
            .expect("must be able to spawn follower execution node");

        let (in_process_actor, upstream_mailbox) = in_process::init(
            context.child("upstream"),
            in_process::Config {
                execution_node: upstream.execution_node(),
                feed: upstream.feed_state(),
            },
        );

        let upstream = if silent_upstream {
            // Dropping the actor closes the receiving end of the mailbox, so
            // every upstream request resolves to `None` immediately rather than
            // waiting out the request timeout. Paired with an actor that reports
            // no events, this is an upstream the follower cannot reach.
            drop(in_process_actor);
            TestUpstream::Silent(context.child("silent_upstream"))
        } else {
            TestUpstream::InProcess(in_process_actor)
        };

        let network_identity = node
            .node
            .chain_spec()
            .network_identity
            .clone()
            .expect("no genesis network identity");

        let config = follow::Config {
            network_identity: network_identity.clone(),
            upstream,
            upstream_mailbox,
            execution_node: node.node.clone().into(),
            gossip: node
                .gossip
                .take()
                .map(|transport| tempo_consensus::gossip::Config {
                    transport,
                    verify_rate: commonware_utils::NZU32!(32),
                }),
            gossip_v2: node
                .gossip_v2
                .take()
                .map(|transport| tempo_consensus::gossip_v2::Config {
                    transport,
                    verify_rate: commonware_utils::NZU32!(32),
                }),
            feed_state: feed_state.clone(),
            partition_prefix,
            epoch_strategy: FixedEpocher::new(commonware_utils::NZU64!(EPOCH_LENGTH)),
            mailbox_size: commonware_utils::NZUsize!(16_384),
            upstream_request_timeout: Duration::from_secs(2),
            fcu_heartbeat_interval: Duration::from_secs(300),
            // Plenty of headroom for any test; the marshal will fall back to
            // reth past this depth via the hybrid finalized blocks store.
            finalized_blocks_retention: 1024,
        };

        let handle = config
            .try_init(context.child(Box::leak(name.clone().into_boxed_str())))
            .await
            .expect("failed to initialize follow engine")
            .start();

        Follower {
            name,
            feed: feed_state,
            execution_node: node,
            _handle: handle,
        }
    }
}

struct Follower {
    name: String,
    feed: FeedStateHandle,
    execution_node: ExecutionNode,
    _handle: Handle<eyre::Result<()>>,
}

impl Follower {
    fn builder() -> FollowerBuilder {
        FollowerBuilder::new()
    }

    async fn connect_peers<T: Clock>(&self, peers: &[TestingNode<T>]) {
        for peer in peers {
            if let Some(execution_node) = &peer.execution_node {
                self.execution_node.connect_peer(execution_node).await;
            }
        }
    }
}

impl MetricScope for Follower {
    fn metric_prefix(&self) -> String {
        self.name.clone()
    }
}

#[test_traced]
fn follower_bootstraps_from_validator() {
    let _ = tempo_eyre::install();

    let target_height = 15;

    let setup = Setup::new().how_many_signers(1).epoch_length(EPOCH_LENGTH);
    let cfg = deterministic::Config::default().with_seed(setup.seed);

    let executor = Runner::from(cfg);
    executor.start(|mut context| async move {
        let (mut validators, execution_runtime) = setup_validators(&mut context, setup).await;
        join_all(validators.iter_mut().map(|v| v.start(&context))).await;

        wait_for_height(&context, &validators[0], target_height).await;

        let follower = Follower::builder()
            .runtime(execution_runtime.handle())
            .follow(&mut context, &validators[0])
            .await;

        follower.connect_peers(&validators).await;

        wait_for_height(&context, &follower, target_height).await;
        follower.feed.get_finalization(Query::Latest).await.unwrap();

        // The marshal floor only advances with actually processed blocks, so
        // the follower backfills the gap between its startup floor (genesis
        // for a fresh node) and the join point via gap repair.
        follower
            .feed
            .get_finalization(Query::Height(1))
            .await
            .unwrap();
    });
}

/// A follower with no upstream at all still follows the chain.
///
/// Certificates arrive over gossip and carry only a digest, so every block
/// body has to come down over devp2p. The upstream answers nothing, which
/// leaves those two devp2p paths as the only source of progress.
///
/// The validator and the follower use the highest version both offer. A
/// follower grafts its one peer only over `tempo/2`, and has no `tempo/2`
/// metrics at all unless it offers that version.
#[test_case(&[GossipVersion::V1], &[GossipVersion::V1] => None)]
#[test_case(&[GossipVersion::V1], &[GossipVersion::V1, GossipVersion::V2] => Some(0))]
#[test_case(&[GossipVersion::V1, GossipVersion::V2], &[GossipVersion::V1] => None)]
#[test_case(&[GossipVersion::V2], &[GossipVersion::V1, GossipVersion::V2] => Some(1))]
#[test_case(&[GossipVersion::V1, GossipVersion::V2], &[GossipVersion::V2] => Some(1))]
#[test_case(&[GossipVersion::V1, GossipVersion::V2], &[GossipVersion::V1, GossipVersion::V2] => Some(1))]
fn follower_progresses_over_devp2p_without_upstream(
    validator_versions: &'static [GossipVersion],
    follower_versions: &'static [GossipVersion],
) -> Option<u64> {
    let _ = tempo_eyre::install();

    let warmup_height = 5;

    let setup = Setup::new()
        .how_many_signers(1)
        .epoch_length(EPOCH_LENGTH)
        .gossip(validator_versions.contains(&GossipVersion::V1))
        .gossip_v2(validator_versions.contains(&GossipVersion::V2));

    let cfg = deterministic::Config::default().with_seed(setup.seed);

    let executor = Runner::from(cfg);
    executor.start(|mut context| async move {
        let (mut validators, execution_runtime) = setup_validators(&mut context, setup).await;
        join_all(validators.iter_mut().map(|v| v.start(&context))).await;

        // Join at genesis. A follower that joins later needs certificates for the
        // heights it missed, and only the upstream serves those by height.
        let follower = Follower::builder()
            .runtime(execution_runtime.handle())
            .gossip_versions(follower_versions)
            .silent_upstream()
            .follow(&mut context, &validators[0])
            .await;

        follower.connect_peers(&validators).await;

        // Catch up first, then take that height as the baseline and require the
        // follower to move past it. A fixed target could be satisfied by a single
        // burst of catch-up; a target measured from a baseline cannot.
        wait_for_height(&context, &follower, warmup_height).await;

        let baseline = context
            .to_metrics()
            .for_scope(&follower)
            .latest_consensus_height()
            .expect("follower reports a processed height once it has caught up");

        wait_for_height(&context, &follower, baseline + 10).await;

        let finalization = follower.feed.get_finalization(Query::Latest).await.unwrap();
        assert!(finalization.block.number() >= baseline + 10);

        context
            .to_metrics()
            .for_scope(&follower)
            .value::<u64>("gossip_v2_grafts_total")
    })
}

/// A follower relays the certificates it verified. A second follower that
/// knows only the first, and has no upstream either, follows the chain through
/// it.
///
/// The relay may receive over one version and serve over the other. The two
/// gossip actors of a node that offers both share nothing but the driver, so
/// a certificate crosses from one version to the other only once the relay
/// has verified and stored it. A migration from `tempo/1` to `tempo/2` depends
/// on that path while nodes of both kinds are on the network.
///
/// Returns how often the leaf grafted, which is `None` unless it offers
/// `tempo/2`.
#[test_case(&[GossipVersion::V2], &[GossipVersion::V2], &[GossipVersion::V2] => Some(1) ; "tempo/2 all the way")]
#[test_case(&[GossipVersion::V1], &[GossipVersion::V1, GossipVersion::V2], &[GossipVersion::V2] => Some(1) ; "from tempo/1 to tempo/2")]
#[test_case(&[GossipVersion::V2], &[GossipVersion::V1, GossipVersion::V2], &[GossipVersion::V1] => None ; "from tempo/2 to tempo/1")]
fn follower_progresses_through_another_follower_without_upstream(
    validator_versions: &'static [GossipVersion],
    relay_versions: &'static [GossipVersion],
    leaf_versions: &'static [GossipVersion],
) -> Option<u64> {
    let _ = tempo_eyre::install();

    let warmup_height = 5;

    let setup = Setup::new()
        .how_many_signers(1)
        .epoch_length(EPOCH_LENGTH)
        .gossip(validator_versions.contains(&GossipVersion::V1))
        .gossip_v2(validator_versions.contains(&GossipVersion::V2));

    let cfg = deterministic::Config::default().with_seed(setup.seed);

    let executor = Runner::from(cfg);
    executor.start(|mut context| async move {
        let (mut validators, execution_runtime) = setup_validators(&mut context, setup).await;
        join_all(validators.iter_mut().map(|v| v.start(&context))).await;

        // Both join at genesis, for the reason given in
        // `follower_progresses_over_devp2p_without_upstream`.
        let relay = Follower::builder()
            .runtime(execution_runtime.handle())
            .gossip_versions(relay_versions)
            .silent_upstream()
            .follow(&mut context, &validators[0])
            .await;
        relay.connect_peers(&validators).await;

        let leaf = Follower::builder()
            .runtime(execution_runtime.handle())
            .gossip_versions(leaf_versions)
            .silent_upstream()
            .follow(&mut context, &validators[0])
            .await;
        leaf.execution_node
            .connect_peer(&relay.execution_node)
            .await;

        wait_for_height(&context, &leaf, warmup_height).await;

        let baseline = context
            .to_metrics()
            .for_scope(&leaf)
            .latest_consensus_height()
            .expect("follower reports a processed height once it has caught up");

        wait_for_height(&context, &leaf, baseline + 10).await;

        let finalization = leaf.feed.get_finalization(Query::Latest).await.unwrap();
        assert!(finalization.block.number() >= baseline + 10);

        let metrics = context.to_metrics();
        // The relay pushes to the leaf only if the leaf asked over `tempo/2`.
        if leaf_versions.contains(&GossipVersion::V2) {
            assert_eq!(
                metrics.for_scope(&relay).value::<u64>("gossip_v2_pushing"),
                Some(1)
            );
        }
        // The leaf found its one source without asking twice.
        metrics
            .for_scope(&leaf)
            .value::<u64>("gossip_v2_grafts_total")
    })
}

/// Only the relays know the validator. The leaf must switch to the second
/// relay when the first leaves and keep that parent when the first returns.
#[test_traced]
fn follower_replaces_disconnected_parent_without_upstream() {
    let _ = tempo_eyre::install();
    let setup = Setup::new()
        .how_many_signers(1)
        .epoch_length(EPOCH_LENGTH)
        .gossip_v2(true);
    let cfg = deterministic::Config::default()
        .with_seed(setup.seed)
        .with_timeout(Some(Duration::from_secs(60)));
    Runner::from(cfg).start(|mut context| async move {
        let (mut validators, execution_runtime) = setup_validators(&mut context, setup).await;
        join_all(validators.iter_mut().map(|v| v.start(&context))).await;

        let follower = || {
            Follower::builder()
                .runtime(execution_runtime.handle())
                .gossip_versions(&[GossipVersion::V2])
                .silent_upstream()
        };
        let first = follower().follow(&mut context, &validators[0]).await;
        let second = follower().follow(&mut context, &validators[0]).await;
        let leaf = follower().follow(&mut context, &validators[0]).await;
        first.connect_peers(&validators).await;
        second.connect_peers(&validators).await;
        leaf.execution_node
            .connect_peer(&first.execution_node)
            .await;
        wait_for_height(&context, &leaf, 5).await;
        wait_for_height(&context, &second, 5).await;

        // Take the validator's height after the change so queued certificates
        // from the old connection cannot satisfy the progress check.
        let check_progress = async |peers: u64, parent: &Follower, grafts: u64| {
            wait_for_metrics(&context, |metrics| {
                metrics.for_scope(&leaf).value::<u64>("gossip_v2_peers") == Some(peers)
                    && metrics.for_scope(parent).value::<u64>("gossip_v2_pushing") == Some(1)
            })
            .await;
            let baseline = validators[0]
                .feed_state
                .get_finalization(Query::Latest)
                .await
                .unwrap();
            let target = baseline.block.number() + 5;
            wait_for_height(&context, &leaf, target).await;
            let latest = leaf.feed.get_finalization(Query::Latest).await.unwrap();
            assert!(latest.block.number() >= target);

            let metrics = context.to_metrics();
            let leaf_metrics = metrics.for_scope(&leaf);
            assert_eq!(leaf_metrics.value::<u64>("gossip_v2_peers"), Some(peers));
            assert_eq!(
                leaf_metrics.value::<u64>("gossip_v2_grafts_total"),
                Some(grafts)
            );
            assert_eq!(
                metrics.for_scope(parent).value::<u64>("gossip_v2_pushing"),
                Some(1)
            );
        };

        leaf.execution_node
            .connect_peer(&second.execution_node)
            .await;
        check_progress(2, &first, 1).await;

        // Remove both peer records so neither side dials back during failover.
        let relay_network = &first.execution_node.node.network;
        let leaf_network = &leaf.execution_node.node.network;
        relay_network.remove_peer(leaf_network.local_node_record().id, PeerKind::Basic);
        leaf_network.remove_peer(relay_network.local_node_record().id, PeerKind::Basic);
        check_progress(1, &second, 2).await;

        leaf.execution_node
            .connect_peer(&first.execution_node)
            .await;
        check_progress(2, &second, 2).await;
    });
}

#[test_traced]
fn follower_syncs_historical_state() {
    let _ = tempo_eyre::install();

    let start_height = 2 * EPOCH_LENGTH + 1;
    let follower_target_height = start_height + 1;

    let setup = Setup::new().how_many_signers(1).epoch_length(EPOCH_LENGTH);
    let cfg = deterministic::Config::default().with_seed(setup.seed);

    let executor = Runner::from(cfg);
    executor.start(|mut context| async move {
        let (mut validators, execution_runtime) = setup_validators(&mut context, setup).await;
        join_all(validators.iter_mut().map(|v| v.start(&context))).await;

        wait_for_height(&context, &validators[0], start_height).await;

        let follower = Follower::builder()
            .runtime(execution_runtime.handle())
            .follow(&mut context, &validators[0])
            .await;

        follower.connect_peers(&validators).await;

        wait_for_height(&context, &follower, follower_target_height).await;

        // The follower syncs directly to the observed finalization rather than
        // targeting an epoch boundary. The feed follows marshal's ordered block
        // delivery, so wait for gap repair to advance it to the target.
        let reported_finalized_height = loop {
            if let Response::Success(block) = follower.feed.get_finalization(Query::Latest).await {
                let height = block.block.number();
                if height >= follower_target_height {
                    break height;
                }
            }

            context.sleep(Duration::from_millis(100)).await;
        };

        let provider = &follower.execution_node.node.provider;
        let synced_height = loop {
            if let Some(height) = provider
                .finalized_block_number()
                .expect("failed reading follower finalized height")
                && height >= follower_target_height
            {
                break height;
            }

            context.sleep(Duration::from_millis(100)).await;
        };

        assert!(reported_finalized_height >= follower_target_height);
        assert!(synced_height >= follower_target_height);
    });
}

#[test_traced]
fn follower_reads_boundaries_after_full_dkg() {
    let _ = tempo_eyre::install();

    let full_dkg_epoch = 1;
    let start_height = 2 * EPOCH_LENGTH + 1;
    let follower_target_height = start_height + 1;

    let setup = Setup::new().how_many_signers(1).epoch_length(EPOCH_LENGTH);
    let cfg = deterministic::Config::default().with_seed(setup.seed);

    let executor = Runner::from(cfg);
    executor.start(|mut context| async move {
        let (mut validators, execution_runtime) = setup_validators(&mut context, setup).await;
        join_all(validators.iter_mut().map(|v| v.start(&context))).await;

        let http_url = validators[0]
            .execution()
            .rpc_server_handle()
            .http_url()
            .unwrap()
            .parse()
            .unwrap();

        execution_runtime
            .set_next_full_dkg_ceremony_v2(http_url, full_dkg_epoch)
            .await
            .unwrap();

        let follower = Follower::builder()
            .runtime(execution_runtime.handle())
            .follow(&mut context, &validators[0])
            .await;

        follower.connect_peers(&validators).await;

        wait_for_height(&context, &validators[0], start_height).await;
        context.to_metrics().assert_no_dkg_failures();

        wait_for_height(&context, &follower, follower_target_height).await;

        // The follower processes both boundaries alongside the validator,
        // registering the epoch-1 outcome so it can verify and progress through epoch 2.
        for boundary in [EPOCH_LENGTH - 1, 2 * EPOCH_LENGTH - 1] {
            follower
                .feed
                .get_finalization(Query::Height(boundary))
                .await
                .unwrap();
        }
    });
}

#[test_traced]
fn follower_bootstraps_from_follower() {
    let _ = tempo_eyre::install();

    let target_height = 15;

    let setup = Setup::new().how_many_signers(1).epoch_length(EPOCH_LENGTH);
    let cfg = deterministic::Config::default().with_seed(setup.seed);

    let executor = Runner::from(cfg);
    executor.start(|mut context| async move {
        let (mut validators, execution_runtime) = setup_validators(&mut context, setup).await;
        join_all(validators.iter_mut().map(|v| v.start(&context))).await;

        // Some finalization state needs to be present.
        wait_for_height(&context, &validators[0], target_height).await;

        let validator_follower = Follower::builder()
            .runtime(execution_runtime.handle())
            .follow(&mut context, &validators[0])
            .await;
        validator_follower.connect_peers(&validators).await;

        // Some finalization state needs to be present.
        wait_for_height(&context, &validator_follower, target_height).await;

        let follower_follower = Follower::builder()
            .runtime(execution_runtime.handle())
            .follow(&mut context, &validator_follower) // <-- needs feed of follower
            .await;
        follower_follower.connect_peers(&validators).await;

        // Wait for the primary to progress far enough that the secondary has
        // finalizations available to fetch.
        wait_for_height(&context, &validator_follower, target_height * 2).await;

        // Height progress can precede ordered delivery into the secondary's
        // consensus feed, so wait for the state this test actually asserts.
        while !matches!(
            follower_follower.feed.get_finalization(Query::Latest).await,
            Response::Success(..)
        ) {
            context.sleep(Duration::from_millis(100)).await;
        }
    });
}

#[test_traced]
fn follower_starts_from_validator_archives() {
    let _ = tempo_eyre::install();
    let target_height = 15;

    let setup = Setup::new().how_many_signers(4).epoch_length(EPOCH_LENGTH);
    let cfg = deterministic::Config::default().with_seed(setup.seed);

    let executor = Runner::from(cfg);
    executor.start(|mut context| async move {
        let (mut validators, execution_runtime) = setup_validators(&mut context, setup).await;
        join_all(validators.iter_mut().map(|v| v.start(&context))).await;
        connect_execution_peers(&validators).await;

        // Wait for validator[0] specifically since we'll donate its archive.
        wait_for_height(&context, &validators[0], target_height).await;

        // Stop validator[0] and donate both its consensus archive and EL chaindata
        // to the follower. Block production continues with 3/4 validators.
        let mut donor = validators.remove(0);
        // The follower starts from the donor's processed height, which can
        // be well past `target_height`; require progress beyond it.
        let follower_target_height = context
            .to_metrics()
            .for_scope(&donor)
            .latest_consensus_height()
            .unwrap()
            + 5;
        donor.stop().await;

        let follower = Follower::builder()
            .runtime(execution_runtime.handle())
            .donor(donor)
            .follow(&mut context, &validators[0])
            .await;
        follower.connect_peers(&validators).await;

        wait_for_height(&context, &follower, follower_target_height).await;

        follower.feed.get_finalization(Query::Latest).await.unwrap();

        // With an archive, the follower syncs from that state. All historical state remains
        let historical_cert = follower.feed.get_finalization(Query::Height(1)).await;
        historical_cert.unwrap();
    });
}
