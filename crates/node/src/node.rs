use crate::{
    TempoPayloadTypes,
    engine::TempoEngineValidator,
    executed_state::{ExecutedState, TempoEngineTreeValidatorBuilder},
    gossip::GossipProtocol,
    network::ETH_VERSIONS,
    rpc::{
        TempoAdminApi, TempoAdminApiServer, TempoEthApi, TempoEthApiBuilder, TempoEthExt,
        TempoEthExtApiServer, TempoForkScheduleApiServer, TempoForkScheduleRpc,
        TempoOperatorApiServer, TempoOperatorRpc, TempoSimulate, TempoSimulateApiServer,
        TempoToken, TempoTokenApiServer,
    },
};
use alloy_primitives::B256;
use reth_chainspec::{ChainKind, ChainSpecProvider, EthChainSpec, Hardforks, NamedChain};
use reth_ethereum::{
    network::{NetworkHandle, NetworkManager, PeersInfo as _, primitives::BasicNetworkPrimitives},
    tasks::Runtime,
};
use reth_node_api::{
    AddOnsContext, FullNodeComponents, FullNodeTypes, NodeAddOns, NodeTypes,
    PayloadAttributesBuilder, PayloadTypes, PrimitivesTy, TxTy,
};
use reth_node_builder::{
    BuilderContext, DebugNode, Node, NodeAdapter, PayloadBuilderConfig,
    components::{
        BasicPayloadServiceBuilder, ComponentsBuilder, ConsensusBuilder, ExecutorBuilder,
        NetworkBuilder, PayloadBuilderBuilder, PoolBuilder, spawn_maintenance_tasks,
    },
    rpc::{
        EngineValidatorAddOn, NoopEngineApiBuilder, PayloadValidatorBuilder, RethRpcAddOns,
        RpcAddOns, RpcHandle, RpcHooks, RpcNodeCoreFor,
    },
};
use reth_node_core::args::JitArgs;
use reth_primitives_traits::SealedHeader;
use reth_provider::providers::ProviderFactoryBuilder;
use reth_rpc_builder::{Identity, RethRpcModule};
use reth_rpc_eth_api::{
    RpcNodeCore,
    helpers::config::{EthConfigApiServer, EthConfigHandler},
};
use reth_storage_api::{
    AccountInfoReader, BlockReaderIdExt, EmptyBodyStorage, StateProviderFactory,
};
use reth_tracing::tracing::{debug, info, warn};
use reth_transaction_pool::{
    Pool, PoolConfig, PoolPooledTx, PoolTransaction, StatefulValidationFn, StatelessValidationFn,
    TransactionOrigin, TransactionPool, TransactionValidationTaskExecutor,
    blobstore::InMemoryBlobStore, error::InvalidPoolTransactionError,
    validate::EthTransactionValidatorBuilder,
};
use std::{num::NonZeroUsize, path::PathBuf, sync::Arc};
use tempo_chainspec::{BENCHMARK_CHAIN_IDS, TempoConsensusSpec, spec::TempoChainSpec};
use tempo_evm::{TempoEvmConfig, consensus::TempoConsensus};
use tempo_payload_builder::{TempoPayloadBuilder, TempoPayloadBuilderConfig};
use tempo_payload_types::{
    ConfigError, Estimator, EstimatorConfig, TempoPayloadAttributes, estimator::BuildTimeMultiplier,
};
use tempo_primitives::{TempoHeader, TempoPrimitives, TempoTxEnvelope, TempoTxType};
use tempo_transaction_pool::{
    AA2dPool, AA2dPoolConfig, AddressFilter, TempoTransactionPool,
    amm::AmmLiquidityCache,
    delayed_pool::{DEFAULT_DELAYED_MAX_COUNT, DelayedPoolConfig},
    ordering::TempoTipOrdering,
    transaction::TempoPooledTransaction,
    tt_2d_pool::DEFAULT_MAX_TXS_PER_LANE,
    validator::{
        DEFAULT_AA_VALID_AFTER_MAX_SECS, DEFAULT_MAX_TEMPO_AUTHORIZATIONS,
        TempoTransactionValidator,
    },
};

#[cfg(feature = "jit")]
use reth_evm::BlockExecutorFactory as _;
#[cfg(feature = "jit")]
use tempo_chainspec::hardfork::{TempoHardfork, TempoHardforks as _};
#[cfg(feature = "jit")]
use tempo_evm::{
    TempoEvmFactory,
    jit::{JitBackend, JitMetrics, JitMode, RuntimeConfig, RuntimeTuning, runtime_config},
};

/// 500M gas limit
pub const BLOCK_GAS_LIMIT_500M: u64 = 500_000_000;

/// Tempo node CLI arguments.
#[derive(Debug, Clone, PartialEq, clap::Args)]
pub struct TempoNodeArgs {
    /// Maximum allowed `valid_after` offset for AA txs.
    #[arg(long = "txpool.aa-valid-after-max-secs", default_value_t = DEFAULT_AA_VALID_AFTER_MAX_SECS)]
    pub aa_valid_after_max_secs: u64,

    /// Maximum number of authorizations allowed in an AA transaction.
    #[arg(long = "txpool.max-tempo-authorizations", default_value_t = DEFAULT_MAX_TEMPO_AUTHORIZATIONS)]
    pub max_tempo_authorizations: usize,

    /// Maximum pending and queued transactions per regular 2D nonce lane (sender, nonce key).
    /// The current on-chain nonce is admitted even at capacity to allow gap filling.
    #[arg(long = "txpool.max-txs-per-lane", default_value_t = DEFAULT_MAX_TXS_PER_LANE)]
    pub max_txs_per_lane: usize,

    /// Maximum number of transactions in the delayed sub-pool, which holds transactions that are
    /// not valid yet outside the pending and queued transactions and their limits.
    #[arg(long = "txpool.delayed-max-count", default_value_t = DEFAULT_DELAYED_MAX_COUNT)]
    pub delayed_max_count: NonZeroUsize,

    /// Comma-separated addresses or a file containing comma/newline-separated addresses checked
    /// against each transaction's sender, fee payer, direct call targets, authorization delegates
    /// and authorities, access list entries, and the fee token it resolves to. Listing a fallback
    /// fee token rejects transactions that name no fee token and fall back to it.
    #[arg(
        long = "txpool.filter",
        value_name = "ADDRESSES_OR_FILE",
        value_parser = parse_address_filter
    )]
    pub txpool_filter: Option<AddressFilter>,

    /// Enable state provider metrics for the payload builder.
    #[arg(long = "builder.state-provider-metrics", default_value_t = false)]
    pub builder_state_provider_metrics: bool,

    /// Disable prewarming for the payload builder.
    ///
    /// Pass `--builder.disable-prewarming=false` to enable prewarming.
    #[arg(
        long = "builder.disable-prewarming",
        default_value_t = true,
        default_missing_value = "true",
        num_args = 0..=1,
        require_equals = true
    )]
    pub builder_disable_prewarming: bool,

    /// No-op legacy flag for payload builder prewarming.
    #[arg(long = "builder.enable-prewarming", default_value_t = true)]
    pub builder_enable_prewarming: bool,

    /// Enable speculative parallel payload builder.
    #[arg(long = "builder.parallel", default_value_t = false, hide = true)]
    pub builder_parallel: bool,

    /// Attach an EIP-7928 block access list to T16 benchmark proposals.
    #[arg(long = "builder.bal", conflicts_with = "builder_parallel")]
    pub builder_bal: bool,

    /// In a fully connected benchmark, let the RPC node send each transaction to every
    /// peer. Peers still validate and insert it, but do not announce it a second time.
    /// Requires --tx-propagation-mode all.
    #[arg(long = "txpool.bench-direct-gossip", requires = "builder_quitter")]
    pub bench_direct_gossip: bool,

    /// Prepare T16 benchmark proposals in the background, falling back to the pool on a miss.
    /// Implies --builder.bal. Requires a network whose validators understand BAL proposals.
    #[arg(long = "builder.quitter", conflicts_with = "builder_parallel")]
    pub builder_quitter: bool,

    /// Freeze the ready prefix when proposal starts, without adding work during pacing.
    #[arg(long = "builder.quitter-immediate", requires = "builder_quitter")]
    pub builder_quitter_immediate: bool,

    /// Select pool candidates for the next local view while sealing a benchmark block.
    #[arg(long = "builder.quitter-handoff", requires = "builder_quitter")]
    pub builder_quitter_handoff: bool,

    /// Start with a soft limit on encoded transaction bytes in a prepared proposal.
    /// Each locally sealed prefix raises the limit by its own size. The transaction
    /// that crosses the limit stays in the block. By default there is no ramp.
    #[arg(long = "builder.quitter-initial-bytes", requires = "builder_quitter")]
    pub builder_quitter_initial_bytes: Option<NonZeroUsize>,

    /// Return zero for BLOCKHASH of the immediate parent on T16 benchmark chains.
    /// All nodes on the disposable network must agree on this setting.
    #[arg(long = "builder.bench-lagged-blockhash")]
    pub bench_lagged_blockhash: bool,

    /// Disable sharing the execution cache with the payload builder.
    #[arg(
        long = "engine.disable-execution-cache-sharing-with-builder",
        default_value_t = false
    )]
    pub engine_disable_execution_cache_sharing_with_builder: bool,

    /// Initial estimate of total replayable payload build work divided by work
    /// at transaction cutoff.
    ///
    /// The builder learns the ratio at runtime and returns to this value after
    /// five minutes without a paced build. Higher values stop pool transaction
    /// execution earlier to leave more room for `builder_finish`. Must be
    /// between 1.0 and 1.7.
    #[arg(long = "builder.build-time-multiplier", default_value_t)]
    pub builder_build_time_multiplier: BuildTimeMultiplier,
}

impl Default for TempoNodeArgs {
    fn default() -> Self {
        Self {
            aa_valid_after_max_secs: DEFAULT_AA_VALID_AFTER_MAX_SECS,
            max_tempo_authorizations: DEFAULT_MAX_TEMPO_AUTHORIZATIONS,
            max_txs_per_lane: DEFAULT_MAX_TXS_PER_LANE,
            delayed_max_count: DEFAULT_DELAYED_MAX_COUNT,
            txpool_filter: None,
            builder_state_provider_metrics: false,
            builder_disable_prewarming: false,
            builder_enable_prewarming: true,
            builder_parallel: false,
            builder_bal: false,
            builder_quitter: false,
            bench_direct_gossip: false,
            builder_quitter_immediate: false,
            builder_quitter_handoff: false,
            builder_quitter_initial_bytes: None,
            bench_lagged_blockhash: false,
            engine_disable_execution_cache_sharing_with_builder: false,
            builder_build_time_multiplier: BuildTimeMultiplier::default(),
        }
    }
}

impl TempoNodeArgs {
    /// Returns a [`TempoPoolBuilder`] configured from these args.
    pub fn pool_builder(&self) -> TempoPoolBuilder {
        TempoPoolBuilder {
            aa_valid_after_max_secs: self.aa_valid_after_max_secs,
            max_tempo_authorizations: self.max_tempo_authorizations,
            max_txs_per_lane: self.max_txs_per_lane,
            delayed_max_count: self.delayed_max_count,
            address_filter: self.txpool_filter.clone().unwrap_or_default(),
            bench_direct_gossip: self.bench_direct_gossip,
            ..Default::default()
        }
    }

    /// Returns a [`TempoPayloadBuilderBuilder`] configured from these args.
    pub fn payload_builder_builder(&self) -> TempoPayloadBuilderBuilder {
        if self.builder_parallel {
            warn!("Parallel block builder is still in development and should not be used");
        }

        TempoPayloadBuilderBuilder {
            state_provider_metrics: self.builder_state_provider_metrics,
            enable_prewarming: !self.builder_disable_prewarming,
            enable_parallel: self.builder_parallel,
            enable_bal: self.builder_bal || self.builder_quitter,
            quitter: self.builder_quitter,
            quitter_immediate: self.builder_quitter_immediate,
            quitter_handoff: self.builder_quitter_handoff,
            quitter_initial_bytes: self.builder_quitter_initial_bytes,
            build_time_multiplier: self.builder_build_time_multiplier,
            estimator: None,
        }
    }
}

/// Builds the node's network and announces `tempo/1`.
///
/// The protocol must be registered before the network starts. `RLPx`
/// capabilities are negotiated when a session opens, so existing sessions do
/// not learn about protocols added later. On a small network, this could leave
/// a follower with no gossip peer.
///
/// It also pins the advertised `eth` versions to [`ETH_VERSIONS`] instead of
/// reth's defaults. All other behavior comes from the standard Ethereum
/// network builder. The provider used by the `eth` request handler does not
/// change.
#[derive(Debug, Default, Clone)]
pub struct TempoNetworkBuilder {
    gossip: Option<GossipProtocol>,
}

impl TempoNetworkBuilder {
    /// Announces `tempo/1` on every session this node establishes.
    pub fn with_finalization_cert_gossip(gossip: GossipProtocol) -> Self {
        Self {
            gossip: Some(gossip),
        }
    }
}

impl<Node, Pool> NetworkBuilder<Node, Pool> for TempoNetworkBuilder
where
    Node: FullNodeTypes<Types: NodeTypes<ChainSpec: Hardforks>>,
    Pool: TransactionPool<Transaction: PoolTransaction<Consensus = TxTy<Node::Types>>>
        + Unpin
        + 'static,
{
    type Network =
        NetworkHandle<BasicNetworkPrimitives<PrimitivesTy<Node::Types>, PoolPooledTx<Pool>>>;

    async fn build_network(
        self,
        ctx: &BuilderContext<Node>,
        pool: Pool,
    ) -> eyre::Result<Self::Network> {
        let mut config = ctx.network_config()?;
        config.hello_message.set_eth_versions(ETH_VERSIONS);
        let mut network = NetworkManager::builder(config).await?;
        if let Some(gossip) = self.gossip {
            let gossip = gossip.install();
            network.network_mut().add_rlpx_sub_protocol(gossip)?;
        }

        let handle = ctx.start_network(network, pool);
        reth_tracing::tracing::info!(
            target: "reth::cli",
            enode = %handle.local_node_record(),
            "P2P networking initialized",
        );

        Ok(handle)
    }
}

/// Type configuration for a regular Ethereum node.
#[derive(Debug, Default, Clone)]
#[non_exhaustive]
pub struct TempoNode {
    /// Transaction pool builder.
    pool_builder: TempoPoolBuilder,
    /// Payload builder builder.
    payload_builder_builder: TempoPayloadBuilderBuilder,
    /// Validator public key for `admin_validatorKey` RPC method.
    validator_key: Option<B256>,
    /// Network builder with optional `tempo/1` support.
    network_builder: TempoNetworkBuilder,
    /// Filled with the engine's in-memory overlay when the node launches.
    executed_state: ExecutedState,
}

impl TempoNode {
    /// Create new instance of a Tempo node
    pub fn new(args: &TempoNodeArgs, validator_key: Option<B256>) -> Self {
        Self {
            pool_builder: args.pool_builder(),
            payload_builder_builder: args.payload_builder_builder(),
            validator_key,
            network_builder: TempoNetworkBuilder::default(),
            executed_state: ExecutedState::default(),
        }
    }

    /// Returns the handle that reads the state of blocks executed by this
    /// node's engine, including blocks on forks.
    ///
    /// The handle works after the node is launched.
    pub fn executed_state(&self) -> ExecutedState {
        self.executed_state.clone()
    }

    /// Announces `tempo/1` for finalization certificate gossip on every session.
    ///
    /// Call this before the node starts. `RLPx` capabilities are negotiated
    /// during the handshake, so existing sessions do not learn about protocols
    /// added later.
    pub fn with_finalization_cert_gossip(mut self, gossip: crate::gossip::GossipProtocol) -> Self {
        self.network_builder = TempoNetworkBuilder::with_finalization_cert_gossip(gossip);
        self
    }

    /// Returns a [`ComponentsBuilder`] configured for a regular Tempo node.
    pub fn components<Node>(
        pool_builder: TempoPoolBuilder,
        payload_builder_builder: TempoPayloadBuilderBuilder,
        network_builder: TempoNetworkBuilder,
    ) -> ComponentsBuilder<
        Node,
        TempoPoolBuilder,
        BasicPayloadServiceBuilder<TempoPayloadBuilderBuilder>,
        TempoNetworkBuilder,
        TempoExecutorBuilder,
        TempoConsensusBuilder,
    >
    where
        Node: FullNodeTypes<Types = Self>,
    {
        ComponentsBuilder::default()
            .node_types::<Node>()
            .pool(pool_builder)
            .executor(TempoExecutorBuilder::default())
            .payload(
                BasicPayloadServiceBuilder::new(payload_builder_builder)
                    // we can disable basic parent state caching because tempo builder always uses execution cache
                    .with_pre_cache_state(false),
            )
            .network(network_builder)
            .consensus(TempoConsensusBuilder)
    }

    pub fn provider_factory_builder() -> ProviderFactoryBuilder<Self> {
        ProviderFactoryBuilder::default()
    }

    /// Sets the transaction pool builder.
    pub fn with_pool_builder(mut self, pool_builder: TempoPoolBuilder) -> Self {
        self.pool_builder = pool_builder;
        self
    }

    /// Maps the transaction pool builder.
    pub fn map_pool_builder<F>(mut self, f: F) -> Self
    where
        F: FnOnce(TempoPoolBuilder) -> TempoPoolBuilder,
    {
        self.pool_builder = f(self.pool_builder);
        self
    }

    /// Sets the payload builder builder.
    pub fn with_payload_builder_builder(
        mut self,
        payload_builder_builder: TempoPayloadBuilderBuilder,
    ) -> Self {
        self.payload_builder_builder = payload_builder_builder;
        self
    }

    /// Returns the payload builder settings, including any node overrides.
    pub fn payload_builder_builder(&self) -> &TempoPayloadBuilderBuilder {
        &self.payload_builder_builder
    }

    /// Maps the payload builder builder.
    pub fn map_payload_builder_builder<F>(mut self, f: F) -> Self
    where
        F: FnOnce(TempoPayloadBuilderBuilder) -> TempoPayloadBuilderBuilder,
    {
        self.payload_builder_builder = f(self.payload_builder_builder);
        self
    }

    /// Sets the proposal budget estimator the payload builder paces builds with.
    ///
    /// Clones share state, so passing a clone of the estimator the consensus
    /// engine records validation feedback on lets the builder's stop decisions
    /// account for it. Without one, the builder uses a private estimator seeded
    /// from [`TempoPayloadBuilderBuilder::build_time_multiplier`].
    pub fn with_estimator(mut self, estimator: Estimator) -> Self {
        self.payload_builder_builder.estimator = Some(estimator);
        self
    }

    /// Sets the validator key returned by the admin RPC API.
    pub fn with_validator_key(mut self, validator_key: Option<B256>) -> Self {
        self.validator_key = validator_key;
        self
    }
}

impl NodeTypes for TempoNode {
    type Primitives = TempoPrimitives;
    type ChainSpec = TempoChainSpec;
    type Storage = EmptyBodyStorage<TempoTxEnvelope, TempoHeader>;
    type Payload = TempoPayloadTypes;
}

#[derive(Debug)]
pub struct TempoAddOns<N: FullNodeTypes<Types = TempoNode>> {
    #[allow(clippy::type_complexity)]
    inner: RpcAddOns<
        NodeAdapter<N>,
        TempoEthApiBuilder<NodeAdapter<N>>,
        TempoEngineValidatorBuilder,
        NoopEngineApiBuilder,
        TempoEngineTreeValidatorBuilder,
        Identity,
    >,
    validator_key: Option<B256>,
}

impl<N> TempoAddOns<N>
where
    N: FullNodeTypes<Types = TempoNode>,
{
    /// Creates a new instance from the inner `RpcAddOns`.
    ///
    /// `executed_state` is filled when reth launches the engine.
    pub fn new(validator_key: Option<B256>, executed_state: ExecutedState) -> Self {
        Self {
            inner: RpcAddOns::new(
                TempoEthApiBuilder::default(),
                TempoEngineValidatorBuilder,
                NoopEngineApiBuilder::default(),
                TempoEngineTreeValidatorBuilder::new(executed_state),
                Identity::default(),
                Default::default(),
            ),
            validator_key,
        }
    }
}

impl<N> NodeAddOns<NodeAdapter<N>> for TempoAddOns<N>
where
    N: FullNodeTypes<Types = TempoNode>,
{
    type Handle = RpcHandle<NodeAdapter<N>, TempoEthApi<RpcNodeCoreFor<NodeAdapter<N>>>>;

    async fn launch_add_ons(
        self,
        ctx: AddOnsContext<'_, NodeAdapter<N>>,
    ) -> eyre::Result<Self::Handle> {
        let eth_config = EthConfigHandler::new(
            ctx.node.provider.clone(),
            ctx.node.components.evm_config.clone(),
        );

        // TIP-1173: from T16 block execution and pool admission need the expiring nonce set of
        // the parent, so seed it at the tip before the node executes new blocks, then follow the
        // canonical chain.
        let expiring_nonce_tracker = crate::ExpiringNonceTracker::new(
            ctx.node.provider.clone(),
            ctx.node.components.evm_config.expiring_nonce_sets().clone(),
        );
        expiring_nonce_tracker.seed();
        expiring_nonce_tracker.spawn(ctx.node.task_executor.clone());

        self.inner
            .launch_add_ons_with(ctx, move |container| {
                let reth_node_builder::rpc::RpcModuleContainer {
                    modules, registry, ..
                } = container;

                let eth_api = registry.eth_api().clone();
                let token = TempoToken::new(eth_api.clone());
                let eth_ext = TempoEthExt::new(eth_api.clone());
                let simulate = TempoSimulate::new(eth_api);
                let admin = TempoAdminApi::new(self.validator_key);
                let operator = TempoOperatorRpc::new(registry.admin_api());
                let fork_schedule =
                    TempoForkScheduleRpc::new(registry.eth_api().provider().clone());

                modules.merge_configured(token.into_rpc())?;
                modules.merge_configured(eth_ext.into_rpc())?;
                modules.merge_if_module_configured(RethRpcModule::Eth, simulate.into_rpc())?;
                modules.merge_configured(fork_schedule.into_rpc())?;
                modules.merge_if_module_configured(
                    RethRpcModule::Other("operator".to_string()),
                    operator.into_rpc(),
                )?;
                modules.merge_if_module_configured(RethRpcModule::Admin, admin.into_rpc())?;
                modules.merge_if_module_configured(RethRpcModule::Eth, eth_config.into_rpc())?;

                Ok(())
            })
            .await
    }
}

impl<N> RethRpcAddOns<NodeAdapter<N>> for TempoAddOns<N>
where
    N: FullNodeTypes<Types = TempoNode>,
{
    type EthApi = TempoEthApi<RpcNodeCoreFor<NodeAdapter<N>>>;

    fn hooks_mut(&mut self) -> &mut RpcHooks<NodeAdapter<N>, Self::EthApi> {
        self.inner.hooks_mut()
    }
}

impl<N> EngineValidatorAddOn<NodeAdapter<N>> for TempoAddOns<N>
where
    N: FullNodeTypes<Types = TempoNode>,
{
    type ValidatorBuilder = TempoEngineTreeValidatorBuilder;

    fn engine_validator_builder(&self) -> Self::ValidatorBuilder {
        self.inner.engine_validator_builder()
    }
}

impl<N> Node<N> for TempoNode
where
    N: FullNodeTypes<Types = Self>,
{
    type ComponentsBuilder = ComponentsBuilder<
        N,
        TempoPoolBuilder,
        BasicPayloadServiceBuilder<TempoPayloadBuilderBuilder>,
        TempoNetworkBuilder,
        TempoExecutorBuilder,
        TempoConsensusBuilder,
    >;

    type AddOns = TempoAddOns<N>;

    fn components_builder(&self) -> Self::ComponentsBuilder {
        Self::components(
            self.pool_builder.clone(),
            self.payload_builder_builder.clone(),
            self.network_builder.clone(),
        )
    }

    fn add_ons(&self) -> Self::AddOns {
        TempoAddOns::new(self.validator_key, self.executed_state.clone())
    }
}

impl<N: FullNodeComponents<Types = Self>> DebugNode<N> for TempoNode {
    type RpcBlock =
        alloy_rpc_types_eth::Block<alloy_rpc_types_eth::Transaction<TempoTxEnvelope>, TempoHeader>;

    fn rpc_to_primitive_block(rpc_block: Self::RpcBlock) -> tempo_primitives::Block {
        rpc_block
            .into_consensus_block()
            .map_transactions(|tx| tx.into_inner())
    }

    fn local_payload_attributes_builder(
        _chain_spec: &Self::ChainSpec,
    ) -> impl PayloadAttributesBuilder<<Self::Payload as PayloadTypes>::PayloadAttributes, TempoHeader>
    {
        TempoPayloadAttributesBuilder::new()
    }
}

/// The attributes builder with a restricted set of validators
#[derive(Debug, Default)]
#[non_exhaustive]
pub struct TempoPayloadAttributesBuilder;

impl TempoPayloadAttributesBuilder {
    /// Creates a new instance of the builder.
    pub const fn new() -> Self {
        Self
    }
}

impl PayloadAttributesBuilder<TempoPayloadAttributes, TempoHeader>
    for TempoPayloadAttributesBuilder
{
    fn build(&self, parent: &SealedHeader<TempoHeader>) -> TempoPayloadAttributes {
        let millis = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_millis() as u64;
        let millis = millis.max(parent.timestamp_millis() + 1);

        let (timestamp, timestamp_millis_part) = (millis / 1000, millis % 1000);
        TempoPayloadAttributes::new(
            None,
            timestamp,
            timestamp_millis_part,
            Default::default(),
            None,
        )
    }
}

/// Builds a [`RuntimeConfig`] for `spec` from CLI [`JitArgs`].
#[cfg(feature = "jit")]
fn jit_runtime_config(jit: &JitArgs, spec: TempoHardfork) -> RuntimeConfig {
    let default_tuning = RuntimeTuning::default();
    let tuning = RuntimeTuning {
        channel_capacity: jit.channel_capacity,
        jit_hot_threshold: jit.hot_threshold,
        jit_max_bytecode_len: jit.max_bytecode_len,
        jit_max_pending_jobs: jit.max_pending_jobs,
        jit_worker_count: jit.worker_count.unwrap_or(default_tuning.jit_worker_count),
        resident_code_cache_bytes: jit.code_cache_bytes,
        idle_evict_duration: Some(jit.idle_evict_duration),
        ..default_tuning
    };

    RuntimeConfig {
        enabled: jit.enabled,
        tuning,
        debug_assertions: jit.debug,
        blocking: jit.blocking,
        jit_mode: JitMode::OutOfProcess,
        ..runtime_config(spec)
    }
}

/// Builds a [`TempoEvmConfig`] with evm2 JIT from CLI [`JitArgs`].
///
/// This is the shared setup used by both [`TempoExecutorBuilder`] and `tempo re-execute`. The
/// backend compiles for the chain's latest hardfork; frames under a hardfork with another gas
/// schedule or opcode table stay on the interpreter.
///
/// Returns the EVM config and metrics recorder if JIT starts enabled.
#[cfg(feature = "jit")]
pub fn build_evm_config(
    chain_spec: Arc<TempoChainSpec>,
    jit: &JitArgs,
    dump_dir: Option<PathBuf>,
) -> eyre::Result<(TempoEvmConfig, Option<Arc<JitMetrics>>)> {
    let spec = chain_spec.tempo_hardfork_at(u64::MAX);
    let mut config = jit_runtime_config(jit, spec);
    if !jit.enabled {
        let factory =
            TempoEvmFactory::default().with_jit(JitBackend::new(config)?, JitMetrics::default());
        return Ok((
            TempoEvmConfig::new(chain_spec).with_evm_factory(factory),
            None,
        ));
    }

    config.dump_dir = dump_dir;

    let jit_metrics = Arc::new(JitMetrics::default());
    let compilation_metrics = jit_metrics.clone();
    config.on_compilation = Some(Arc::new(move |event| {
        compilation_metrics.record_compilation(&event);
    }));

    let tuning = config.tuning;
    let jit_mode = config.jit_mode;
    let backend = JitBackend::new(config)?;

    warn!(target: "tempo::cli",
        ?spec,
        hot_threshold = tuning.jit_hot_threshold,
        workers = tuning.jit_worker_count,
        mode = ?jit_mode,
        blocking = jit.blocking,
        "Started experimental evm2 JIT backend; this may cause instability",
    );

    let factory = TempoEvmFactory::default().with_jit(backend, jit_metrics.as_ref().clone());
    let evm_config = TempoEvmConfig::new(chain_spec).with_evm_factory(factory);

    Ok((evm_config, Some(jit_metrics)))
}

/// Builds a [`TempoEvmConfig`] from CLI [`JitArgs`].
///
/// Compiled without the `jit` feature: errors if JIT was requested via [`JitArgs`] and otherwise
/// returns a plain interpreter-backed config.
#[cfg(not(feature = "jit"))]
pub fn build_evm_config(
    chain_spec: Arc<TempoChainSpec>,
    jit: &JitArgs,
    _dump_dir: Option<PathBuf>,
) -> eyre::Result<(TempoEvmConfig, Option<()>)> {
    if jit.enabled {
        eyre::bail!(
            "JIT compilation was requested but this binary was compiled without the `jit` feature"
        );
    }
    Ok((TempoEvmConfig::new(chain_spec), None))
}

/// A regular ethereum evm and executor builder.
#[derive(Debug, Default, Clone, Copy)]
#[non_exhaustive]
pub struct TempoExecutorBuilder;

impl<Node> ExecutorBuilder<Node> for TempoExecutorBuilder
where
    Node: FullNodeTypes<Types = TempoNode>,
{
    type EVM = TempoEvmConfig;

    async fn build_evm(self, ctx: &BuilderContext<Node>) -> eyre::Result<Self::EVM> {
        let jit = &ctx.config().jit;
        let dump_dir = jit
            .debug
            .then(|| ctx.config().datadir().data_dir().join("jit"));

        let (mut evm_config, jit_metrics) = build_evm_config(ctx.chain_spec(), jit, dump_dir)?;
        if let Some(cache) = ctx.sender_recovery_cache() {
            evm_config = evm_config.with_sender_recovery_cache(cache.clone());
        }

        #[cfg(not(feature = "jit"))]
        let _ = jit_metrics;

        #[cfg(feature = "jit")]
        if let Some(jit_metrics) = jit_metrics
            && let Some(metrics_backend) = evm_config.evm_factory().jit_backend().cloned()
        {
            ctx.task_executor()
                .spawn_with_graceful_shutdown_signal(|shutdown| async move {
                    let mut shutdown = std::pin::pin!(shutdown);
                    loop {
                        tokio::select! {
                            _ = tokio::time::sleep(std::time::Duration::from_secs(5)) => {
                                jit_metrics.record(&metrics_backend.stats());
                            }
                            _ = &mut shutdown => break,
                        }
                    }
                });
        }

        Ok(evm_config)
    }
}

/// Builder for [`TempoConsensus`].
#[derive(Debug, Default, Clone, Copy)]
#[non_exhaustive]
pub struct TempoConsensusBuilder;

impl<Node> ConsensusBuilder<Node> for TempoConsensusBuilder
where
    Node: FullNodeTypes<
        Types: NodeTypes<ChainSpec: TempoConsensusSpec + Clone, Primitives = TempoPrimitives>,
    >,
{
    type Consensus = TempoConsensus<<Node::Types as NodeTypes>::ChainSpec>;

    async fn build_consensus(self, ctx: &BuilderContext<Node>) -> eyre::Result<Self::Consensus> {
        Ok(TempoConsensus::new(ctx.chain_spec()))
    }
}

/// Builder for [`TempoEngineValidator`].
#[derive(Debug, Default, Clone)]
#[non_exhaustive]
pub struct TempoEngineValidatorBuilder;

impl<Node> PayloadValidatorBuilder<Node> for TempoEngineValidatorBuilder
where
    Node: FullNodeComponents<Types = TempoNode>,
{
    type Validator = TempoEngineValidator;

    async fn build(self, _ctx: &AddOnsContext<'_, Node>) -> eyre::Result<Self::Validator> {
        Ok(TempoEngineValidator::new())
    }
}

/// A basic Tempo transaction pool.
///
/// This contains various settings that can be configured and take precedence over the node's
/// config.
#[derive(Clone)]
#[non_exhaustive]
pub struct TempoPoolBuilder {
    /// Maximum allowed `valid_after` offset for AA txs.
    pub aa_valid_after_max_secs: u64,
    /// Maximum number of authorizations allowed in an AA transaction.
    pub max_tempo_authorizations: usize,
    /// Maximum pending and queued transactions per regular 2D nonce lane.
    pub max_txs_per_lane: usize,
    /// Maximum number of transactions in the delayed sub-pool.
    pub delayed_max_count: NonZeroUsize,
    /// Disable relaying peer transactions on a fully connected benchmark network.
    pub bench_direct_gossip: bool,
    /// Whether to skip the FeeAMM liquidity check during pool admission.
    pub disable_fee_amm_check: bool,
    /// Addresses checked during pool admission; see [`AddressFilter`] for what it checks.
    pub address_filter: AddressFilter,
    /// Optional additional stateless validation check forwarded to the inner ETH validator.
    pub additional_stateless_validation: Option<StatelessValidationFn<TempoPooledTransaction>>,
    /// Optional additional stateful validation check forwarded to the inner ETH validator.
    pub additional_stateful_validation: Option<StatefulValidationFn<TempoPooledTransaction>>,
}

impl TempoPoolBuilder {
    /// Builds the Tempo transaction pool over `client` from an ETH validator builder that already
    /// carries the caller's node-level settings (input size, fee cap, gas limits).
    ///
    /// Spawns the validation tasks on `executor`. Pool maintenance is not spawned: callers that
    /// follow the canonical chain must spawn it themselves.
    pub fn build_with_validator<Client>(
        self,
        client: Client,
        validator: EthTransactionValidatorBuilder<Client, TempoEvmConfig>,
        executor: Runtime,
        pool_config: PoolConfig,
        lazy_kzg_settings: bool,
    ) -> eyre::Result<TempoTransactionPool<Client>>
    where
        Client: StateProviderFactory
            + BlockReaderIdExt<Header = TempoHeader>
            + ChainSpecProvider<ChainSpec = TempoChainSpec>
            + Clone
            + 'static,
    {
        // this store is effectively a noop
        let blob_store = InMemoryBlobStore::default();
        let validator = validator
            .disable_balance_check()
            .with_custom_tx_type(TempoTxType::AA as u8)
            .no_eip4844()
            .build_with_tasks(executor.clone(), blob_store.clone());

        if !lazy_kzg_settings {
            let kzg_settings = validator.validator().kzg_settings().clone();
            executor.spawn_blocking_task(async move {
                let _ = kzg_settings.get();
                debug!(target: "reth::cli", "Initialized KZG settings");
            });
        }

        let aa_2d_config = AA2dPoolConfig {
            price_bump_config: pool_config.price_bumps,
            pending_limit: pool_config.pending_limit,
            queued_limit: pool_config.queued_limit,
            max_txs_per_authority: pool_config.max_account_slots,
            max_txs_per_lane: self.max_txs_per_lane,
        };
        let aa_2d_pool = AA2dPool::new(aa_2d_config);
        let delayed_pool_config = DelayedPoolConfig {
            max_count: self.delayed_max_count,
            max_txs_per_authority: pool_config.max_account_slots,
            ..Default::default()
        };
        let amm_liquidity_cache = AmmLiquidityCache::new(&client)?;

        let Self {
            aa_valid_after_max_secs,
            max_tempo_authorizations,
            max_txs_per_lane: _,
            delayed_max_count: _,
            bench_direct_gossip: _,
            disable_fee_amm_check,
            address_filter,
            additional_stateless_validation,
            additional_stateful_validation,
        } = self;
        let validator = validator.map(move |mut v| {
            v.set_additional_stateless_validation_fn_opt(additional_stateless_validation.clone());
            v.set_additional_stateful_validation_fn_opt(additional_stateful_validation.clone());
            let expiring_nonce_sets = v.evm_config().expiring_nonce_sets().clone();
            TempoTransactionValidator::new(
                v,
                aa_valid_after_max_secs,
                max_tempo_authorizations,
                amm_liquidity_cache.clone(),
            )
            .with_disable_fee_amm_check(disable_fee_amm_check)
            .with_address_filter(address_filter.clone())
            .with_expiring_nonce_sets(expiring_nonce_sets)
        });
        let reth_pool = Pool::new(
            validator,
            TempoTipOrdering::default(),
            blob_store,
            pool_config,
        );

        // The Reth pool only validates and notifies: the 2D nonce pool holds the transactions
        Ok(TempoTransactionPool::new(reth_pool, aa_2d_pool)
            .with_delayed_pool_config(delayed_pool_config))
    }

    /// Sets the maximum number of transactions per regular 2D nonce lane.
    pub const fn with_max_txs_per_lane(mut self, max: usize) -> Self {
        self.max_txs_per_lane = max;
        self
    }

    /// Sets the maximum allowed `valid_after` offset for AA txs.
    pub const fn with_aa_tx_valid_after_max_secs(mut self, secs: u64) -> Self {
        self.aa_valid_after_max_secs = secs;
        self
    }

    /// Sets the maximum number of authorizations allowed in an AA transaction.
    pub const fn with_max_tempo_authorizations(mut self, max: usize) -> Self {
        self.max_tempo_authorizations = max;
        self
    }

    /// Configures whether to disable the FeeAMM liquidity check during pool admission.
    pub const fn with_disable_fee_amm_check(mut self, disable: bool) -> Self {
        self.disable_fee_amm_check = disable;
        self
    }

    /// Configures the [`AddressFilter`] checked during pool admission.
    pub fn with_address_filter(mut self, address_filter: AddressFilter) -> Self {
        self.address_filter = address_filter;
        self
    }

    /// Sets an additional stateless validation check applied at the end of the inner ETH
    /// validator's stateless validation.
    ///
    /// This is the programmatic equivalent of installing a custom check with
    /// [`EthTransactionValidator::set_additional_stateless_validation`](reth_transaction_pool::EthTransactionValidator::set_additional_stateless_validation).
    /// It is intended to be used from a [`TempoNode`] mapper, for example via
    /// `tempo::TempoOverrides::map_tempo_node`, when the validation policy should not be exposed
    /// as a CLI argument.
    ///
    /// The closure receives the transaction origin and pooled transaction. Return `Ok(())` to
    /// accept the transaction or [`InvalidPoolTransactionError`] to reject it.
    pub fn with_additional_stateless_validation<F>(mut self, f: F) -> Self
    where
        F: Fn(
                TransactionOrigin,
                &TempoPooledTransaction,
            ) -> Result<(), InvalidPoolTransactionError>
            + Send
            + Sync
            + 'static,
    {
        self.additional_stateless_validation = Some(Arc::new(f));
        self
    }

    /// Sets or clears an additional shared stateless validation check applied at the end of the
    /// inner ETH validator's stateless validation.
    ///
    /// See [`EthTransactionValidator::set_additional_stateless_validation_fn_opt`](reth_transaction_pool::EthTransactionValidator::set_additional_stateless_validation_fn_opt).
    pub fn with_additional_stateless_validation_fn_opt(
        mut self,
        f: Option<StatelessValidationFn<TempoPooledTransaction>>,
    ) -> Self {
        self.additional_stateless_validation = f;
        self
    }

    /// Sets an additional stateful validation check applied at the end of the inner ETH
    /// validator's stateful validation.
    ///
    /// See [`EthTransactionValidator::set_additional_stateful_validation`](reth_transaction_pool::EthTransactionValidator::set_additional_stateful_validation).
    pub fn with_additional_stateful_validation<F>(mut self, f: F) -> Self
    where
        F: Fn(
                TransactionOrigin,
                &TempoPooledTransaction,
                &dyn AccountInfoReader,
            ) -> Result<(), InvalidPoolTransactionError>
            + Send
            + Sync
            + 'static,
    {
        self.additional_stateful_validation = Some(Arc::new(f));
        self
    }

    /// Sets or clears an additional shared stateful validation check applied at the end of the
    /// inner ETH validator's stateful validation.
    ///
    /// See [`EthTransactionValidator::set_additional_stateful_validation_fn_opt`](reth_transaction_pool::EthTransactionValidator::set_additional_stateful_validation_fn_opt).
    pub fn with_additional_stateful_validation_fn_opt(
        mut self,
        f: Option<StatefulValidationFn<TempoPooledTransaction>>,
    ) -> Self {
        self.additional_stateful_validation = f;
        self
    }
}

impl core::fmt::Debug for TempoPoolBuilder {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("TempoPoolBuilder")
            .field("aa_valid_after_max_secs", &self.aa_valid_after_max_secs)
            .field("max_tempo_authorizations", &self.max_tempo_authorizations)
            .field("max_txs_per_lane", &self.max_txs_per_lane)
            .field("delayed_max_count", &self.delayed_max_count)
            .field("bench_direct_gossip", &self.bench_direct_gossip)
            .field("disable_fee_amm_check", &self.disable_fee_amm_check)
            .field("address_filter", &self.address_filter)
            .field(
                "additional_stateless_validation",
                &self.additional_stateless_validation.as_ref().map(|_| "..."),
            )
            .field(
                "additional_stateful_validation",
                &self.additional_stateful_validation.as_ref().map(|_| "..."),
            )
            .finish()
    }
}

impl Default for TempoPoolBuilder {
    fn default() -> Self {
        Self {
            aa_valid_after_max_secs: DEFAULT_AA_VALID_AFTER_MAX_SECS,
            max_tempo_authorizations: DEFAULT_MAX_TEMPO_AUTHORIZATIONS,
            max_txs_per_lane: DEFAULT_MAX_TXS_PER_LANE,
            delayed_max_count: DEFAULT_DELAYED_MAX_COUNT,
            bench_direct_gossip: false,
            disable_fee_amm_check: false,
            address_filter: AddressFilter::default(),
            additional_stateless_validation: None,
            additional_stateful_validation: None,
        }
    }
}

impl<Node> PoolBuilder<Node, TempoEvmConfig> for TempoPoolBuilder
where
    Node: FullNodeTypes<Types = TempoNode>,
{
    type Pool = TempoTransactionPool<Node::Provider>;

    async fn build_pool(
        self,
        ctx: &BuilderContext<Node>,
        evm_config: TempoEvmConfig,
    ) -> eyre::Result<Self::Pool> {
        let direct = self.bench_direct_gossip;
        if direct {
            use reth_ethereum::network::transactions::TransactionPropagationMode;

            eyre::ensure!(
                BENCHMARK_CHAIN_IDS.contains(&ctx.chain_spec().chain().id())
                    && ctx.config().network.propagation_mode == TransactionPropagationMode::All,
                "direct gossip requires a benchmark chain and --tx-propagation-mode all",
            );
        }
        let pool_config = ctx.pool_config();

        let validator =
            TransactionValidationTaskExecutor::eth_builder(ctx.provider().clone(), evm_config)
                .with_max_tx_input_bytes(ctx.config().txpool.max_tx_input_bytes)
                .with_local_transactions_config(pool_config.local_transactions_config.clone())
                .set_tx_fee_cap(ctx.config().rpc.rpc_tx_fee_cap)
                .with_max_tx_gas_limit(ctx.config().txpool.max_tx_gas_limit)
                .set_block_gas_limit(ctx.chain_spec().inner.genesis().gas_limit)
                .with_minimum_priority_fee(ctx.config().txpool.minimum_priority_fee)
                .with_additional_tasks(ctx.config().txpool.additional_validation_tasks);
        let lazy_kzg_settings = ctx.config().debug.lazy_kzg_settings;
        let transaction_pool = self
            .build_with_validator(
                ctx.provider().clone(),
                validator,
                ctx.task_executor().clone(),
                pool_config.clone(),
                lazy_kzg_settings,
            )?
            .with_direct_gossip(direct);

        spawn_maintenance_tasks(ctx, transaction_pool.clone(), &pool_config)?;

        // Spawn unified Tempo pool maintenance task
        // This consolidates: expired AA txs, 2D nonce updates, AMM cache, and keychain revocations
        ctx.task_executor().spawn_critical_os_thread(
            "tempo-txpool-maintenance",
            "txpool maintenance - tempo pool",
            tempo_transaction_pool::maintain::maintain_tempo_pool(transaction_pool.clone()),
        );

        info!(target: "reth::cli", "Transaction pool initialized");
        debug!(target: "reth::cli", "Spawned txpool maintenance task");

        Ok(transaction_pool)
    }
}

#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct TempoPayloadBuilderBuilder {
    /// Enable state provider metrics for the payload builder.
    pub state_provider_metrics: bool,
    /// Enable prewarming for the payload builder.
    pub enable_prewarming: bool,
    /// Enable speculative parallel payload-builder planning.
    pub enable_parallel: bool,
    /// Commit to the EIP-7928 list on T16 and later.
    pub enable_bal: bool,
    /// Pre-execute transactions before a consensus build instead of filling on demand.
    pub quitter: bool,
    /// Stop collecting prepared transactions at the proposal request.
    pub quitter_immediate: bool,
    /// Overlap pool selection with sealing for adjacent local views.
    pub quitter_handoff: bool,
    /// Initial transaction budget for prepared prefixes, in bytes. None disables the limit.
    pub quitter_initial_bytes: Option<NonZeroUsize>,
    /// Initial estimate of total replayable payload build work divided by work
    /// at transaction cutoff.
    ///
    /// Only used when no `estimator` is provided.
    pub build_time_multiplier: BuildTimeMultiplier,
    /// Proposal budget estimator the payload builder paces builds with, or
    /// `None` for a private one using default timing and `build_time_multiplier`.
    /// Inject a shared estimator to use consensus timing and feedback.
    pub estimator: Option<Estimator>,
}

impl Default for TempoPayloadBuilderBuilder {
    fn default() -> Self {
        Self {
            state_provider_metrics: false,
            enable_prewarming: true,
            enable_parallel: false,
            enable_bal: false,
            quitter: false,
            quitter_immediate: false,
            quitter_handoff: false,
            quitter_initial_bytes: None,
            build_time_multiplier: BuildTimeMultiplier::default(),
            estimator: None,
        }
    }
}

impl TempoPayloadBuilderBuilder {
    /// Returns [`Self::estimator`] unchanged, or constructs one from `config`
    /// replacing its multiplier with [`Self::build_time_multiplier`]. Returns an error if that
    /// configuration is invalid and no estimator override is set.
    pub fn resolve_estimator(&self, config: EstimatorConfig) -> Result<Estimator, ConfigError> {
        match &self.estimator {
            Some(estimator) => Ok(estimator.clone()),
            None => {
                let config = EstimatorConfig {
                    build_time_multiplier: self.build_time_multiplier,
                    ..config
                };
                config.validate()?;
                Ok(Estimator::new(config))
            }
        }
    }
}

impl<Node> PayloadBuilderBuilder<Node, TempoTransactionPool<Node::Provider>, TempoEvmConfig>
    for TempoPayloadBuilderBuilder
where
    Node: FullNodeTypes<Types = TempoNode>,
{
    type PayloadBuilder = TempoPayloadBuilder<Node::Provider>;

    async fn build_payload_builder(
        self,
        ctx: &BuilderContext<Node>,
        pool: TempoTransactionPool<Node::Provider>,
        evm_config: TempoEvmConfig,
    ) -> eyre::Result<Self::PayloadBuilder> {
        let conf = ctx.payload_builder_config();
        let chain = ctx.chain_spec().chain();
        eyre::ensure!(
            !(self.enable_bal || self.quitter) || BENCHMARK_CHAIN_IDS.contains(&chain.id()),
            "BAL building requires a benchmark chain",
        );
        eyre::ensure!(
            !self.quitter_handoff || self.quitter,
            "quitter handoff requires --builder.quitter",
        );
        let desired_gas_limit = conf.gas_limit().or_else(|| match chain.kind() {
            ChainKind::Named(NamedChain::Tempo | NamedChain::TempoModerato) => {
                Some(BLOCK_GAS_LIMIT_500M)
            }
            _ => None,
        });

        // Standalone payload builds use default timing; consensus launchers inject
        // a shared estimator before reaching this fallback.
        let estimator = self
            .resolve_estimator(EstimatorConfig::default())
            .expect("default timing and a typed build multiplier form valid estimator inputs");
        Ok(TempoPayloadBuilder::new(
            pool,
            ctx.provider().clone(),
            ctx.task_executor().clone(),
            evm_config,
            TempoPayloadBuilderConfig {
                desired_gas_limit,
                is_dev: ctx.is_dev(),
                state_provider_metrics: self.state_provider_metrics,
                enable_prewarming: self.enable_prewarming,
                skip_state_root: ctx.config().tree_config().skip_state_root(),
                enable_parallel: self.enable_parallel,
                enable_bal: self.enable_bal,
                quitter: self.quitter,
                quitter_immediate: self.quitter_immediate,
                quitter_handoff: self.quitter_handoff,
                quitter_initial_bytes: self.quitter_initial_bytes,
            },
            estimator,
        ))
    }
}

/// Parses `value` as an address list, falling back to reading it as a file.
fn parse_address_filter(value: &str) -> Result<AddressFilter, String> {
    match value.parse::<AddressFilter>() {
        Ok(filter) => Ok(filter),
        Err(list_error) => {
            let contents = std::fs::read_to_string(value).map_err(|file_error| {
                format!(
                    "invalid address list ({list_error}); failed to read `{value}` as a file: {file_error}"
                )
            })?;

            contents
                .parse::<AddressFilter>()
                .map_err(|error| format!("invalid address list in `{value}`: {error}"))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy_primitives::Address;
    use clap::Parser;
    use reth_db_common::init::init_genesis;
    use reth_provider::{
        ProviderError, StageCheckpointWriter, providers::BlockchainProvider,
        test_utils::create_test_provider_factory_with_node_types,
    };
    use reth_stages_types::{StageCheckpoint, StageId};
    use tempo_chainspec::spec::DEV;

    #[test]
    fn amm_liquidity_cache_starts_during_interrupted_pipeline_sync() -> eyre::Result<()> {
        let factory = create_test_provider_factory_with_node_types::<TempoNode>(DEV.clone());
        init_genesis(&factory)?;
        // Execution committed past Finish, as when the node stops mid pipeline run.
        let provider_rw = factory.provider_rw()?;
        provider_rw.save_stage_checkpoint(StageId::Execution, StageCheckpoint::new(1))?;
        provider_rw.commit()?;

        let provider = BlockchainProvider::new(factory.clone())?;
        let genesis_hash = DEV.genesis_hash();
        assert!(matches!(
            provider.state_by_block_hash(genesis_hash),
            Err(ProviderError::StateUnavailableDuringSync)
        ));
        let cache = AmmLiquidityCache::new(&provider)?;
        assert!(cache.is_empty());

        // The pipeline finishes, so pool maintenance can repopulate the cache.
        let provider_rw = factory.provider_rw()?;
        provider_rw.save_stage_checkpoint(StageId::Execution, StageCheckpoint::new(0))?;
        provider_rw.commit()?;
        cache.repopulate(&provider)?;
        assert!(!cache.is_empty());

        Ok(())
    }

    #[test]
    fn initial_byte_budget_requires_quitter() {
        #[derive(Parser)]
        struct Args {
            #[command(flatten)]
            node: TempoNodeArgs,
        }
        let flag = "--builder.quitter-initial-bytes";
        let missing = Args::try_parse_from(["tempo", flag, "1024"]).err().unwrap();
        assert_eq!(
            missing.kind(),
            clap::error::ErrorKind::MissingRequiredArgument
        );

        let zero = Args::try_parse_from(["tempo", "--builder.quitter", flag, "0"])
            .err()
            .unwrap();
        assert_eq!(zero.kind(), clap::error::ErrorKind::ValueValidation);

        let off = Args::try_parse_from(["tempo", "--builder.quitter"]).unwrap();
        assert_eq!(
            off.node.payload_builder_builder().quitter_initial_bytes,
            None
        );

        let limited = Args::try_parse_from(["tempo", "--builder.quitter", flag, "1024"]).unwrap();
        assert_eq!(
            limited.node.payload_builder_builder().quitter_initial_bytes,
            NonZeroUsize::new(1024)
        );
    }

    #[test]
    fn immediate_freeze_requires_quitter_and_preserves_bal() {
        #[derive(Parser)]
        struct Args {
            #[command(flatten)]
            node: TempoNodeArgs,
        }
        let missing = Args::try_parse_from(["tempo", "--builder.quitter-immediate"])
            .err()
            .expect("immediate mode requires pool speculation");
        assert_eq!(
            missing.kind(),
            clap::error::ErrorKind::MissingRequiredArgument
        );
        let paced = Args::try_parse_from(["tempo", "--builder.quitter"]).unwrap();
        assert!(!paced.node.bench_lagged_blockhash);
        assert!(!paced.node.pool_builder().bench_direct_gossip);
        assert!(Args::try_parse_from(["tempo", "--txpool.bench-direct-gossip"]).is_err());
        let direct =
            Args::try_parse_from(["tempo", "--builder.quitter", "--txpool.bench-direct-gossip"])
                .unwrap();
        assert!(direct.node.pool_builder().bench_direct_gossip);
        assert!(!paced.node.payload_builder_builder().quitter_handoff);
        let missing = Args::try_parse_from(["tempo", "--builder.quitter-handoff"])
            .err()
            .expect("handoff requires pool speculation");
        assert_eq!(
            missing.kind(),
            clap::error::ErrorKind::MissingRequiredArgument
        );
        let handoff =
            Args::try_parse_from(["tempo", "--builder.quitter", "--builder.quitter-handoff"])
                .unwrap();
        assert!(handoff.node.payload_builder_builder().quitter_handoff);
        let lagged = Args::try_parse_from(["tempo", "--builder.bench-lagged-blockhash"]).unwrap();
        assert!(lagged.node.bench_lagged_blockhash);
        assert!(!lagged.node.payload_builder_builder().quitter);
        assert!(!paced.node.payload_builder_builder().quitter_immediate);
        let immediate =
            Args::try_parse_from(["tempo", "--builder.quitter", "--builder.quitter-immediate"])
                .unwrap();
        let config = immediate.node.payload_builder_builder();
        assert!(config.quitter_immediate && config.quitter && config.enable_bal);
    }

    #[test]
    fn build_time_multiplier_cli_rejects_values_outside_learned_range() {
        #[derive(Parser)]
        struct Args {
            #[command(flatten)]
            node: TempoNodeArgs,
        }
        let args =
            Args::try_parse_from(["tempo", "--builder.build-time-multiplier", "1.7"]).unwrap();
        assert_eq!(args.node.builder_build_time_multiplier.get(), 1.7);

        for value in ["0.9", "1.8", "NaN", "inf", "fast"] {
            let error = Args::try_parse_from(["tempo", "--builder.build-time-multiplier", value])
                .err()
                .expect("value is rejected");
            assert_eq!(error.kind(), clap::error::ErrorKind::ValueValidation);
        }
    }

    #[test]
    fn lane_limit_cli_reaches_pool_builder() {
        #[derive(Parser)]
        struct Args {
            #[command(flatten)]
            node: TempoNodeArgs,
        }
        let defaults = Args::try_parse_from(["tempo"]).unwrap();
        assert_eq!(
            defaults.node.max_txs_per_lane,
            super::DEFAULT_MAX_TXS_PER_LANE
        );
        let args = Args::try_parse_from(["tempo", "--txpool.max-txs-per-lane", "64"]).unwrap();
        assert_eq!(args.node.pool_builder().max_txs_per_lane, 64);
        assert_eq!(
            args.node
                .pool_builder()
                .with_max_txs_per_lane(32)
                .max_txs_per_lane,
            32
        );
    }

    #[test]
    fn delayed_max_count_cli_reaches_pool_builder() {
        #[derive(Parser)]
        struct Args {
            #[command(flatten)]
            node: TempoNodeArgs,
        }
        let defaults = Args::try_parse_from(["tempo"]).unwrap();
        assert_eq!(
            defaults.node.pool_builder().delayed_max_count,
            DEFAULT_DELAYED_MAX_COUNT
        );

        let args = Args::try_parse_from(["tempo", "--txpool.delayed-max-count", "10"]).unwrap();
        assert_eq!(args.node.pool_builder().delayed_max_count.get(), 10);

        assert!(Args::try_parse_from(["tempo", "--txpool.delayed-max-count", "0"]).is_err());
    }

    #[test]
    fn tempo_node_maps_pool_builder() {
        let node = TempoNode::new(
            &TempoNodeArgs {
                aa_valid_after_max_secs: 12,
                ..Default::default()
            },
            None,
        )
        .map_pool_builder(|pool| pool.with_max_tempo_authorizations(7));

        assert_eq!(node.pool_builder.aa_valid_after_max_secs, 12);
        assert_eq!(node.pool_builder.max_tempo_authorizations, 7);
    }

    #[test]
    fn tempo_node_disables_fee_amm_pool_check() {
        let node =
            TempoNode::default().map_pool_builder(|pool| pool.with_disable_fee_amm_check(true));

        assert!(node.pool_builder.disable_fee_amm_check);
    }

    #[test]
    fn tempo_node_configures_address_filter() {
        let address = Address::with_last_byte(1);
        let node = TempoNode::new(
            &TempoNodeArgs {
                txpool_filter: Some(AddressFilter::new([address])),
                ..Default::default()
            },
            None,
        );

        assert_eq!(node.pool_builder.address_filter.len(), 1);
        assert!(node.pool_builder.address_filter.contains(&address));
    }

    #[test]
    fn tempo_node_sets_pool_builder() {
        let node = TempoNode::default().with_pool_builder(TempoPoolBuilder {
            aa_valid_after_max_secs: 42,
            ..Default::default()
        });

        assert_eq!(node.pool_builder.aa_valid_after_max_secs, 42);
    }

    #[test]
    fn tempo_node_maps_payload_builder_builder() {
        let node = TempoNode::new(&TempoNodeArgs::default(), None).map_payload_builder_builder(
            |mut payload| {
                payload.state_provider_metrics = true;
                payload
            },
        );

        assert!(node.payload_builder_builder.state_provider_metrics);
        assert_eq!(
            node.payload_builder_builder.build_time_multiplier,
            TempoNodeArgs::default().builder_build_time_multiplier
        );
    }

    #[test]
    fn tempo_node_sets_payload_builder_builder() {
        let node = TempoNode::default().with_payload_builder_builder(TempoPayloadBuilderBuilder {
            state_provider_metrics: true,
            ..Default::default()
        });

        assert!(node.payload_builder_builder.state_provider_metrics);
    }

    #[test_case::test_case(998; "same second")]
    #[test_case::test_case(999; "next second")]
    fn dev_payload_timestamp_advances_past_future_parent(timestamp_millis_part: u64) {
        let timestamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs()
            + 3600;
        let mut header = TempoHeader {
            timestamp_millis_part,
            ..Default::default()
        };
        header.inner.timestamp = timestamp;
        let parent = SealedHeader::new_unhashed(header);

        let attributes = TempoPayloadAttributesBuilder::new().build(&parent);

        assert_eq!(attributes.timestamp_millis(), parent.timestamp_millis() + 1);
    }
}
