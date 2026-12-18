//! Tempo Zone Node configuration.
//!
//! This is a lightweight L2 node built on reth's node builder infrastructure.
//! It reuses Tempo's EVM, primitives, and pool, but with noop consensus/network/payload.

use crate::{
    DepositAllowlist, DepositAllowlistAdmin, ZoneConsensus, ZoneEngine,
    deposit_allowlist::{
        AllowlistMirror, AllowlistRelay, DepositAllowlistApiServer as _, apply_relayed_requests,
        mirror_leader,
    },
    follower::PeerTipRegistry,
    forced_recovery::{self, FORCED_RECOVERY_FILE_NAME},
    replication::{BACKFILL_SERVE_QUEUE_CAPACITY, serve_backfill_requests},
    role::{
        EventSinks, LeaderSequencerDeps, RoleControllerContext, SharedRoleStatus,
        route_backfill_requests, route_backfill_responses, route_events_to_generations,
        run_role_controller,
    },
    rpc::{
        NodeZoneDebugApi, OperatorWeb3Api, OperatorZoneApi, SequencerRpcContext,
        ZoneApiServer as _, ZoneRpc, ZoneRpcApi, operator_get_code_module,
        operator_zone_rpc_module, start_redacted_rpc,
    },
    settlement_attestation::AttestationContext,
};
use alloy_chains::Chain;
use alloy_consensus::{BlockHeader as _, TxReceipt as _};
use alloy_eips::{BlockNumberOrTag, NumHash};
use alloy_primitives::{Address, U256};
use alloy_provider::{DynProvider, Provider as _};
use alloy_signer_local::PrivateKeySigner;
use alloy_sol_types::SolEvent as _;
use evm2::registry::HandlerError;
use eyre::{OptionExt as _, WrapErr as _};
use k256::SecretKey;
use reth_chainspec::EthChainSpec;
use reth_eth_wire_types::primitives::BasicNetworkPrimitives;
use reth_node_api::{
    AddOnsContext, FullNodeComponents, FullNodeTypes, NodeAddOns, NodeTypes,
    PayloadAttributesBuilder, PayloadTypes,
};
use reth_node_builder::{
    BuilderContext, DebugNode, Node, NodeAdapter,
    components::{
        BasicPayloadServiceBuilder, ComponentsBuilder, ConsensusBuilder, ExecutorBuilder,
        NoopNetworkBuilder, PoolBuilder, spawn_maintenance_tasks,
    },
    rpc::{
        BasicEngineValidatorBuilder, EngineValidatorAddOn, EthApiBuilder, NoopEngineApiBuilder,
        PayloadValidatorBuilder, RethRpcAddOns, RpcAddOns,
    },
};
use reth_primitives_traits::SealedHeader;
use reth_provider::ChainSpecProvider;
use reth_rpc_api::Web3ApiServer as _;
use reth_rpc_builder::Identity;
use reth_storage_api::{
    BlockNumReader, EmptyBodyStorage, HeaderProvider, ReceiptProvider, StateProvider,
    StateProviderFactory,
};
use reth_tasks::TaskExecutor;
use reth_transaction_pool::{
    Pool, PoolTransaction, TransactionValidationTaskExecutor, blobstore::InMemoryBlobStore,
    error::InvalidPoolTransactionError,
};
use std::{
    num::NonZeroU32,
    path::PathBuf,
    sync::{Arc, OnceLock},
    time::Duration,
};
use tempo_alloy::{TempoNetwork, provider::ext::TempoProviderBuilderExt as _};
use tempo_chainspec::spec::TempoHardforks as _;
use tempo_contracts::zones::{
    LegacyTempoAdvanced, TempoAdvanced, ZONE_INBOX_ADDRESS, ZONE_OUTBOX_ADDRESS,
    ZonePortal::{self},
};
use tempo_node::{
    DEFAULT_AA_VALID_AFTER_MAX_SECS,
    engine::{EagerHeaderValidatorBuilder, TempoEngineValidator},
    rpc::TempoEthApiBuilder,
};
use tempo_precompiles::tip20::TIP20Token;
use tempo_primitives::{
    self as primitives, TempoHeader, TempoPrimitives, TempoTxEnvelope, TempoTxType,
};
use tempo_transaction_pool::{
    AA2dPool, AA2dPoolConfig, TempoTransactionPool, TempoTransactionPoolExt,
    amm::AmmLiquidityCache,
    delayed_pool::DelayedPoolConfig,
    ordering::TempoTipOrdering,
    transaction::{TempoPoolTransactionError, TempoPooledTransaction},
    validator::{DEFAULT_MAX_TEMPO_AUTHORIZATIONS, TempoTransactionValidator},
};
use tokio::sync::mpsc::{Receiver, Sender};
use tracing::{debug, info, warn};
use zone_chainspec::ZoneChainSpec;
use zone_evm::ZoneEvmConfig;
use zone_l1::{
    DeferredWorkRecovery, DepositQueue, DepositQueuePosition, EncryptionKeyRing,
    EncryptionKeyRotation, L1BlockTracker, L1Subscriber, L1SubscriberConfig, LeaderTransition,
    LeadershipSink, TempoStateExt, encryption_key_address, initialize_portal_pause,
    state::{EnabledTokenRegistry, L1StateCache, L1StateProvider, L1StateProviderConfig},
    watch_portal_pause,
};
use zone_p2p::{
    AllowlistPorts, BackfillCommand, BackfillRequest, LeadershipSchedule, LeadershipState,
    P2pCommand, P2pConfig, P2pNetworkId, P2pPeerId, ZoneManifest, spawn_p2p,
};
use zone_payload::{
    DEFAULT_WITHDRAWAL_BATCH_INTERVAL_BLOCKS, TransferAllowlist, WithdrawalRevealEncryptor,
    ZonePayloadAttributes, ZonePayloadFactory, ZonePayloadTypes, validate_transfer_calls,
};
use zone_primitives::constants::{decode_l1_chain_id, zone_chain_id};
use zone_rpc::ZoneDebugApiRpcServer;
use zone_sequencer::{
    BatchAnchorConfig, ProofCollectorConfig, ProofCollectorHandle, ProverAddresses,
    SettlementManager, SettlementProver, SettlementProverConfig, WithdrawalBatchLimits,
    ZoneCreationProofs, ZoneSequencerConfig, attestation::AttestationDomain,
    create_proof_collector, spawn_settlement_prover, spawn_zone_sequencer,
};

/// TIP-1210: refuses to produce Zone block 1 on a genesis other than the canonical one, since such
/// a block could never settle. `initial_tempo_block_number` is the Tempo block in genesis'
/// `TempoState`, the one before the Zone's creation block; `saved_creation_proofs` replaces
/// fetching the creation proofs from Tempo.
///
/// Zones created before T16 keep their genesis: they pass after fetching only the creation
/// header (or the tip, if the checkpoint is the tip), which Tempo RPCs always serve, so neither
/// missing nor invalid proofs fail them. Neither do Zones whose `portal` has a nonzero
/// `blockHash` at the Tempo tip. The portal must exist at the tip.
async fn ensure_canonical_genesis(
    l1_provider: &DynProvider<TempoNetwork>,
    chain_spec: &ZoneChainSpec,
    portal: Address,
    initial_tempo_block_number: u64,
    saved_creation_proofs: Option<&ZoneCreationProofs>,
) -> eyre::Result<()> {
    let creation_block_number = initial_tempo_block_number
        .checked_add(1)
        .ok_or_eyre("Tempo genesis checkpoint block number overflows")?;
    let creation_header = match l1_provider
        .get_header_by_number(creation_block_number.into())
        .await
        .wrap_err_with(|| format!("fetch Tempo creation header {creation_block_number}"))?
    {
        Some(header) => header,
        // The portal exists by the tip, so if the checkpoint is the tip, the portal was created
        // at or before it, at a fork no later than the tip's.
        None => l1_provider
            .get_header_by_number(BlockNumberOrTag::Latest)
            .await
            .wrap_err("fetch Tempo tip")?
            .ok_or_eyre("Tempo RPC returned no latest header")?,
    };
    if !chain_spec
        .tempo_hardfork_at(creation_header.timestamp())
        .is_t16()
    {
        return Ok(());
    }
    // Once batch 1 settled, the SPF already accepted this genesis, and a fresh replica can no
    // longer fetch the creation proofs.
    if !ZonePortal::new(portal, l1_provider)
        .blockHash()
        .call()
        .await
        .wrap_err_with(|| format!("read blockHash of portal {portal}"))?
        .is_zero()
    {
        return Ok(());
    }
    let zone_id = chain_spec.zone_id();
    let fetched;
    let creation_proofs = match saved_creation_proofs {
        Some(saved) => {
            saved
                .ensure_finalized(l1_provider)
                .await
                .wrap_err("saved Zone creation proofs are not on finalized Tempo")?;
            saved
        }
        None => {
            fetched = ZoneCreationProofs::fetch(l1_provider, zone_id, initial_tempo_block_number)
                .await
                .wrap_err("failed to fetch Zone creation proofs for the genesis check")?;
            &fetched
        }
    };
    creation_proofs
        .ensure_canonical_genesis(zone_id, chain_spec, chain_spec.genesis_header())
        .wrap_err("refusing to produce Zone block 1")?;
    Ok(())
}

fn validate_zone_chain_id(parent_chain_id: u64, zone_id: u32, chain_id: u64) -> eyre::Result<()> {
    let expected = zone_chain_id(parent_chain_id, zone_id)?;
    eyre::ensure!(
        chain_id == expected,
        "chain ID mismatch: portal zone ID {zone_id} on parent chain {parent_chain_id} requires chain_id={expected}, but genesis has {chain_id}"
    );
    Ok(())
}

fn validate_configured_zone_id(
    source: &str,
    configured_zone_id: u32,
    portal_zone_id: u32,
) -> eyre::Result<()> {
    eyre::ensure!(
        configured_zone_id == portal_zone_id,
        "zone ID mismatch: {source} has {configured_zone_id}, but portal has {portal_zone_id}"
    );
    Ok(())
}

/// Network primitives for Zone Nodes
type ZoneNetworkPrimitives = BasicNetworkPrimitives<TempoPrimitives, TempoTxEnvelope>;

/// Sequencer-side sender reveal encryptor used while building
/// `finalizeWithdrawalBatch` system transactions.
///
/// The encrypted sender payload is hashed into withdrawal data, so ECIES must
/// not use fresh randomness here. This implementation derives reproducible
/// encryption material from the sequencer encryption key, zone id, reveal key,
/// sender, withdrawal transaction hash, and fallback nonce, which keeps identical
/// withdrawal batches byte-for-byte stable across sequencers.
struct SequencerWithdrawalRevealEncryptor {
    encryption_key: Arc<SecretKey>,
    zone_id: u32,
}

impl SequencerWithdrawalRevealEncryptor {
    fn new(encryption_key: SecretKey, zone_id: u32) -> Self {
        Self {
            encryption_key: Arc::new(encryption_key),
            zone_id,
        }
    }
}

impl std::fmt::Debug for SequencerWithdrawalRevealEncryptor {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SequencerWithdrawalRevealEncryptor")
            .field("zone_id", &self.zone_id)
            .finish_non_exhaustive()
    }
}

impl WithdrawalRevealEncryptor for SequencerWithdrawalRevealEncryptor {
    fn encrypt_sender(
        &self,
        reveal_to: &[u8],
        sender: Address,
        tx_hash: alloy_primitives::B256,
        fallback_nonce: u64,
    ) -> Option<Vec<u8>> {
        zone_precompiles::ecies::encrypt_authenticated_withdrawal_deterministic(
            &self.encryption_key,
            self.zone_id,
            reveal_to,
            sender,
            tx_hash,
            fallback_nonce,
        )
    }
}

/// Configuration for the sequencer background tasks
#[derive(Debug, Clone)]
pub struct ZoneSequencerAddOnsConfig {
    /// Shared sequencer signer used for block production and encryption.
    pub sequencer_signer: PrivateKeySigner,
    /// Individual manifest-node signer used for L1 settlement transactions.
    pub l1_transaction_signer: Option<PrivateKeySigner>,
    /// Zone ID used by sequencer encryption.
    pub zone_id: u32,
    /// Fallback interval for reconciling the canonical Zone head.
    pub zone_poll_interval: Duration,
    /// EIP-2935 history and safety-margin limits used by the batch submitter.
    pub batch_anchor_config: BatchAnchorConfig,
    /// How often the withdrawal processor polls the L1 queue.
    pub withdrawal_poll_interval: Duration,
    /// Gas and concurrency limits for withdrawal processing transactions.
    pub withdrawal_batch_limits: WithdrawalBatchLimits,
    /// Depositor and transfer allowlist enforced while leading. `None` credits every deposit and
    /// admits every transfer.
    pub deposit_allowlist: Option<DepositAllowlist>,
    /// Saved Tempo headers and portal proofs around the Zone's creation block, used for the
    /// genesis check before block 1 and for the first batch's witness. `None` fetches them from
    /// the Tempo RPC when needed.
    pub creation_proofs: Option<ZoneCreationProofs>,
}

/// Configuration for the Zone redacted RPC server extension.
#[derive(Debug, Clone, Default)]
pub struct ZoneRedactedRpcConfig {
    /// Port for RPC traffic.
    pub redacted_rpc_port: u16,
    /// Zone ID used by redacted RPC authentication.
    pub zone_id: u32,
    /// Max duration for redacted RPC auth.
    pub max_auth_token_validity: Duration,
}

/// Tempo Zone node type configuration.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct ZoneNode {
    /// Queue of L1 deposit messages to be included in the next zone block.
    deposit_queue: DepositQueue,
    /// Configuration for the L1 event subscriber (RPC endpoint, retries, etc.).
    l1_config: L1SubscriberConfig,
    /// Configuration for the L1 state provider (contract addresses, query parameters).
    l1_state_provider_config: L1StateProviderConfig,
    /// Shared L1 state cache (enabled tokens, zone metadata, etc.).
    l1_state_cache: L1StateCache,
    /// Shared registry of tokens enabled for this zone.
    enabled_tokens: EnabledTokenRegistry,
    /// L1 anchors independently observed and applied by the subscriber.
    l1_block_tracker: L1BlockTracker,
    /// Private encryption keys bound by finalized Portal rotation events.
    encryption_keys: Option<EncryptionKeyRing>,
    /// Address of the L1 deposit portal contract.
    portal_address: Address,
    /// Number of zone blocks between withdrawal batch boundaries.
    withdrawal_batch_interval_blocks: u64,
    /// Encrypts authenticated-withdrawal sender reveal data during payload construction.
    withdrawal_reveal_encryptor: Option<Arc<dyn WithdrawalRevealEncryptor>>,
    /// TIP-1094 address keys in version order, which this node initializes when it builds blocks.
    virtual_address_keys: Vec<(u8, zone_payload::VirtualAddressKey)>,
    /// Redacted RPC config.
    redacted_rpc_config: ZoneRedactedRpcConfig,
    /// Optional sequencer config. When set, sequencer tasks are spawned.
    sequencer_config: Option<ZoneSequencerAddOnsConfig>,
    /// Remote provers whose attested proofs gate settlement. `None` disables SPF validation.
    prover_addresses: Option<ProverAddresses>,
    /// Optional static Zone P2P networking config.
    p2p_config: Option<P2pConfig>,
    /// Admin whose signed allowlist writes an RPC-only node relays to the sequencers.
    deposit_allowlist_admin: Option<DepositAllowlistAdmin>,
    /// Copy of the sequencers' allowlist that an RPC-only node checks transfers against.
    allowlist_mirror: AllowlistMirror,
    /// Whether a consumer outside this builder drains the deposit queue.
    external_deposit_consumer: bool,
    /// Whether pool admission requires the sender or fee payer to hold an enabled zone token.
    require_enabled_token_balance: bool,
}

impl ZoneNode {
    // Creates a new ZoneNode
    pub fn new(
        l1_rpc_url: String,
        portal_address: Address,
        l1_fetch_concurrency: usize,
        retry_connection_interval: Duration,
    ) -> Self {
        let deposit_queue = DepositQueue::default();

        let l1_state_cache = L1StateCache::new();
        let enabled_tokens = EnabledTokenRegistry::default();
        let l1_block_tracker = L1BlockTracker::default();
        let l1_config = L1SubscriberConfig {
            l1_rpc_url: l1_rpc_url.clone(),
            portal_address,
            l1_fetch_concurrency,
            retry_connection_interval,
            retain_portal_evidence: false,
            deferred_work: None,
        };

        let l1_state_provider_config = L1StateProviderConfig {
            l1_rpc_url,
            portal_address,
            retry_connection_interval,
            ..Default::default()
        };

        Self {
            deposit_queue,
            l1_config,
            l1_state_provider_config,
            l1_state_cache,
            enabled_tokens,
            l1_block_tracker,
            encryption_keys: None,
            portal_address,
            withdrawal_batch_interval_blocks: DEFAULT_WITHDRAWAL_BATCH_INTERVAL_BLOCKS,
            withdrawal_reveal_encryptor: None,
            virtual_address_keys: Vec::new(),
            redacted_rpc_config: ZoneRedactedRpcConfig::default(),
            sequencer_config: None,
            prover_addresses: None,
            p2p_config: None,
            deposit_allowlist_admin: None,
            allowlist_mirror: AllowlistMirror::default(),
            external_deposit_consumer: false,
            require_enabled_token_balance: false,
        }
    }

    /// Reject pool transactions whose sender and fee payer hold no token enabled for the zone.
    pub fn with_enabled_token_balance_admission(mut self) -> Self {
        self.require_enabled_token_balance = true;
        self
    }

    /// On an RPC-only node, serve the `zoneAdmin` allowlist methods and relay writes signed by
    /// `admin` to every sequencer. Without it, the node does not serve those methods.
    pub fn with_deposit_allowlist_relay(mut self, admin: DepositAllowlistAdmin) -> Self {
        self.deposit_allowlist_admin = Some(admin);
        self
    }

    /// Set the redacted RPC configuration.
    pub fn with_redacted_rpc(mut self, config: ZoneRedactedRpcConfig) -> Self {
        self.redacted_rpc_config = config;
        self
    }

    /// Retain authenticated Portal logs for an external observer.
    pub fn with_portal_evidence_retention(mut self) -> Self {
        self.l1_config.retain_portal_evidence = true;
        self
    }

    /// Set the sequencer configuration. When set, batch submission and
    /// withdrawal processing tasks are spawned during node launch.
    pub fn with_sequencer(mut self, config: ZoneSequencerAddOnsConfig) -> Self {
        let encryption_key = SecretKey::from(config.sequencer_signer.credential());
        self.withdrawal_reveal_encryptor = Some(Arc::new(SequencerWithdrawalRevealEncryptor::new(
            encryption_key.clone(),
            config.zone_id,
        )));
        self = self.with_deposit_decryption_keys([encryption_key]);
        self.sequencer_config = Some(config);
        self
    }

    /// Require SPF validation and a Nitro NSM attestation from the prover assigned to the live
    /// L1 hardfork before settlement. Requires a sequencer and implies proof persistence.
    pub fn with_prover(mut self, prover_addresses: ProverAddresses) -> Self {
        self.prover_addresses = Some(prover_addresses);
        self
    }

    /// Add private keys that may be referenced by finalized encrypted deposits.
    pub fn with_deposit_decryption_keys(
        mut self,
        keys: impl IntoIterator<Item = SecretKey>,
    ) -> Self {
        let ring = self
            .encryption_keys
            .get_or_insert_with(EncryptionKeyRing::default);
        for key in keys {
            ring.add_candidate(key);
        }
        self
    }

    /// Declare that a consumer outside this builder drains [`Self::deposit_queue`].
    ///
    /// Callers that drive their own [`crate::ZoneEngine`] against the shared queue — such as test
    /// harnesses — must opt in so node startup knows the Zone chain can advance.
    pub fn with_external_deposit_consumer(mut self) -> Self {
        self.external_deposit_consumer = true;
        self
    }

    /// Enable static Zone P2P networking for this node.
    pub fn with_p2p(mut self, config: P2pConfig) -> Self {
        self.p2p_config = Some(config);
        self
    }

    /// Initialize `key` as TIP-1094 address key version 1 once T15 is active.
    ///
    /// The key is written to zone state in a block's calldata, so every replica, prover and RPC
    /// node of the zone is inside its confidentiality boundary.
    pub fn with_virtual_address_key(self, key: zone_payload::VirtualAddressKey) -> Self {
        self.with_virtual_address_keys(vec![(1, key)])
    }

    /// TIP-1094 address keys to initialize, each with its version. Once T15 is active, each built
    /// block initializes the lowest listed version not yet in state. Initialized keys are read
    /// from state, so only keys not yet rotated in need to be configured.
    pub fn with_virtual_address_keys(
        mut self,
        keys: Vec<(u8, zone_payload::VirtualAddressKey)>,
    ) -> Self {
        self.virtual_address_keys = keys;
        self
    }

    /// Set the encryptor used for authenticated-withdrawal sender reveal data.
    pub fn with_withdrawal_reveal_encryptor(
        mut self,
        encryptor: Arc<dyn WithdrawalRevealEncryptor>,
    ) -> Self {
        self.withdrawal_reveal_encryptor = Some(encryptor);
        self
    }

    /// Set the parent L1 chain ID, avoiding a startup RPC lookup.
    pub fn with_l1_chain_id(mut self, chain_id: u64) -> Self {
        self.l1_state_provider_config.chain_id = Some(chain_id);
        self
    }

    /// Bound L1 state-provider retries for callers that must fail finitely on cache misses.
    pub fn with_l1_state_provider_retry_limits(
        mut self,
        transport_retries: u32,
        sync_attempts: NonZeroU32,
    ) -> Self {
        self.l1_state_provider_config.max_retries = transport_retries;
        self.l1_state_provider_config.max_sync_attempts = Some(sync_attempts);
        self
    }

    /// Set the number of zone blocks between empty withdrawal batch
    /// finalization.
    pub fn with_withdrawal_batch_interval_blocks(mut self, interval_blocks: u64) -> Self {
        self.withdrawal_batch_interval_blocks = interval_blocks.max(1);
        self
    }

    /// Returns the current deposit queue
    pub fn deposit_queue(&self) -> DepositQueue {
        self.deposit_queue.clone()
    }

    /// Returns the current l1 state cache
    pub fn l1_state_cache(&self) -> L1StateCache {
        self.l1_state_cache.clone()
    }

    /// Returns the shared enabled-token registry.
    pub fn enabled_tokens(&self) -> EnabledTokenRegistry {
        self.enabled_tokens.clone()
    }

    /// Returns the L1 block observation tracker.
    pub fn l1_block_tracker(&self) -> L1BlockTracker {
        self.l1_block_tracker.clone()
    }

    /// Returns the shared encrypted-deposit key ring, when configured.
    pub fn deposit_decryption_keys(&self) -> Option<EncryptionKeyRing> {
        self.encryption_keys.clone()
    }
}

impl NodeTypes for ZoneNode {
    type Primitives = TempoPrimitives;
    type ChainSpec = ZoneChainSpec;
    type Storage = EmptyBodyStorage<TempoTxEnvelope, TempoHeader>;
    type Payload = ZonePayloadTypes;
}

/// Addons for Tempo Zone nodes.
pub struct ZoneAddOns<N>
where
    N: FullNodeComponents<Types = ZoneNode, Evm = ZoneEvmConfig>,
    N::Pool: TempoTransactionPoolExt<Transaction = TempoPooledTransaction>,
{
    inner: RpcAddOns<
        N,
        TempoEthApiBuilder<N>,
        ZoneEngineValidatorBuilder,
        NoopEngineApiBuilder,
        EagerHeaderValidatorBuilder<BasicEngineValidatorBuilder<ZoneEngineValidatorBuilder>>,
        Identity,
    >,
    /// Queue of L1 deposit messages to be included in the next zone block.
    deposit_queue: DepositQueue,
    /// Configuration for the L1 event subscriber
    l1_config: L1SubscriberConfig,
    /// Shared L1 state cache updated by the subscriber.
    l1_state_cache: L1StateCache,
    /// Shared registry of tokens enabled for this zone.
    enabled_tokens: EnabledTokenRegistry,
    /// L1 anchors independently observed and applied by the subscriber.
    l1_block_tracker: L1BlockTracker,
    /// Private encryption keys bound by finalized Portal rotation events.
    encryption_keys: Option<EncryptionKeyRing>,
    /// ZonePortal address on L1.
    portal_address: Address,
    /// Redacted RPC configuration.
    redacted_rpc_config: ZoneRedactedRpcConfig,
    /// Sequencer configuration.
    sequencer_config: Option<ZoneSequencerAddOnsConfig>,
    /// Remote provers whose attested proofs gate settlement.
    prover_addresses: Option<ProverAddresses>,
    /// Static Zone P2P networking configuration.
    p2p_config: Option<P2pConfig>,
    /// Admin whose signed allowlist writes an RPC-only node relays to the sequencers.
    deposit_allowlist_admin: Option<DepositAllowlistAdmin>,
    /// Copy of the sequencers' allowlist that an RPC-only node keeps current.
    allowlist_mirror: AllowlistMirror,
    /// Whether a consumer outside this builder drains the deposit queue.
    external_deposit_consumer: bool,
}

impl<N> std::fmt::Debug for ZoneAddOns<N>
where
    N: FullNodeComponents<Types = ZoneNode, Evm = ZoneEvmConfig>,
    N::Pool: TempoTransactionPoolExt<Transaction = TempoPooledTransaction>,
{
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ZoneAddOns").finish_non_exhaustive()
    }
}

impl<N> ZoneAddOns<NodeAdapter<N>>
where
    N: FullNodeTypes<Types = ZoneNode>,
{
    /// Creates a new ZoneAddOns instance.
    pub(crate) fn new(
        deposit_queue: DepositQueue,
        l1_config: L1SubscriberConfig,
        l1_state_cache: L1StateCache,
        enabled_tokens: EnabledTokenRegistry,
        l1_block_tracker: L1BlockTracker,
        encryption_keys: Option<EncryptionKeyRing>,
        portal_address: Address,
        redacted_rpc_config: ZoneRedactedRpcConfig,
        sequencer_config: Option<ZoneSequencerAddOnsConfig>,
        prover_addresses: Option<ProverAddresses>,
        p2p_config: Option<P2pConfig>,
        deposit_allowlist_admin: Option<DepositAllowlistAdmin>,
        allowlist_mirror: AllowlistMirror,
        external_deposit_consumer: bool,
    ) -> Self {
        Self {
            inner: RpcAddOns::new(
                TempoEthApiBuilder::default(),
                ZoneEngineValidatorBuilder,
                NoopEngineApiBuilder::default(),
                EagerHeaderValidatorBuilder::default(),
                Identity::default(),
                Default::default(),
            ),
            deposit_queue,
            l1_config,
            l1_state_cache,
            enabled_tokens,
            l1_block_tracker,
            encryption_keys,
            portal_address,
            redacted_rpc_config,
            sequencer_config,
            prover_addresses,
            p2p_config,
            deposit_allowlist_admin,
            allowlist_mirror,
            external_deposit_consumer,
        }
    }
}

/// P2P services that continue running after the network is initialized.
struct P2PRuntime {
    sinks: EventSinks,
    commands: Sender<P2pCommand>,
    backfill_commands: Sender<BackfillCommand>,
    attestation: AttestationContext,
    settlements: Option<SettlementManager>,
    schedule: LeadershipSchedule,
    local_ed25519_public_key: P2pPeerId,
    role_status: SharedRoleStatus,
    peer_tips: PeerTipRegistry,
    backfill_requests_rx: Receiver<BackfillRequest>,
    /// Deposit allowlist ports, taken when the relay or applier task starts.
    allowlist: Option<AllowlistPorts>,
    /// RPC-only nodes relay allowlist requests; quorum members answer them.
    is_rpc_only: bool,
}

impl<N> NodeAddOns<N> for ZoneAddOns<N>
where
    N: FullNodeComponents<Types = ZoneNode, Evm = ZoneEvmConfig>,
    N::Pool: TempoTransactionPoolExt<Transaction = TempoPooledTransaction>,
{
    type Handle = <RpcAddOns<
        N,
        TempoEthApiBuilder<N>,
        ZoneEngineValidatorBuilder,
        NoopEngineApiBuilder,
        EagerHeaderValidatorBuilder<BasicEngineValidatorBuilder<ZoneEngineValidatorBuilder>>,
        Identity,
    > as NodeAddOns<N>>::Handle;

    async fn launch_add_ons(mut self, ctx: AddOnsContext<'_, N>) -> eyre::Result<Self::Handle> {
        eyre::ensure!(
            self.sequencer_config.is_some()
                || self.p2p_config.is_some()
                || self.external_deposit_consumer,
            "no Zone chain advancement mechanism configured: enable a sequencer, configure P2P, or register an external deposit consumer"
        );

        let tempo_block_number = ctx.node.provider().latest()?.tempo_block_number()?;
        let latest_import =
            LatestImport::find(ctx.node.provider(), &ctx.node.provider().chain_spec())?;
        let l1_provider = zone_l1::rpc::connect_provider(
            &self.l1_config.l1_rpc_url,
            Some(self.l1_config.retry_connection_interval),
        )
        .await?;
        let l1_chain_id = l1_provider.get_chain_id().await?;
        let chain_spec = ctx.node.provider().chain_spec();
        let chain_id = chain_spec.genesis().config.chain_id;
        let genesis_zone_id = chain_spec.zone_id();
        // The CLI rejects a zero portal address. Programmatic test/dev nodes use it as an
        // explicit sentinel because they have no on-chain portal to bind against.
        if self.portal_address.is_zero() {
            warn!(
                target: "reth::cli",
                "Skipping portal-bound zone identity validation for a zero-address test/dev portal"
            );
        } else {
            let portal_zone_id = ZonePortal::new(self.portal_address, &l1_provider)
                .zoneId()
                .call()
                .await
                .map_err(|err| {
                    eyre::eyre!(
                        "failed to read zone ID from portal {}: {err}",
                        self.portal_address
                    )
                })?;

            validate_configured_zone_id("genesis", genesis_zone_id, portal_zone_id)?;
            validate_configured_zone_id(
                "redacted RPC configuration",
                self.redacted_rpc_config.zone_id,
                portal_zone_id,
            )?;
            if let Some(config) = self.sequencer_config.as_ref() {
                validate_configured_zone_id(
                    "sequencer configuration",
                    config.zone_id,
                    portal_zone_id,
                )?;
            }
            if let Some(config) = self.p2p_config.as_ref() {
                validate_configured_zone_id("P2P configuration", config.zone_id(), portal_zone_id)?;
            }
            validate_zone_chain_id(l1_chain_id, portal_zone_id, chain_id)?;
        }

        if let Some(config) = self.sequencer_config.as_ref()
            && !self.portal_address.is_zero()
            && ctx.node.provider().best_block_number()? == 0
        {
            // Boxed to keep this launch future, which tests poll on their own stack, small.
            Box::pin(ensure_canonical_genesis(
                &l1_provider,
                &chain_spec,
                self.portal_address,
                tempo_block_number,
                config.creation_proofs.as_ref(),
            ))
            .await?;
        }

        let last_operational = latest_import.l1_num_hash;
        let start = DepositQueuePosition::find(
            &l1_provider,
            self.portal_address,
            last_operational.number,
            // Synthetic-L1 nodes use the zero address to mean that no Portal is configured.
            latest_import
                .last_processed_deposit
                .filter(|_| !self.portal_address.is_zero()),
        )
        .await
        .wrap_err("failed to locate the first owed deposit queue entry on L1")?;
        if start.block_number <= tempo_block_number {
            self.l1_config.deferred_work = Some(DeferredWorkRecovery {
                last_operational,
                start,
            });
        }

        self.resolve_and_seed_tokens(&l1_provider, tempo_block_number)
            .await?;
        if let Some(keys) = self.encryption_keys.clone() {
            self.resolve_and_seed_encryption_keys(&l1_provider, tempo_block_number, &keys)
                .await?;
        }

        // Multi-sequencer mode: bootstrap the leadership schedule from the portal
        // snapshot at the local Tempo anchor, and install the transition sink before
        // the subscriber starts so no block is ever consumed ahead of its
        // leadership transition.
        let leadership_sink: Option<Arc<dyn LeadershipSink>> =
            if let Some(p2p) = self.p2p_config.as_ref() {
                let schedule = p2p.leadership();
                let snapshot_anchor = tempo_block_number;
                // Freeze the replay/live boundary before the subscriber starts. Historical identities
                // may authenticate transitions that were already finalized when this process began,
                // but must never authorize a leader selected later.
                let finalized_replay_boundary = async {
                    l1_provider
                        .get_header_by_number(BlockNumberOrTag::Finalized)
                        .await
                        .map_err(|err| {
                            eyre::eyre!("failed reading finalized L1 replay boundary: {err}")
                        })?
                        .map(|header| header.number())
                        .ok_or_else(|| eyre::eyre!("L1 finalized block is not available"))
                };
                let (historical_replay_through, ()) = tokio::try_join!(
                    finalized_replay_boundary,
                    seed_leadership_schedule(
                        &l1_provider,
                        self.portal_address,
                        snapshot_anchor,
                        p2p.manifest(),
                        &schedule,
                    ),
                )?;
                // Seed the applied anchor from the persisted checkpoint so it targets the leader
                // of the next anchor from the very start (and not after the first post-restart block)
                schedule.record_applied_anchor(snapshot_anchor);
                forced_recovery::restore(
                    &ctx.config
                        .datadir()
                        .data_dir()
                        .join(FORCED_RECOVERY_FILE_NAME),
                    p2p.manifest(),
                    &schedule,
                )?;
                Some(Arc::new(ScheduleLeadershipSink {
                    schedule,
                    manifest: p2p.manifest().clone(),
                    historical_replay_through,
                }))
            } else {
                None
            };

        let task_executor = ctx.node.task_executor().clone();
        if !self.portal_address.is_zero() {
            // Initialize the pause gate before block production starts, so a restart during a
            // pause does not produce blocks while ingestion catches up.
            initialize_portal_pause(&l1_provider, self.portal_address, &self.l1_block_tracker)
                .await;
            task_executor.spawn_critical_task(
                "portal-pause-watcher",
                watch_portal_pause(
                    l1_provider.clone(),
                    self.portal_address,
                    self.l1_block_tracker.clone(),
                ),
            );
        }

        let l1_subscriber = L1Subscriber::new(
            self.l1_config.clone(),
            ctx.node.provider().clone(),
            self.deposit_queue.clone(),
            self.enabled_tokens.clone(),
            self.l1_state_cache.clone(),
            self.l1_block_tracker.clone(),
            leadership_sink,
            self.encryption_keys.clone(),
        );
        task_executor.spawn_critical_task("l1-block-subscriber", Box::pin(l1_subscriber.run()));
        info!(target: "reth::cli", "L1 subscriber started with deposit enqueueing");

        // Start the Commonware network and the long-lived event router
        let sequencer_rpc_slot = Arc::new(std::sync::OnceLock::new());
        let mut p2p_runtime = if let Some(config) = self.p2p_config.take() {
            Some(
                Self::start_p2p(
                    config.with_storage_directory(ctx.config.datadir().data_dir().join("p2p")),
                    &l1_provider,
                    ctx.node.provider().chain_spec(),
                    l1_chain_id,
                    genesis_zone_id,
                    self.portal_address,
                    self.sequencer_config
                        .as_ref()
                        .map(|config| config.batch_anchor_config)
                        .unwrap_or_default(),
                    self.l1_config.l1_rpc_url.clone(),
                    self.l1_config.retry_connection_interval,
                    self.encryption_keys.clone().unwrap_or_default(),
                    &task_executor,
                    &sequencer_rpc_slot,
                    ctx.config
                        .datadir()
                        .data_dir()
                        .join(FORCED_RECOVERY_FILE_NAME),
                    self.l1_block_tracker.clone(),
                )
                .await?,
            )
        } else {
            None
        };

        let chain_id = ctx.node.provider().chain_spec().genesis().config.chain_id;
        let max_response_size = ctx
            .config
            .rpc
            .rpc_max_response_size
            .get()
            .saturating_mul(1024 * 1024) as usize;
        let provider = ctx.node.provider().clone();
        let zone_provider = provider.clone();
        let pool = ctx.node.pool().clone();
        let engine_handle = ctx.beacon_engine_handle.clone();
        let payload_builder = ctx.node.payload_builder_handle().clone();
        let operator_rpc_slot = sequencer_rpc_slot.clone();
        let operator_rpc_provider = provider.clone();
        let operator_zone_api = OperatorZoneApi::new(
            self.redacted_rpc_config.zone_id,
            chain_id,
            self.portal_address,
            l1_provider.clone(),
            provider.clone(),
        );
        let portal_address = self.portal_address;
        let get_code_l1_state = L1StateProvider::new_raw(
            L1StateProviderConfig::default(),
            self.l1_state_cache.clone(),
            l1_provider.clone(),
            tokio::runtime::Handle::current(),
        );
        let l1_state = get_code_l1_state.clone();
        let debug_l1_provider = l1_provider.clone();
        let evm_chain_spec = ctx.node.evm_config().chain_spec().clone();
        let datadir = ctx.config.datadir().data_dir().to_path_buf();
        // A sequencer serves its own allowlist. An RPC-only node mirrors the sequencers' lists and,
        // when configured with the admin, relays each call to every sequencer over P2P.
        let local_allowlist = self
            .sequencer_config
            .as_ref()
            .and_then(|config| config.deposit_allowlist.clone());
        let mut allowlist_rpc = local_allowlist
            .clone()
            .map(|allowlist| allowlist.into_rpc().remove_context());
        if let Some(runtime) = p2p_runtime.as_mut()
            && let Some(ports) = runtime.allowlist.take()
        {
            if !runtime.is_rpc_only {
                task_executor.spawn_critical_task(
                    "zone-deposit-allowlist-applier",
                    apply_relayed_requests(local_allowlist, ports.requests),
                );
            } else {
                task_executor.spawn_task(mirror_leader(
                    ports.client.clone(),
                    runtime.schedule.clone(),
                    self.allowlist_mirror.clone(),
                    pool.clone(),
                ));
                if let Some(admin) = self.deposit_allowlist_admin {
                    let relay = AllowlistRelay::new(
                        ports.client,
                        admin,
                        self.allowlist_mirror.clone(),
                        task_executor.clone(),
                    );
                    allowlist_rpc = Some(relay.into_rpc().remove_context());
                }
            }
        }
        let handle = self
            .inner
            .launch_add_ons_with(ctx, move |container| {
                if let Some(module) = allowlist_rpc {
                    container.modules.merge_http(module)?;
                }
                container.modules.add_or_replace_if_module_configured(
                    reth_rpc_builder::RethRpcModule::Web3,
                    OperatorWeb3Api.into_rpc(),
                )?;
                container
                    .modules
                    .merge_configured(operator_zone_api.into_rpc())?;
                // Only on transports that serve the eth namespace, like the methods they replace.
                container.modules.add_or_replace_if_module_configured(
                    reth_rpc_builder::RethRpcModule::Eth,
                    operator_get_code_module(
                        container.registry.eth_api().clone(),
                        get_code_l1_state,
                    )?,
                )?;
                container.modules.merge_configured(
                    NodeZoneDebugApi::new(container.registry.eth_api().clone(), debug_l1_provider)
                        .into_rpc(),
                )?;
                container.modules.merge_http(operator_zone_rpc_module(
                    genesis_zone_id,
                    portal_address,
                    operator_rpc_slot,
                    operator_rpc_provider,
                )?)?;
                Ok(())
            })
            .await?;

        // One proof collector and prover per node, shared by every leader generation.
        let mut proof_collector = None;
        let mut settlement_prover = None;
        if let Some(prover_addresses) = self.prover_addresses.clone() {
            let debug_api = Arc::new(NodeZoneDebugApi::new(
                handle.eth_handlers().api.clone(),
                l1_provider.clone(),
            ));
            let proof_collector_config = ProofCollectorConfig {
                directory: datadir.join("proofs"),
                debug_api,
                portal_address: self.portal_address,
                l1_provider: l1_provider.clone(),
            };
            let (collector, collector_task) =
                create_proof_collector(proof_collector_config, provider.clone()).await?;
            task_executor.spawn_critical_task("zone-proof-collector", collector_task);

            let addresses = prover_addresses.clone();
            let chain_spec = evm_chain_spec.clone();
            task_executor.spawn_critical_task("prover-upgrade-readiness", async move {
                addresses.monitor_upgrade_readiness(chain_spec).await;
            });
            let spf_config = SettlementProverConfig {
                parent_chain_id: l1_chain_id,
                zone_id: genesis_zone_id,
                chain_spec: evm_chain_spec,
                prover_addresses,
                creation_proofs: self
                    .sequencer_config
                    .as_ref()
                    .and_then(|config| config.creation_proofs.clone()),
            };
            // Repair a pre-existing canonical tail before admitting new blocks or starting
            // settlement.
            collector.collect_canonical_tail(&provider).await?;
            settlement_prover = Some(spawn_settlement_prover(
                spf_config,
                collector.clone(),
                provider.clone(),
                l1_provider.clone(),
            ));
            proof_collector = Some(collector);
        }

        Self::launch_redacted_rpc(
            self.redacted_rpc_config,
            &handle,
            self.l1_config.l1_rpc_url.clone(),
            self.l1_config.retry_connection_interval,
            self.l1_config.portal_address,
            self.enabled_tokens.clone(),
            self.l1_state_cache.clone(),
            chain_id,
            max_response_size,
        )
        .await?;

        if let Some(P2PRuntime {
            sinks,
            commands,
            backfill_commands,
            attestation,
            settlements,
            schedule,
            local_ed25519_public_key,
            role_status,
            peer_tips,
            backfill_requests_rx,
            ..
        }) = p2p_runtime
        {
            // Backfill serving is role-neutral: every role serves the same canonical
            // provider, so the server outlives role generations and a leadership handoff
            // can never drop an accepted request.
            task_executor.spawn_critical_task(
                "zone-backfill-server",
                serve_backfill_requests(
                    provider.clone(),
                    backfill_commands.clone(),
                    backfill_requests_rx,
                    proof_collector.clone(),
                ),
            );
            let sequencer = match self.sequencer_config.take() {
                Some(config) => Some(Self::build_leader_sequencer_deps(
                    config,
                    provider.chain_spec(),
                    self.l1_config.l1_rpc_url.clone(),
                    self.l1_config.portal_address,
                    self.l1_config.retry_connection_interval,
                    proof_collector.clone(),
                    settlement_prover,
                )?),
                None => None,
            };
            let context = RoleControllerContext {
                local_ed25519_public_key,
                schedule,
                provider: provider.clone(),
                pool,
                engine_handle,
                payload_builder,
                chain_spec: provider.chain_spec(),
                deposit_queue: self.deposit_queue.clone(),
                l1_block_tracker: self.l1_block_tracker.clone(),
                // Follower-only nodes have no private keys and never construct an engine.
                encryption_keys: self.encryption_keys.clone().unwrap_or_default(),
                commands,
                backfill_commands,
                attestation,
                settlements,
                portal_address: self.portal_address,
                l1_state: l1_state.clone(),
                sequencer,
                peer_tips,
                status: role_status,
            };
            task_executor
                .spawn_critical_task("zone-role-controller", run_role_controller(context, sinks));

            // Flush unpersisted blocks on shutdown.
            let engine_shutdown = handle.engine_shutdown.clone();
            task_executor.spawn_critical_with_graceful_shutdown_signal(
                "zone-engine-shutdown",
                |shutdown| async move {
                    let _guard = shutdown.await;
                    info!(target: "reth::cli", "Shutdown signal received — flushing engine state");
                    if let Some(done) = engine_shutdown.shutdown() {
                        let _ = done.await;
                    }
                },
            );
        } else if let Some(config) = self.sequencer_config.take() {
            let sequencer_addr = config.sequencer_signer.address();
            let last_header = provider
                .sealed_header(provider.best_block_number()?)?
                .ok_or_else(|| eyre::eyre!("no latest block header"))?;
            let engine = ZoneEngine::new(
                provider.chain_spec(),
                engine_handle,
                payload_builder,
                self.deposit_queue.clone(),
                self.l1_block_tracker.clone(),
                last_header,
                sequencer_addr,
                self.encryption_keys
                    .clone()
                    .expect("sequencer mode configures deposit decryption keys"),
                self.portal_address,
                l1_state.clone(),
                proof_collector.clone(),
            )
            .with_deposit_allowlist(config.deposit_allowlist.clone())
            .with_zone_state(crate::engine::zone_state_reader(provider.clone()));
            task_executor.spawn_critical_task("zone-engine", engine.run());

            Self::launch_sequencer_tasks(
                config,
                &handle,
                zone_provider,
                &task_executor,
                self.l1_config.l1_rpc_url,
                self.l1_config.portal_address,
                self.l1_config.retry_connection_interval,
                sequencer_addr,
                settlement_prover,
            )
            .await?;
        }

        Ok(handle)
    }
}

/// Applies finalized leadership transitions to the shared schedule, resolving the portal's
/// secp256k1 leader address to exactly one manifest Ed25519 peer (invariant I3).
#[derive(Debug)]
struct ScheduleLeadershipSink {
    schedule: LeadershipSchedule,
    manifest: Arc<ZoneManifest>,
    /// Finalized L1 height captured before subscriber startup. Historical identities are valid
    /// only while replaying transitions at or below this boundary.
    historical_replay_through: u64,
}

impl LeadershipSink for ScheduleLeadershipSink {
    fn apply_leader_transition(&self, transition: &LeaderTransition) -> eyre::Result<()> {
        let replaying_history = transition.activation_tempo_block <= self.historical_replay_through;
        let leader = if replaying_history {
            self.manifest
                .leader_ed25519_by_secp256k1_address(transition.new_leader)
        } else {
            self.manifest
                .node_by_secp256k1_address(transition.new_leader)
                .map(|node| node.ed25519_public_key())
        }
        .ok_or_else(|| {
            let allowed = if replaying_history {
                "active or historical"
            } else {
                "active"
            };
            eyre::eyre!(
                "finalized portal leader {} (epoch {}) does not map to any {allowed} manifest identity",
                transition.new_leader,
                transition.epoch,
            )
        })?;
        self.schedule.publish(LeadershipState::new(
            transition.epoch,
            leader.clone(),
            transition.activation_tempo_block,
        ))?;
        info!(
            target: "reth::cli",
            epoch = transition.epoch,
            leader = %transition.new_leader,
            peer = %leader,
            activation_tempo_block = transition.activation_tempo_block,
            "Observed finalized leadership transition"
        );
        Ok(())
    }
}

/// Seed the leadership schedule from the portal snapshot at the local Tempo anchor.
///
/// `snapshot_anchor` is the zone's persisted checkpoint (or the genesis anchor for a fresh zone).
async fn seed_leadership_schedule(
    l1_provider: &alloy_provider::DynProvider<TempoNetwork>,
    portal_address: Address,
    snapshot_anchor: u64,
    manifest: &Arc<ZoneManifest>,
    schedule: &LeadershipSchedule,
) -> eyre::Result<()> {
    let block_id = alloy_rpc_types_eth::BlockId::number(snapshot_anchor);
    let portal_code = if snapshot_anchor == 0 {
        Default::default()
    } else {
        l1_provider
            .get_code_at(portal_address)
            .block_id(block_id)
            .await
            .map_err(|err| {
                eyre::eyre!(
                    "failed to check portal {portal_address} deployment at L1 block \
                     {snapshot_anchor}: {err}"
                )
            })?
    };
    if portal_code.is_empty() {
        info!(
            target: "reth::cli",
            snapshot_anchor,
            "Portal is not deployed at the local Tempo anchor; leadership stays fenced until \
             the creation block replays"
        );
        return Ok(());
    }

    let portal = ZonePortal::new(portal_address, l1_provider);
    // Read the complete transition atomically at the authenticated snapshot.
    let (leader, epoch, activation) = l1_provider
        .multicall()
        .block(block_id)
        .add(portal.leader())
        .add(portal.leaderEpoch())
        .add(portal.leaderActivationTempoBlock())
        .aggregate()
        .await?;
    eyre::ensure!(
        !leader.is_zero(),
        "portal {portal_address} has no leader at finalized L1 snapshot block {snapshot_anchor}"
    );
    let leader_peer = manifest
        .leader_ed25519_by_secp256k1_address(leader)
        .ok_or_else(|| {
            eyre::eyre!(
                "finalized portal leader {leader} (epoch {epoch}) does not map to any active or \
             historical manifest identity; refusing to start without an authenticated leader"
            )
        })?;
    let leadership = LeadershipState::new(epoch, leader_peer.clone(), activation);
    schedule.publish(leadership)?;
    info!(
        target: "reth::cli",
        snapshot_anchor,
        %leader,
        epoch,
        activation_tempo_block = activation,
        peer = %leader_peer,
        "Bootstrapped leadership from the finalized portal snapshot"
    );
    Ok(())
}

impl<N> ZoneAddOns<N>
where
    N: FullNodeComponents<Types = ZoneNode, Evm = ZoneEvmConfig>,
    N::Pool: TempoTransactionPoolExt<Transaction = TempoPooledTransaction>,
{
    async fn start_p2p(
        config: P2pConfig,
        l1_provider: &DynProvider<TempoNetwork>,
        chain_spec: Arc<ZoneChainSpec>,
        l1_chain_id: u64,
        genesis_zone_id: u32,
        portal_address: Address,
        anchor_config: BatchAnchorConfig,
        l1_rpc_url: String,
        retry_connection_interval: Duration,
        encryption_keys: EncryptionKeyRing,
        task_executor: &TaskExecutor,
        sequencer_rpc_slot: &Arc<OnceLock<SequencerRpcContext>>,
        forced_recovery_path: PathBuf,
        l1_block_tracker: L1BlockTracker,
    ) -> eyre::Result<P2PRuntime> {
        let network_id = P2pNetworkId::new(l1_chain_id, portal_address);
        let attestation_domain = AttestationDomain {
            l1_chain_id,
            portal_address,
            zone_id: genesis_zone_id,
        };
        let pinned_sequencer_set_version =
            crate::settlement_attestation::validate_registered_sequencer_set(
                config.manifest(),
                portal_address,
                l1_provider,
            )
            .await?;
        let attestation = AttestationContext::new(
            attestation_domain,
            pinned_sequencer_set_version,
            config.block_attestation_signer(),
            config.block_attestation_addresses(),
            l1_provider.clone(),
            chain_spec,
            anchor_config,
        );
        let schedule = config.leadership();
        let local_ed25519_public_key = config.ed25519_public_key();
        let manifest = config.manifest().clone();
        let is_rpc_only = config.is_rpc_only();
        let local_secp256k1_address = config.secp256k1_address();
        let individual_signer = config.block_attestation_signer();
        let (backfill_requests_tx, backfill_requests_rx) =
            tokio::sync::mpsc::channel(BACKFILL_SERVE_QUEUE_CAPACITY);
        let (sinks, commands, backfill_commands, allowlist) =
            Self::launch_p2p_network(config, network_id, task_executor, backfill_requests_tx)?;

        let settlements = attestation.signer.clone().map(|signer| {
            SettlementManager::new(
                attestation.domain,
                attestation.pinned_sequencer_set_version,
                signer,
                attestation.addresses.clone(),
                attestation.l1_provider.clone(),
                attestation.chain_spec.clone(),
                attestation.anchor_config,
                commands.clone(),
            )
        });

        let role_status: SharedRoleStatus = Default::default();
        let peer_tips = PeerTipRegistry::default();
        let relayer = match individual_signer {
            Some(signer) => {
                let client =
                    zone_l1::rpc::connect_client(&l1_rpc_url, Some(retry_connection_interval))
                        .await?;
                let provider = alloy_provider::ProviderBuilder::new_with_network::<TempoNetwork>()
                    .with_nonce_key_filler()
                    .wallet(signer)
                    .connect_client(client)
                    .erased();
                if !provider.client().is_local()
                    && let Some(avg_block_time) =
                        Chain::from_id(l1_chain_id).average_blocktime_hint()
                {
                    provider
                        .client()
                        .set_poll_interval(avg_block_time.mul_f32(0.6));
                }
                Some(provider)
            }
            None => None,
        };
        sequencer_rpc_slot
            .set(SequencerRpcContext::new(
                schedule.clone(),
                role_status.clone(),
                peer_tips.clone(),
                manifest,
                pinned_sequencer_set_version,
                local_secp256k1_address,
                local_ed25519_public_key.clone(),
                relayer,
                l1_provider.clone(),
                forced_recovery::Store::new(forced_recovery_path),
                encryption_keys,
                l1_block_tracker,
            ))
            .expect("the sequencer RPC context is installed exactly once");

        Ok(P2PRuntime {
            sinks,
            commands,
            backfill_commands,
            attestation,
            settlements,
            schedule,
            local_ed25519_public_key,
            role_status,
            peer_tips,
            backfill_requests_rx,
            allowlist: Some(allowlist),
            is_rpc_only,
        })
    }

    /// Start the Commonware network and the long-lived P2P event demultiplexer.
    ///
    /// Role-specific consumers are attached later by the role controller through the returned
    /// [`EventSinks`]. Generic events and typed backfill ports are routed for the process lifetime.
    fn launch_p2p_network(
        config: P2pConfig,
        network_id: P2pNetworkId,
        task_executor: &reth_tasks::TaskExecutor,
        backfill_requests: tokio::sync::mpsc::Sender<BackfillRequest>,
    ) -> eyre::Result<(
        EventSinks,
        tokio::sync::mpsc::Sender<zone_p2p::P2pCommand>,
        tokio::sync::mpsc::Sender<BackfillCommand>,
        AllowlistPorts,
    )> {
        let handle = spawn_p2p(config, network_id)?;
        let zone_p2p::P2pHandleParts {
            shutdown: shutdown_token,
            mut stopped,
            thread,
            commands,
            events,
            backfill,
            allowlist,
        } = handle.into_parts();

        let sinks = EventSinks::default();
        let routers = futures::future::join3(
            route_events_to_generations(events, sinks.clone()),
            route_backfill_requests(backfill.requests, backfill_requests),
            route_backfill_responses(backfill.responses, sinks.clone()),
        );
        let senders = (commands.clone(), backfill.commands.clone());

        task_executor.spawn_critical_with_graceful_shutdown_signal(
            "zone-p2p",
            |shutdown| async move {
                let _senders = senders;
                tokio::pin!(routers);
                let unexpected_exit = tokio::select! {
                    guard = shutdown => {
                        let _guard = guard;
                        shutdown_token.cancel();
                        match stopped.await {
                            Ok(Ok(())) => info!(target: "reth::cli", "P2P runtime stopped"),
                            Ok(Err(err)) => tracing::error!(target: "reth::cli", %err, "P2P runtime failed during shutdown"),
                            Err(err) => tracing::error!(target: "reth::cli", %err, "P2P runtime completion channel closed during shutdown"),
                        }
                        None
                    }
                    result = &mut stopped => Some(result),
                    _ = &mut routers => Some(stopped.await),
                }
                .map(|result| match result {
                    Ok(Ok(())) => "P2P runtime stopped unexpectedly".to_string(),
                    Ok(Err(err)) => format!("P2P runtime failed: {err}"),
                    Err(err) => format!("P2P runtime completion channel closed unexpectedly: {err}"),
                });

                match tokio::task::spawn_blocking(move || thread.join()).await {
                    Ok(Ok(())) => {}
                    Ok(Err(_)) => panic!("P2P runtime thread panicked"),
                    Err(err) => panic!("Failed joining P2P runtime thread: {err}"),
                }

                if let Some(reason) = unexpected_exit {
                    panic!("{reason}");
                }
            },
        );
        Ok((sinks, commands, backfill.commands, allowlist))
    }

    /// Build the leader-generation sequencer dependencies (activated only while leader).
    fn build_leader_sequencer_deps(
        config: ZoneSequencerAddOnsConfig,
        chain_spec: Arc<ZoneChainSpec>,
        l1_rpc_url: String,
        portal_address: Address,
        retry_connection_interval: Duration,
        proof_collector: Option<ProofCollectorHandle>,
        settlement_prover: Option<SettlementProver>,
    ) -> eyre::Result<LeaderSequencerDeps> {
        let sequencer_config = ZoneSequencerConfig {
            chain_spec,
            portal_address,
            l1_rpc_url,
            retry_connection_interval,
            zone_poll_interval: config.zone_poll_interval,
            withdrawal_poll_interval: config.withdrawal_poll_interval,
            withdrawal_batch_limits: config.withdrawal_batch_limits,
            outbox_address: ZONE_OUTBOX_ADDRESS,
            inbox_address: ZONE_INBOX_ADDRESS,
            batch_anchor_config: config.batch_anchor_config,
        };
        Ok(LeaderSequencerDeps {
            config,
            sequencer_config,
            proof_collector,
            prover: settlement_prover,
        })
    }

    /// Seed the enabled-token registry from the zone's current L1 snapshot.
    async fn resolve_and_seed_tokens(
        &mut self,
        l1_provider: &alloy_provider::DynProvider<TempoNetwork>,
        block_number: u64,
    ) -> eyre::Result<()> {
        let portal = self.portal_address;
        let block_id = alloy_rpc_types_eth::BlockId::number(block_number);
        let portal_code = l1_provider
            .get_code_at(portal)
            .block_id(block_id)
            .await
            .map_err(|err| {
                eyre::eyre!(
                    "failed to check portal {portal} deployment at L1 block {block_number}: {err}"
                )
            })?;
        let enabled_tokens = if portal_code.is_empty() {
            info!(
                target: "reth::cli",
                %portal,
                block_number,
                "Portal is not deployed at the L1 anchor, starting with an empty enabled-token registry"
            );
            Vec::new()
        } else {
            ZonePortal::new(portal, l1_provider)
                .enabled_tokens_at(block_id)
                .await
                .map_err(|err| {
                    eyre::eyre!(
                        "failed to discover enabled tokens from portal {portal} at L1 block \
                         {block_number}: {err}"
                    )
                })?
        };
        info!(
            target: "reth::cli",
            count = enabled_tokens.len(),
            ?enabled_tokens,
            block_number,
            "Discovered enabled tokens from L1"
        );

        let mut registry = self.enabled_tokens.write();
        registry.clear();
        registry.extend(enabled_tokens);
        Ok(())
    }

    /// Bind configured private keys to the Portal key history at the persisted L1 anchor.
    async fn resolve_and_seed_encryption_keys(
        &mut self,
        l1_provider: &alloy_provider::DynProvider<TempoNetwork>,
        block_number: u64,
        keys: &EncryptionKeyRing,
    ) -> eyre::Result<()> {
        // Synthetic-L1 nodes use the zero address to mean that no Portal is configured.
        if self.portal_address.is_zero() {
            return Ok(());
        }

        let block_id = alloy_rpc_types_eth::BlockId::number(block_number);
        let portal_code = l1_provider
            .get_code_at(self.portal_address)
            .block_id(block_id)
            .await?;
        if portal_code.is_empty() {
            return Ok(());
        }

        let portal = ZonePortal::new(self.portal_address, l1_provider);
        let count = portal.encryptionKeyCount().block(block_id).call().await?;
        let count: u64 = count
            .try_into()
            .map_err(|_| eyre::eyre!("Portal encryption key count does not fit in u64"))?;

        for index in 0..count {
            let key_index = U256::from(index);
            let entry = portal
                .encryptionKeyAt(key_index)
                .block(block_id)
                .call()
                .await?;
            let rotation = EncryptionKeyRotation {
                x: entry.x,
                y_parity: entry.yParity,
                pubkey: encryption_key_address(entry.x, entry.yParity)?,
                key_index,
                activation_block: entry.activationBlock,
            };
            if keys.has_candidate(rotation.x, rotation.y_parity) {
                keys.apply_rotation(&rotation)?;
                continue;
            }

            let validity = portal
                .isEncryptionKeyValid(key_index)
                .block(block_id)
                .call()
                .await?;
            eyre::ensure!(
                !validity.valid
                // A key that has expired at the persisted checkpoint may still be needed by a deposit in the
                // deferred Portal-work range.
                    && self
                        .l1_config
                        .deferred_work
                        .is_none_or(|work| validity.expiresAtBlock <= work.start.block_number),
                "missing private decryption key for Portal key index {key_index} required at L1 \
                 checkpoint {block_number} or by deferred work starting at {:?} (expires at L1 \
                 block {})",
                self.l1_config
                    .deferred_work
                    .map(|work| work.start.block_number),
                validity.expiresAtBlock,
            );
        }

        Ok(())
    }

    /// Launch the redacted RPC server.
    async fn launch_redacted_rpc(
        config: ZoneRedactedRpcConfig,
        handle: &<Self as NodeAddOns<N>>::Handle,
        l1_rpc_url: String,
        retry_connection_interval: Duration,
        portal_address: Address,
        enabled_tokens: EnabledTokenRegistry,
        l1_state_cache: L1StateCache,
        chain_id: u64,
        max_response_size: usize,
    ) -> eyre::Result<()> {
        let eth_handlers = handle.eth_handlers().clone();
        let l1_provider =
            zone_l1::rpc::connect_provider(&l1_rpc_url, Some(retry_connection_interval)).await?;
        let redacted_rpc_config = zone_rpc::RedactedRpcConfig {
            listen_addr: ([0, 0, 0, 0], config.redacted_rpc_port).into(),
            zone_id: config.zone_id,
            chain_id,
            max_auth_token_validity: config.max_auth_token_validity,
            max_response_size,
            zone_portal: portal_address,
        };
        let api: Arc<dyn ZoneRpcApi> = Arc::new(ZoneRpc::new(
            eth_handlers,
            redacted_rpc_config.clone(),
            enabled_tokens,
            l1_provider,
            l1_state_cache,
        ));
        let local_addr = start_redacted_rpc(redacted_rpc_config, api).await?;
        info!(target: "reth::cli", %local_addr, "Redacted zone RPC server started");

        Ok(())
    }

    /// Launch sequencer background tasks: batch submission, withdrawal processing,
    /// and engine shutdown hook.
    async fn launch_sequencer_tasks(
        config: ZoneSequencerAddOnsConfig,
        handle: &<Self as NodeAddOns<N>>::Handle,
        zone_provider: N::Provider,
        task_executor: &reth_tasks::TaskExecutor,
        l1_rpc_url: String,
        portal_address: Address,
        retry_connection_interval: Duration,
        sequencer_addr: Address,
        settlement_prover: Option<SettlementProver>,
    ) -> eyre::Result<()> {
        info!(target: "reth::cli", %sequencer_addr, "Starting sequencer background tasks");
        let sequencer_config = ZoneSequencerConfig {
            chain_spec: zone_provider.chain_spec(),
            portal_address,
            l1_rpc_url,
            retry_connection_interval,
            zone_poll_interval: config.zone_poll_interval,
            withdrawal_poll_interval: config.withdrawal_poll_interval,
            withdrawal_batch_limits: config.withdrawal_batch_limits,
            outbox_address: ZONE_OUTBOX_ADDRESS,
            inbox_address: ZONE_INBOX_ADDRESS,
            batch_anchor_config: config.batch_anchor_config,
        };
        let l1_transaction_signer = config
            .l1_transaction_signer
            .unwrap_or(config.sequencer_signer);
        // Legacy single-sequencer mode: the tasks run for the process lifetime.
        let seq_handle = spawn_zone_sequencer(
            sequencer_config,
            l1_transaction_signer,
            zone_provider,
            settlement_prover,
            None,
            tokio_util::sync::CancellationToken::new(),
        )
        .await;
        info!(target: "reth::cli", "Sequencer tasks spawned");

        // Critical task — node shuts down if any sequencer child exits.
        task_executor.spawn_critical_task("zone-monitor", async move {
            tokio::select! {
                res = seq_handle.withdrawal_handle => {
                    tracing::error!(target: "reth::cli", ?res, "Withdrawal processor task exited");
                }
                res = seq_handle.monitor_handle => {
                    tracing::error!(target: "reth::cli", ?res, "Zone monitor task exited");
                }
            }
        });

        // Flush unpersisted blocks on shutdown.
        let engine_shutdown = handle.engine_shutdown.clone();
        task_executor.spawn_critical_with_graceful_shutdown_signal(
            "zone-engine-shutdown",
            |shutdown| async move {
                let _guard = shutdown.await;
                info!(target: "reth::cli", "Shutdown signal received — flushing engine state");
                if let Some(done) = engine_shutdown.shutdown() {
                    let _ = done.await;
                }
            },
        );

        Ok(())
    }
}

impl<N> RethRpcAddOns<N> for ZoneAddOns<N>
where
    N: FullNodeComponents<Types = ZoneNode, Evm = ZoneEvmConfig>,
    N::Pool: TempoTransactionPoolExt<Transaction = TempoPooledTransaction>,
{
    type EthApi = <TempoEthApiBuilder<N> as EthApiBuilder<N>>::EthApi;

    fn hooks_mut(&mut self) -> &mut reth_node_builder::rpc::RpcHooks<N, Self::EthApi> {
        self.inner.hooks_mut()
    }
}

impl<N> EngineValidatorAddOn<N> for ZoneAddOns<N>
where
    N: FullNodeComponents<Types = ZoneNode, Evm = ZoneEvmConfig>,
    N::Pool: TempoTransactionPoolExt<Transaction = TempoPooledTransaction>,
{
    type ValidatorBuilder =
        EagerHeaderValidatorBuilder<BasicEngineValidatorBuilder<ZoneEngineValidatorBuilder>>;

    fn engine_validator_builder(&self) -> Self::ValidatorBuilder {
        self.inner.engine_validator_builder()
    }
}

impl<N> Node<N> for ZoneNode
where
    N: FullNodeTypes<Types = Self>,
{
    type ComponentsBuilder = ComponentsBuilder<
        N,
        ZonePoolBuilder,
        BasicPayloadServiceBuilder<ZonePayloadFactory>,
        NoopNetworkBuilder<ZoneNetworkPrimitives>,
        ZoneExecutorBuilder,
        ZoneConsensusBuilder,
    >;
    type AddOns = ZoneAddOns<NodeAdapter<N>>;

    fn components_builder(&self) -> Self::ComponentsBuilder {
        let executor_builder = ZoneExecutorBuilder::new(
            self.l1_state_provider_config.clone(),
            self.l1_state_cache.clone(),
            self.enabled_tokens.clone(),
        );
        let mut payload_factory = ZonePayloadFactory::new(self.withdrawal_batch_interval_blocks);
        if let Some(encryptor) = self.withdrawal_reveal_encryptor.clone() {
            payload_factory = payload_factory.with_withdrawal_reveal_encryptor(encryptor);
        }
        let mut pool_builder = ZonePoolBuilder::new(
            executor_builder.enabled_tokens.clone(),
            self.l1_state_cache.clone(),
        );
        if self.require_enabled_token_balance {
            pool_builder = pool_builder.with_enabled_token_balance_check();
        }
        if let Some(allowlist) = self
            .sequencer_config
            .as_ref()
            .and_then(|config| config.deposit_allowlist.clone())
        {
            let allowlist: Arc<dyn TransferAllowlist> = Arc::new(allowlist);
            payload_factory = payload_factory.with_transfer_allowlist(allowlist.clone());
            pool_builder = pool_builder.with_transfer_allowlist(allowlist);
        } else if self.p2p_config.as_ref().is_some_and(P2pConfig::is_rpc_only) {
            pool_builder =
                pool_builder.with_transfer_allowlist(Arc::new(self.allowlist_mirror.clone()));
        }
        if !self.virtual_address_keys.is_empty() {
            payload_factory =
                payload_factory.with_virtual_address_keys(self.virtual_address_keys.clone());
        }
        ComponentsBuilder::default()
            .node_types::<N>()
            .pool(pool_builder)
            .executor(executor_builder)
            .payload(BasicPayloadServiceBuilder::new(payload_factory))
            .network(NoopNetworkBuilder::<ZoneNetworkPrimitives>::default())
            .consensus(ZoneConsensusBuilder::default())
    }

    fn add_ons(&self) -> Self::AddOns {
        ZoneAddOns::new(
            self.deposit_queue.clone(),
            self.l1_config.clone(),
            self.l1_state_cache.clone(),
            self.enabled_tokens.clone(),
            self.l1_block_tracker.clone(),
            self.encryption_keys.clone(),
            self.portal_address,
            self.redacted_rpc_config.clone(),
            self.sequencer_config.clone(),
            self.prover_addresses.clone(),
            self.p2p_config.clone(),
            self.deposit_allowlist_admin,
            self.allowlist_mirror.clone(),
            self.external_deposit_consumer,
        )
    }
}

impl<N: FullNodeComponents<Types = Self>> DebugNode<N> for ZoneNode {
    type RpcBlock =
        alloy_rpc_types_eth::Block<alloy_rpc_types_eth::Transaction<TempoTxEnvelope>, TempoHeader>;

    fn rpc_to_primitive_block(rpc_block: Self::RpcBlock) -> primitives::Block {
        rpc_block
            .into_consensus_block()
            .map_transactions(|tx| tx.into_inner())
    }

    fn local_payload_attributes_builder(
        chain_spec: &Self::ChainSpec,
    ) -> impl PayloadAttributesBuilder<<Self::Payload as PayloadTypes>::PayloadAttributes, TempoHeader>
    {
        ZonePayloadAttributesBuilder::new(Arc::new(chain_spec.clone()))
    }
}

/// Builds [`ZonePayloadAttributes`] with `l1_block: None` — suitable for
/// debug/test scenarios where no L1 data is available.
#[derive(Debug)]
pub(crate) struct ZonePayloadAttributesBuilder;

impl ZonePayloadAttributesBuilder {
    pub(crate) fn new(_chain_spec: Arc<ZoneChainSpec>) -> Self {
        Self
    }
}

impl PayloadAttributesBuilder<ZonePayloadAttributes, TempoHeader> for ZonePayloadAttributesBuilder {
    fn build(&self, _parent: &SealedHeader<TempoHeader>) -> ZonePayloadAttributes {
        unimplemented!("zone blocks require L1 data — use ZoneEngine instead")
    }
}

/// Builder that constructs the [`ZoneEvmConfig`] used during block execution.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct ZoneExecutorBuilder {
    l1_state_provider_config: L1StateProviderConfig,
    l1_state_cache: L1StateCache,
    enabled_tokens: EnabledTokenRegistry,
}

impl ZoneExecutorBuilder {
    /// Create a zone executor builder with the shared L1 state cache.
    pub fn new(
        l1_state_provider_config: L1StateProviderConfig,
        l1_state_cache: L1StateCache,
        enabled_tokens: EnabledTokenRegistry,
    ) -> Self {
        Self {
            l1_state_provider_config,
            l1_state_cache,
            enabled_tokens,
        }
    }
}

/// Builds Zone consensus from the Zone chain spec with Tempo fork activations inherited from L1.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct ZoneConsensusBuilder;

impl Default for ZoneConsensusBuilder {
    fn default() -> Self {
        Self
    }
}

impl<Node> ConsensusBuilder<Node> for ZoneConsensusBuilder
where
    Node: FullNodeTypes<Types = ZoneNode>,
{
    type Consensus = ZoneConsensus;

    async fn build_consensus(self, ctx: &BuilderContext<Node>) -> eyre::Result<Self::Consensus> {
        Ok(ZoneConsensus::new(ctx.chain_spec()))
    }
}

impl<Node> ExecutorBuilder<Node> for ZoneExecutorBuilder
where
    Node: FullNodeTypes<Types = ZoneNode>,
{
    type EVM = ZoneEvmConfig;

    async fn build_evm(self, ctx: &BuilderContext<Node>) -> eyre::Result<Self::EVM> {
        eyre::ensure!(
            !ctx.config().jit.enabled,
            "Zone nodes do not support JIT compilation"
        );
        let runtime_handle = tokio::runtime::Handle::current();
        let portal_address = self.l1_state_provider_config.portal_address;
        let l1_provider = L1StateProvider::new(
            self.l1_state_provider_config.clone(),
            self.l1_state_cache,
            runtime_handle.clone(),
        )
        .await?;

        let l1_chain_id = l1_provider.chain_id().await?;
        let genesis_l1_chain_id = decode_l1_chain_id(ctx.chain_spec().genesis().config.chain_id)?;
        eyre::ensure!(
            l1_chain_id == genesis_l1_chain_id,
            "L1 chain ID mismatch: genesis requires {genesis_l1_chain_id}, but L1 RPC reports {l1_chain_id}"
        );
        let evm_config = ZoneEvmConfig::new(ctx.chain_spec(), l1_provider, portal_address);
        info!(target: "reth::cli", "Zone EVM initialized with L1-backed Tempo precompiles");

        Ok(evm_config)
    }
}

/// Engine validator builder for Zone.
#[derive(Debug, Default, Clone)]
#[non_exhaustive]
pub struct ZoneEngineValidatorBuilder;

impl<Node> PayloadValidatorBuilder<Node> for ZoneEngineValidatorBuilder
where
    Node: FullNodeComponents<Types = ZoneNode>,
{
    type Validator = TempoEngineValidator;

    async fn build(self, _ctx: &AddOnsContext<'_, Node>) -> eyre::Result<Self::Validator> {
        Ok(TempoEngineValidator::new())
    }
}

/// Transaction pool builder for Zone - uses Tempo pool with defaults.
#[derive(Debug, Default, Clone)]
#[non_exhaustive]
pub struct ZonePoolBuilder {
    enabled_tokens: EnabledTokenRegistry,
    l1_state_cache: L1StateCache,
    /// Allowlist that transfer calls must satisfy. `None` admits every transfer.
    transfer_allowlist: Option<Arc<dyn TransferAllowlist>>,
    /// Whether the sender or fee payer must hold a nonzero balance of an enabled zone token.
    require_enabled_token_balance: bool,
}

impl ZonePoolBuilder {
    /// Create a pool builder using the shared enabled-token registry, and the shared L1 state
    /// cache, whose recorded Tempo changes revalidate pooled transactions.
    pub fn new(enabled_tokens: EnabledTokenRegistry, l1_state_cache: L1StateCache) -> Self {
        Self {
            enabled_tokens,
            l1_state_cache,
            transfer_allowlist: None,
            require_enabled_token_balance: false,
        }
    }

    /// Reject transactions whose sender and fee payer hold no token enabled for the zone.
    pub(crate) fn with_enabled_token_balance_check(mut self) -> Self {
        self.require_enabled_token_balance = true;
        self
    }

    /// Reject transactions whose calls move funds to or from accounts `allowlist` does not
    /// allow.
    pub(crate) fn with_transfer_allowlist(mut self, allowlist: Arc<dyn TransferAllowlist>) -> Self {
        self.transfer_allowlist = Some(allowlist);
        self
    }
}

/// Accepts the transaction when its sender or its fee payer holds a nonzero balance of an
/// enabled zone token, so a funded sponsor can submit for an account that holds none yet.
fn validate_has_enabled_token_balance(
    provider: &impl StateProviderFactory,
    enabled_tokens: &EnabledTokenRegistry,
    tx: &TempoPooledTransaction,
) -> Result<(), InvalidPoolTransactionError> {
    let sender = *tx.sender_ref();
    let fee_payer = tx.fee_payer().map_err(|_| {
        InvalidPoolTransactionError::other(TempoPoolTransactionError::Evm(HandlerError::External(
            "could not recover the transaction fee payer".into(),
        )))
    })?;

    let state = provider.latest().map_err(|err| {
        warn!(%err, "Failed to read latest state for zone token-balance admission check");
        InvalidPoolTransactionError::other(TempoPoolTransactionError::Evm(HandlerError::External(
            "could not verify balance of an enabled zone token".into(),
        )))
    })?;

    let accounts: &[Address] = if fee_payer == sender {
        &[sender]
    } else {
        &[sender, fee_payer]
    };
    for token in enabled_tokens.read().iter().copied() {
        for &account in accounts {
            let slot = TIP20Token::from_address_unchecked(token).balances[account].slot();
            let balance = state.storage(token, slot.into()).map_err(|err| {
                warn!(%err, %account, "Failed to read zone token balance during pool admission");
                InvalidPoolTransactionError::other(TempoPoolTransactionError::Evm(
                    HandlerError::External(
                        "could not verify balance of an enabled zone token".into(),
                    ),
                ))
            })?;
            if balance.is_some_and(|balance| !balance.is_zero()) {
                return Ok(());
            }
        }
    }

    Err(InvalidPoolTransactionError::other(
        TempoPoolTransactionError::Evm(HandlerError::External(
            "sender or fee payer must hold a nonzero balance of an enabled zone token".into(),
        )),
    ))
}

impl<Node> PoolBuilder<Node, ZoneEvmConfig> for ZonePoolBuilder
where
    Node: FullNodeTypes<Types = ZoneNode>,
{
    type Pool = TempoTransactionPool<Node::Provider, ZoneEvmConfig>;

    async fn build_pool(
        self,
        ctx: &BuilderContext<Node>,
        evm_config: ZoneEvmConfig,
    ) -> eyre::Result<Self::Pool> {
        let pool_config = ctx.pool_config();

        // this store is effectively a noop
        let blob_store = InMemoryBlobStore::default();
        let additional_tasks = ctx.config().txpool.additional_validation_tasks;
        let task_executor = ctx.task_executor().clone();
        let mut validator =
            TransactionValidationTaskExecutor::eth_builder(ctx.provider().clone(), evm_config)
                .with_max_tx_input_bytes(ctx.config().txpool.max_tx_input_bytes)
                .with_local_transactions_config(pool_config.local_transactions_config.clone())
                .set_tx_fee_cap(ctx.config().rpc.rpc_tx_fee_cap)
                .with_max_tx_gas_limit(ctx.config().txpool.max_tx_gas_limit)
                .set_block_gas_limit(ctx.chain_spec().genesis().gas_limit)
                .disable_balance_check()
                .with_minimum_priority_fee(ctx.config().txpool.minimum_priority_fee)
                .with_custom_tx_type(TempoTxType::AA as u8)
                .no_eip4844()
                .build::<TempoPooledTransaction, _>(blob_store.clone());

        let provider = ctx.provider().clone();
        let enabled_tokens = self.enabled_tokens;
        let transfer_allowlist = self.transfer_allowlist;
        let require_enabled_token_balance = self.require_enabled_token_balance;
        validator.set_additional_stateful_validation(move |_origin, tx, _account_state| {
            // The in-memory allowlist check runs before the balance check, which reads state.
            if let Some(allowlist) = &transfer_allowlist {
                validate_transfer_calls(allowlist.as_ref(), tx)?;
            }
            if require_enabled_token_balance {
                validate_has_enabled_token_balance(&provider, &enabled_tokens, tx)?;
            }
            Ok(())
        });

        let validator =
            TransactionValidationTaskExecutor::spawn(validator, &task_executor, additional_tasks);

        let aa_2d_config = AA2dPoolConfig {
            price_bump_config: pool_config.price_bumps,
            pending_limit: pool_config.pending_limit,
            queued_limit: pool_config.queued_limit,
            max_txs_per_authority: pool_config.max_account_slots,
            ..Default::default()
        };
        let aa_2d_pool = AA2dPool::new(aa_2d_config);
        let amm_liquidity_cache = AmmLiquidityCache::new(ctx.provider())?;

        let validator = validator.map(|v| {
            TempoTransactionValidator::new(
                v,
                DEFAULT_AA_VALID_AFTER_MAX_SECS,
                DEFAULT_MAX_TEMPO_AUTHORIZATIONS,
                amm_liquidity_cache.clone(),
            )
            .with_minimum_fee_cap(0)
            // Zones collect the selected fee token directly and never route through FeeAMM.
            .with_disable_fee_amm_check(true)
        });
        let reth_pool = Pool::new(
            validator,
            TempoTipOrdering::default(),
            blob_store,
            pool_config.clone(),
        );

        let transaction_pool = TempoTransactionPool::new(reth_pool, aa_2d_pool)
            .with_delayed_pool_config(DelayedPoolConfig {
                max_txs_per_authority: pool_config.max_account_slots,
                ..Default::default()
            });

        spawn_maintenance_tasks(ctx, transaction_pool.clone(), &pool_config)?;

        // Spawn unified Tempo pool maintenance task
        // This consolidates: expired AA txs, 2D nonce updates, AMM cache, and keychain revocations
        ctx.task_executor().spawn_critical_task(
            "txpool maintenance - tempo pool",
            tempo_transaction_pool::maintain::maintain_tempo_pool(transaction_pool.clone()),
        );
        ctx.task_executor().spawn_critical_task(
            "txpool maintenance - mirrored commitments",
            crate::pool_maintenance::maintain_mirrored_commitments(
                transaction_pool.clone(),
                self.l1_state_cache,
            ),
        );

        info!(target: "reth::cli", "Transaction pool initialized");
        debug!(target: "reth::cli", "Spawned txpool maintenance task");

        Ok(transaction_pool)
    }
}

/// The latest full `advanceTempo` import.
struct LatestImport {
    /// L1 block it imported.
    l1_num_hash: NumHash,
    /// Number of its last executed entry, if it may have left entries owed.
    last_processed_deposit: Option<u64>,
}

impl LatestImport {
    /// Returns the latest full import, or the genesis anchor if there is none.
    fn find<P>(provider: &P, chain_spec: &ZoneChainSpec) -> eyre::Result<Self>
    where
        P: HeaderProvider<Header = TempoHeader> + ReceiptProvider + StateProviderFactory,
    {
        for number in (1..=provider.best_block_number()?).rev() {
            let receipts = provider
                .receipts_by_block(number.into())?
                .unwrap_or_default();
            for log in receipts.iter().flat_map(|receipt| receipt.logs()) {
                if log.address != ZONE_INBOX_ADDRESS {
                    continue;
                }
                match log.topics().first() {
                    Some(topic) if topic == &TempoAdvanced::SIGNATURE_HASH => {
                        let event = TempoAdvanced::decode_log(log)?.data;
                        let timestamp = provider
                            .header_by_number(number)?
                            .ok_or_else(|| {
                                eyre::eyre!("zone block {number} header is unavailable")
                            })?
                            .timestamp();
                        // Before T15, a full import executes every owed entry.
                        let may_leave_entries_owed = !event.depositsProcessed.is_zero()
                            && chain_spec.tempo_hardfork_at(timestamp).is_t15();
                        return Ok(Self {
                            l1_num_hash: NumHash::new(event.tempoBlockNumber, event.tempoBlockHash),
                            last_processed_deposit: may_leave_entries_owed
                                .then_some(event.lastProcessedDepositNumber),
                        });
                    }
                    Some(topic) if topic == &LegacyTempoAdvanced::SIGNATURE_HASH => {
                        let event = LegacyTempoAdvanced::decode_log(log)?.data;
                        return Ok(Self {
                            l1_num_hash: NumHash::new(event.tempoBlockNumber, event.tempoBlockHash),
                            last_processed_deposit: None,
                        });
                    }
                    _ => {}
                }
            }
        }

        let genesis_hash = provider
            .block_hash(0)?
            .ok_or_else(|| eyre::eyre!("zone genesis block hash is unavailable"))?;
        Ok(Self {
            l1_num_hash: provider
                .state_by_block_hash(genesis_hash)?
                .tempo_num_hash()?,
            last_processed_deposit: None,
        })
    }
}

#[cfg(test)]
mod tests {

    use super::*;
    use alloy_consensus::{SignableTransaction, TxEip1559};
    use alloy_primitives::{B256, Bytes, Signature, TxKind, U256};
    use alloy_provider::ProviderBuilder;
    use alloy_transport::mock::Asserter;
    use commonware_cryptography::{Signer as _, ed25519::PrivateKey};
    use reth_chainspec::EthChainSpec;
    use reth_primitives_traits::Recovered;
    use tempo_alloy::rpc::TempoHeaderResponse;
    use tempo_precompiles::zone_factory::portal_address;
    use tempo_primitives::transaction::{Call, TempoTransaction};
    use test_case::test_case;
    use zone_chainspec::tempo_chain_spec_for_l1;
    use zone_sequencer::{
        CreationProofError, GenesisCheckError,
        test_utils::{
            CREATION_TIMESTAMP, ZONE_ID, chain_spec, creation_proofs, header_response,
            valid_creation_proofs,
        },
    };

    fn pooled_transaction(envelope: TempoTxEnvelope, sender: Address) -> TempoPooledTransaction {
        TempoPooledTransaction::new(Recovered::new_unchecked(envelope, sender))
    }

    fn aa_transaction(sender: Address, calls: Vec<Call>) -> TempoPooledTransaction {
        let transaction = TempoTransaction {
            calls,
            ..Default::default()
        };
        pooled_transaction(
            transaction
                .into_signed(Signature::test_signature().into())
                .into(),
            sender,
        )
    }

    #[test]
    fn resolves_public_and_local_tempo_l1_specs() {
        assert_eq!(tempo_chain_spec_for_l1(4217).unwrap().chain_id(), 4217);
        assert_eq!(tempo_chain_spec_for_l1(42431).unwrap().chain_id(), 42431);
        assert_eq!(tempo_chain_spec_for_l1(1337).unwrap().chain_id(), 1337);
        assert_eq!(tempo_chain_spec_for_l1(31337).unwrap().chain_id(), 1337);
        assert!(tempo_chain_spec_for_l1(999_999).is_none());

        assert!(tempo_chain_spec_for_l1(31318).is_none());
        assert!(tempo_chain_spec_for_l1(31319).is_none());
    }

    #[test_case(None)]
    #[test_case(Some(creation_proofs(None, U256::ZERO)))]
    #[tokio::test]
    async fn genesis_check_passes_zones_created_before_t16_on_their_creation_header(
        saved_creation_proofs: Option<ZoneCreationProofs>,
    ) {
        let creation_proofs = valid_creation_proofs();
        let asserter = Asserter::new();
        asserter.push_success(&Some(header_response(
            &creation_proofs.creation_tempo_header,
        )));
        let l1_provider = ProviderBuilder::new_with_network::<TempoNetwork>()
            .connect_mocked_client(asserter.clone())
            .erased();

        ensure_canonical_genesis(
            &l1_provider,
            &chain_spec(CREATION_TIMESTAMP + 1),
            portal_address(ZONE_ID),
            creation_proofs.initial_tempo_header.number(),
            saved_creation_proofs.as_ref(),
        )
        .await
        .unwrap();
        assert!(asserter.read_q().is_empty());
    }

    #[tokio::test]
    async fn genesis_check_takes_the_creation_fork_from_the_tip_when_the_checkpoint_is_the_tip() {
        let creation_proofs = valid_creation_proofs();
        let asserter = Asserter::new();
        asserter.push_success(&None::<TempoHeaderResponse>);
        asserter.push_success(&Some(header_response(
            &creation_proofs.initial_tempo_header,
        )));
        let l1_provider = ProviderBuilder::new_with_network::<TempoNetwork>()
            .connect_mocked_client(asserter.clone())
            .erased();

        ensure_canonical_genesis(
            &l1_provider,
            &chain_spec(CREATION_TIMESTAMP),
            portal_address(ZONE_ID),
            creation_proofs.initial_tempo_header.number(),
            None,
        )
        .await
        .unwrap();
        assert!(asserter.read_q().is_empty());
    }

    #[tokio::test]
    async fn genesis_check_rejects_invalid_creation_proofs_of_a_t16_zone() {
        let saved_creation_proofs = creation_proofs(None, U256::ZERO);
        let creation = header_response(&saved_creation_proofs.creation_tempo_header);
        let asserter = Asserter::new();
        // The creation header, the unsettled portal's `blockHash`, then the finalized head and
        // the canonical creation header.
        asserter.push_success(&Some(creation.clone()));
        asserter.push_success(&B256::ZERO);
        for _ in 0..2 {
            asserter.push_success(&Some(creation.clone()));
        }
        let l1_provider = ProviderBuilder::new_with_network::<TempoNetwork>()
            .connect_mocked_client(asserter.clone())
            .erased();

        let error = ensure_canonical_genesis(
            &l1_provider,
            &chain_spec(CREATION_TIMESTAMP),
            portal_address(ZONE_ID),
            saved_creation_proofs.initial_tempo_header.number(),
            Some(&saved_creation_proofs),
        )
        .await
        .unwrap_err();
        assert_eq!(error.to_string(), "refusing to produce Zone block 1");
        assert!(matches!(
            error.downcast_ref::<GenesisCheckError>(),
            Some(GenesisCheckError::CreationProofs(
                CreationProofError::Unproven(zone_spf::Error::InvalidPortalCreationTransition)
            ))
        ));
        assert!(asserter.read_q().is_empty());
    }

    #[test_case(None)]
    #[test_case(Some(creation_proofs(None, U256::ZERO)))]
    #[tokio::test]
    async fn genesis_check_skips_t16_zones_whose_first_batch_settled(
        saved_creation_proofs: Option<ZoneCreationProofs>,
    ) {
        let creation_proofs = valid_creation_proofs();
        let asserter = Asserter::new();
        asserter.push_success(&Some(header_response(
            &creation_proofs.creation_tempo_header,
        )));
        asserter.push_success(&B256::repeat_byte(1));
        let l1_provider = ProviderBuilder::new_with_network::<TempoNetwork>()
            .connect_mocked_client(asserter.clone())
            .erased();

        ensure_canonical_genesis(
            &l1_provider,
            &chain_spec(CREATION_TIMESTAMP),
            portal_address(ZONE_ID),
            creation_proofs.initial_tempo_header.number(),
            saved_creation_proofs.as_ref(),
        )
        .await
        .unwrap();
        assert!(asserter.read_q().is_empty());
    }

    #[test]
    fn validates_genesis_chain_id_against_parent_and_zone() {
        let expected = zone_chain_id(42_431, 7).unwrap();
        assert!(validate_zone_chain_id(42_431, 7, expected).is_ok());
        assert!(validate_zone_chain_id(4_217, 7, expected).is_err());
        assert!(validate_zone_chain_id(42_431, 7, expected + 1).is_err());
        assert!(validate_zone_chain_id(42_431, 0, 123).is_err());
    }

    #[test]
    fn finalized_replay_resolves_a_retired_leader_identity() {
        let peer = |seed| PrivateKey::from_seed(seed).public_key();
        let manifest = ZoneManifest::parse(&format!(
            "zone_id = 7\nleader_ed25519_public_key = \"{}\"\n\
             [[nodes]]\nname = \"leader\"\ned25519_public_key = \"{}\"\nsecp256k1_address = \"0x0000000000000000000000000000000000000001\"\naddress = \"127.0.0.1:9200\"\n\
             [[nodes]]\nname = \"follower-a\"\ned25519_public_key = \"{}\"\nsecp256k1_address = \"0x0000000000000000000000000000000000000002\"\naddress = \"127.0.0.1:9201\"\n\
             [[nodes]]\nname = \"follower-b\"\ned25519_public_key = \"{}\"\nsecp256k1_address = \"0x0000000000000000000000000000000000000003\"\naddress = \"127.0.0.1:9202\"\n\
             [[historical_leaders]]\ned25519_public_key = \"{}\"\nsecp256k1_address = \"0x0000000000000000000000000000000000000009\"\n",
            peer(1),
            peer(1),
            peer(2),
            peer(3),
            peer(9),
        ))
        .unwrap();
        let schedule = manifest.leadership_schedule();
        schedule
            .publish(LeadershipState::new(1, peer(1), 0))
            .unwrap();
        let sink = ScheduleLeadershipSink {
            schedule: schedule.clone(),
            manifest: Arc::new(manifest),
            historical_replay_through: 100,
        };

        sink.apply_leader_transition(&LeaderTransition {
            previous_leader: Address::with_last_byte(1),
            new_leader: Address::with_last_byte(9),
            epoch: 2,
            activation_tempo_block: 100,
        })
        .unwrap();

        assert_eq!(schedule.leader_for(100).unwrap().leader, peer(9));

        sink.apply_leader_transition(&LeaderTransition {
            previous_leader: Address::with_last_byte(9),
            new_leader: Address::with_last_byte(2),
            epoch: 3,
            activation_tempo_block: 200,
        })
        .unwrap();
        assert_eq!(schedule.leader_for(200).unwrap().leader, peer(2));

        assert!(
            sink.apply_leader_transition(&LeaderTransition {
                previous_leader: Address::with_last_byte(2),
                new_leader: Address::with_last_byte(9),
                epoch: 4,
                activation_tempo_block: 300,
            })
            .is_err(),
            "a historical-only identity must not become a live leader"
        );
        assert_eq!(schedule.latest_observed_epoch(), Some(3));
    }

    #[test]
    fn requires_every_configured_zone_id_to_match_the_portal() {
        assert!(validate_configured_zone_id("test", 7, 7).is_ok());
        assert!(validate_configured_zone_id("test", 0, 7).is_err());
        assert!(validate_configured_zone_id("test", 8, 7).is_err());
    }

    #[test]
    fn forced_recovery_restart_preserves_one_window_across_different_heads() {
        let recovery_leader = PrivateKey::from_seed(2).public_key();
        let portal_leader = PrivateKey::from_seed(3).public_key();
        let recovery_epoch = 2;
        let recovery_start = 23_333;
        let recovery_hash = alloy_primitives::B256::repeat_byte(0x42);

        let restart_schedule = |snapshot_anchor| {
            let portal = LeadershipState::new(1, portal_leader.clone(), 0);
            let schedule = LeadershipSchedule::seeded(LeadershipState::new(
                portal.epoch,
                portal_leader.clone(),
                portal.activation_tempo_block,
            ));
            schedule.record_applied_anchor(snapshot_anchor);
            assert!(schedule.install_forced_recovery(
                recovery_epoch,
                recovery_leader.clone(),
                recovery_hash,
                recovery_start,
            ));
            schedule
        };

        let lagging = restart_schedule(24_284);
        let advanced = restart_schedule(26_000);

        for (schedule, next_anchor) in [(lagging, 24_285), (advanced, 26_001)] {
            let recovery = schedule.forced_recovery().unwrap();
            assert_eq!(recovery.epoch, recovery_epoch);
            assert_eq!(recovery.recovery_start_tempo_block, recovery_start);
            assert_eq!(recovery.recovery_block_hash, recovery_hash);
            assert_eq!(
                schedule.leader_for(next_anchor).unwrap().leader,
                recovery_leader
            );
        }
    }

    #[test]
    fn pool_policy_allows_allowlisted_plain_create() {
        let sender = Address::repeat_byte(0x11);
        let envelope = TempoTxEnvelope::Eip1559(
            TxEip1559 {
                to: TxKind::Create,
                ..Default::default()
            }
            .into_signed(Signature::test_signature()),
        );
        let transaction = pooled_transaction(envelope, sender);

        let err = zone_evm::validate_transaction(transaction.tx_env(), &[]).unwrap_err();
        assert!(matches!(
            err,
            tempo_evm::TempoInvalidTransaction::CallsValidation(_)
        ));
        assert!(zone_evm::validate_transaction(transaction.tx_env(), &[sender]).is_ok());
    }

    #[test]
    fn pool_policy_rejects_create_in_non_first_aa_call() {
        let transaction = aa_transaction(
            Address::repeat_byte(0x11),
            vec![
                Call {
                    to: TxKind::Call(Address::repeat_byte(0x22)),
                    value: U256::ZERO,
                    input: Bytes::new(),
                },
                Call {
                    to: TxKind::Create,
                    value: U256::ZERO,
                    input: Bytes::new(),
                },
            ],
        );

        assert!(zone_evm::validate_transaction(transaction.tx_env(), &[]).is_err());
    }

    #[test_case::test_case(0, 0 => None)]
    #[test_case::test_case(2, 999 => None)]
    #[test_case::test_case(2, 1_000 => Some(5))]
    fn latest_import_reports_the_last_executed_entry(
        deposits_processed: u64,
        timestamp: u64,
    ) -> Option<u64> {
        let mut genesis = tempo_chainspec::spec::DEV.genesis().clone();
        zone_chainspec::test_utils::set_tempo_fork(
            &mut genesis,
            tempo_chainspec::hardfork::TempoHardfork::T15,
            1_000,
        );
        let chain_spec = ZoneChainSpec {
            inner: Arc::new(tempo_chainspec::TempoChainSpec::from_genesis(genesis)),
        };
        let provider = reth_provider::test_utils::MockEthProvider::<TempoPrimitives>::new();
        let mut header = TempoHeader::default();
        header.inner.number = 3;
        header.inner.timestamp = timestamp;
        provider.add_header(alloy_consensus::Sealable::hash_slow(&header), header);
        let event = TempoAdvanced {
            tempoBlockHash: B256::repeat_byte(1),
            tempoBlockNumber: 9,
            depositsProcessed: U256::from(deposits_processed),
            newProcessedDepositQueueHash: B256::repeat_byte(5),
            lastProcessedDepositNumber: 5,
            lastProcessedEnabledTokenCount: 0,
        };
        provider.add_receipts(
            3,
            vec![tempo_primitives::TempoReceipt {
                tx_type: TempoTxType::Legacy,
                success: true,
                cumulative_gas_used: 0,
                logs: vec![alloy_primitives::Log {
                    address: ZONE_INBOX_ADDRESS,
                    data: event.encode_log_data(),
                }],
            }],
        );

        let import = LatestImport::find(&provider, &chain_spec).unwrap();

        assert_eq!(import.l1_num_hash, NumHash::new(9, B256::repeat_byte(1)));
        import.last_processed_deposit
    }
}
