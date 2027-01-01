//! Zone-specific EVM configuration.
//!
//! Wraps [`TempoEvmConfig`] with a [`ZoneEvmFactory`] that installs the L1-anchored database,
//! registers Zone-native precompiles, and preserves the original database inside
//! [`L1OverlayDB`].

#![cfg_attr(not(test), warn(unused_crate_dependencies))]
#![cfg_attr(docsrs, feature(doc_cfg))]
#![allow(unnameable_types)]

mod consensus;
mod database;
mod executor;
mod fee_manager;
pub mod precompiles;
mod system_tx;
mod zone_evm;

pub use consensus::ZoneConsensus;
pub use database::{L1OverlayDB, ZoneDbError};
pub use executor::{ZoneBlockExecutor, ZoneExecutorState, ZoneTxResult};
pub use system_tx::{advance_tempo_tx, system_tx};
pub use zone_evm::validate_transaction;

use crate::{
    fee_manager::ZoneProtocolFeeManager,
    precompiles::{L1StorageReader, ZonePrecompiles},
    zone_evm::{zone_execution_config, zone_tx_registry},
};
use alloy_consensus::BlockHeader;
use alloy_primitives::{Address, B256};
use alloy_provider::{Provider, ProviderBuilder};
use evm2::evm::DynDatabase;
use reth_chainspec::EthChainSpec;
use reth_evm::{
    BlockAssembler, BlockAssemblerInput, BlockExecutorFactory, ConfigureEngineEvm, ConfigureEvm,
    EvmEnvFor, ExecutableTxIterator, ExecutionCtxFor,
};
use reth_evm_ethereum::EthBlockExecutionCtx;
use reth_primitives_traits::{SealedBlock, SealedHeader};
use std::{
    borrow::Cow,
    collections::{HashMap, HashSet},
    fmt,
    num::NonZeroU32,
    sync::{Arc, Mutex},
};
use tempo_alloy::TempoNetwork;
use tempo_chainspec::{TempoChainSpec, hardfork::TempoHardfork};
use tempo_evm::{
    FeeTokenResolver, TempoBlockAssembler, TempoBlockExecutionCtx, TempoEvmConfig, TempoEvmEnv,
    TempoEvmError, TempoEvmExt, TempoEvmTypes, TempoNextBlockEnvAttributes, TempoStateAccess,
    TempoTxEnv, evm::TempoEvm,
};
use tempo_payload_types::TempoExecutionData;
use tempo_precompiles::{error::Result as TempoResult, storage::actions::StorageActions};
use tempo_primitives::{
    Block, TempoEvmKind, TempoHeader, TempoPrimitives, TempoReceipt, TempoTxEnvelope,
};
use zone_chainspec::ZoneChainSpec;
use zone_l1::state::{L1StateCache, L1StateProvider, L1StateProviderConfig};

/// Zone execution uses Tempo's EVM2 type family and a Zone-configured database and precompile set.
pub type ZoneEvm<'a> = TempoEvm<'a>;

/// Zone EVM factory that adapts caller databases and registers the zone-native precompiles.
#[derive(Debug, Clone)]
pub struct ZoneEvmFactory<L1 = L1StateProvider> {
    l1_reader: L1,
    portal_address: Address,
}

impl<L1> ZoneEvmFactory<L1>
where
    L1: L1StorageReader,
{
    /// Creates a factory with the L1 reader and portal address.
    pub fn new(l1_reader: L1, portal_address: Address) -> Self {
        Self {
            l1_reader,
            portal_address,
        }
    }
}

/// Assembler for Zone blocks - delegates to [`TempoBlockAssembler`] after converting input types.
#[derive(Debug, Clone)]
pub struct ZoneBlockAssembler {
    inner: TempoBlockAssembler,
}

impl ZoneBlockAssembler {
    /// Create a new [`ZoneBlockAssembler`] with the given chain spec.
    pub fn new(chain_spec: Arc<ZoneChainSpec>) -> Self {
        Self {
            inner: TempoBlockAssembler::new(chain_spec.inner.clone()),
        }
    }
}

impl<L1> BlockAssembler<ZoneEvmConfig<L1>> for ZoneBlockAssembler
where
    L1: L1StorageReader + 'static,
{
    type Block = Block;

    fn assemble_block(
        &self,
        input: BlockAssemblerInput<'_, '_, ZoneEvmConfig<L1>, TempoHeader>,
    ) -> Result<Self::Block, reth_evm::BlockExecutionError> {
        let BlockAssemblerInput {
            evm_env,
            execution_ctx,
            parent,
            transactions,
            output,
            execution_state,
            state_provider,
            state_root,
            block_access_list_hash,
            ..
        } = input;

        self.inner.assemble_block(
            BlockAssemblerInput::<TempoEvmConfig, TempoHeader>::new(
                evm_env,
                execution_ctx,
                parent,
                transactions,
                output,
                execution_state,
                state_provider,
                state_root,
                block_access_list_hash,
            ),
            None,
            None,
            None,
        )
    }
}

/// Zone EVM configuration with Zone precompiles and parent Tempo hardfork conditions.
#[derive(Clone)]
pub struct ZoneEvmConfig<L1 = L1StateProvider> {
    inner: TempoEvmConfig,
    chain_spec: Arc<ZoneChainSpec>,
    zone_factory: ZoneEvmFactory<L1>,
    block_assembler: ZoneBlockAssembler,
}

impl<L1> FeeTokenResolver for ZoneEvmConfig<L1> {
    fn resolve_fee_token<S, M>(
        &self,
        state: &mut S,
        tx: &TempoTxEnv,
        _fee_payer: Address,
        spec: TempoHardfork,
        actions: StorageActions,
    ) -> TempoResult<Address>
    where
        S: TempoStateAccess<M>,
    {
        fee_manager::resolve_fee_token(state, tx, spec, actions)
    }
}

impl<L1> ZoneEvmConfig<L1>
where
    L1: L1StorageReader,
{
    /// Creates a Zone EVM config from the node's canonical, composed chain specification.
    pub fn new(chain_spec: Arc<ZoneChainSpec>, l1_provider: L1, portal_address: Address) -> Self {
        let zone_factory = ZoneEvmFactory::new(l1_provider, portal_address);
        let tempo_chain_spec = chain_spec.inner.clone();
        let inner = TempoEvmConfig::new(tempo_chain_spec);
        let block_assembler = ZoneBlockAssembler::new(chain_spec.clone());
        Self {
            inner,
            chain_spec,
            zone_factory,
            block_assembler,
        }
    }

    /// Returns the Zone chain specification.
    pub fn chain_spec(&self) -> &Arc<ZoneChainSpec> {
        &self.chain_spec
    }

    /// Returns the underlying chain specification used by Tempo execution.
    pub fn tempo_chain_spec(&self) -> &Arc<TempoChainSpec> {
        self.inner.chain_spec()
    }

    /// Returns the zone portal on Tempo L1 this configuration's zone reads.
    pub fn portal_address(&self) -> Address {
        self.zone_factory.portal_address
    }

    /// Returns the Tempo L1 storage reader.
    pub fn l1_reader(&self) -> &L1 {
        &self.zone_factory.l1_reader
    }

    /// Clones this configuration with another Tempo L1 storage reader.
    pub fn with_l1_reader<R: L1StorageReader>(&self, l1_reader: R) -> ZoneEvmConfig<R> {
        ZoneEvmConfig::new(
            self.chain_spec.clone(),
            l1_reader,
            self.zone_factory.portal_address,
        )
    }

    /// Clones this configuration with a Tempo L1 storage-read recorder.
    pub fn with_l1_storage_recorder(
        &self,
    ) -> (
        ZoneEvmConfig<RecordingL1StorageReader<L1>>,
        RecordingL1StorageReader<L1>,
    ) {
        let reader = RecordingL1StorageReader::new(self.zone_factory.l1_reader.clone());
        (self.with_l1_reader(reader.clone()), reader)
    }
}

impl ZoneEvmConfig {
    /// Creates a Zone EVM config without a usable L1 provider.
    ///
    /// Intended for CLI subcommands (import, stage, re-execute) run with `--l1.offline`. The
    /// zero portal selects the inbox's no-L1 mode, so blocks execute without the deposit queue
    /// and token enablement checks against the L1 portal. Tempo hardfork conditions come from
    /// `chain_spec` because the parent L1 spec cannot be resolved in this mode.
    pub fn new_without_l1(chain_spec: Arc<ZoneChainSpec>) -> Self {
        let portal_address = Address::ZERO;
        let cache = L1StateCache::default();
        let provider = ProviderBuilder::new_with_network::<TempoNetwork>()
            .connect_http("http://127.0.0.1:1".parse().expect("valid fallback URL"))
            .erased();
        let runtime_handle = tokio::runtime::Handle::current();
        let config = L1StateProviderConfig {
            portal_address,
            max_sync_attempts: Some(NonZeroU32::MIN),
            ..Default::default()
        };
        let l1_provider = L1StateProvider::new_raw(config, cache, provider, runtime_handle);
        Self::new(chain_spec, l1_provider, portal_address)
    }
}

impl<L1> fmt::Debug for ZoneEvmConfig<L1> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ZoneEvmConfig")
            .field("inner", &self.inner)
            .field("chain_spec", &self.chain_spec)
            .field("block_assembler", &self.block_assembler)
            .finish_non_exhaustive()
    }
}

impl<L1> BlockExecutorFactory for ZoneEvmConfig<L1>
where
    L1: L1StorageReader + 'static,
{
    type EvmFactory = ZoneEvmFactory<L1>;
    type EvmTypes = TempoEvmTypes;
    type Transaction = TempoTxEnvelope;
    type Receipt = TempoReceipt;
    type Evm<'a> = ZoneEvm<'a>;
    type EvmEnv = TempoEvmEnv;
    type ExecutionCtx<'a> = TempoBlockExecutionCtx<'a>;
    type Executor<'a> = ZoneBlockExecutor<'a>;

    fn create_executor<'a>(
        &'a self,
        evm: Self::Evm<'a>,
        ctx: Self::ExecutionCtx<'a>,
    ) -> Self::Executor<'a>
    where
        Self: 'a,
    {
        ZoneBlockExecutor::new(evm, ctx, self.chain_spec())
    }

    fn evm_factory(&self) -> &Self::EvmFactory {
        &self.zone_factory
    }

    fn evm_with_env<'a, DB>(&self, db: DB, env: Self::EvmEnv) -> Self::Evm<'a>
    where
        DB: DynDatabase + 'a,
    {
        let db = L1OverlayDB::new(
            db,
            self.zone_factory.l1_reader.clone(),
            self.zone_factory.portal_address,
            env.spec,
        );
        let l1 = db.l1_state().clone();
        let ext = TempoEvmExt::new(TempoEvmKind::Zone, ZoneProtocolFeeManager::new());
        let precompiles = ZonePrecompiles::<TempoEvmTypes, L1>::new(
            env.spec,
            ext.actions.clone(),
            ext.non_creditable_slots.clone(),
            l1.clone(),
        );
        evm2::Evm::new_with_execution_config_and_ext(
            zone_execution_config(env.spec, env.version),
            env.spec,
            env.block,
            zone_tx_registry(env.spec, l1),
            db,
            precompiles,
            ext,
        )
    }
}

impl<L1> ConfigureEvm for ZoneEvmConfig<L1>
where
    L1: L1StorageReader + Unpin,
{
    type Primitives = TempoPrimitives;
    type Error = TempoEvmError;
    type NextBlockEnvCtx = TempoNextBlockEnvAttributes;
    type BlockExecutorFactory = Self;
    type BlockAssembler = ZoneBlockAssembler;

    fn block_executor_factory(&self) -> &Self::BlockExecutorFactory {
        self
    }

    fn block_assembler(&self) -> &Self::BlockAssembler {
        &self.block_assembler
    }

    fn evm_env(&self, header: &TempoHeader) -> Result<EvmEnvFor<Self>, Self::Error> {
        let mut env = self.inner.evm_env(header)?;
        tempo_chainspec::gas_params::apply_zone(&mut env.version, env.spec);
        Ok(env)
    }

    fn next_evm_env(
        &self,
        parent: &TempoHeader,
        attributes: &Self::NextBlockEnvCtx,
    ) -> Result<EvmEnvFor<Self>, Self::Error> {
        let mut env = self.inner.next_evm_env(parent, attributes)?;
        // TempoEvmConfig is concrete over TempoChainSpec, so apply the Zone fee policy after
        // delegating the rest of the environment construction.
        let basefee = self
            .chain_spec
            .next_block_base_fee(parent, attributes.timestamp)
            .unwrap_or_default();
        env.block.basefee = alloy_primitives::U256::from_limbs([basefee, 0, 0, 0]);
        tempo_chainspec::gas_params::apply_zone(&mut env.version, env.spec);
        Ok(env)
    }

    fn context_for_block<'a>(
        &self,
        block: &'a SealedBlock<Block>,
    ) -> Result<TempoBlockExecutionCtx<'a>, Self::Error>
    where
        Self: 'a,
    {
        Ok(TempoBlockExecutionCtx {
            inner: EthBlockExecutionCtx {
                parent_hash: block.header().parent_hash(),
                parent_beacon_block_root: block.header().parent_beacon_block_root(),
                ommers: &[],
                withdrawals: block
                    .body()
                    .withdrawals
                    .as_ref()
                    .map(|withdrawals| Cow::Borrowed(withdrawals.as_slice())),
                extra_data: block.header().extra_data().clone(),
                tx_count_hint: Some(block.transaction_count()),
                slot_number: block.slot_number(),
            },
            general_gas_limit: 0,
            shared_gas_limit: 0,
            consensus_context: block.header().consensus_context,
        })
    }

    fn context_for_next_block(
        &self,
        parent: &SealedHeader<TempoHeader>,
        attributes: Self::NextBlockEnvCtx,
    ) -> Result<TempoBlockExecutionCtx<'_>, Self::Error> {
        self.inner.context_for_next_block(parent, attributes)
    }
}

impl<L1> ConfigureEngineEvm<TempoExecutionData> for ZoneEvmConfig<L1>
where
    L1: L1StorageReader + Unpin,
{
    fn evm_env_for_payload(
        &self,
        payload: &TempoExecutionData,
    ) -> Result<EvmEnvFor<Self>, Self::Error> {
        self.evm_env(payload.block.header())
    }

    fn context_for_payload<'a>(
        &self,
        payload: &'a TempoExecutionData,
    ) -> Result<ExecutionCtxFor<'a, Self>, Self::Error> {
        self.context_for_block(&payload.block)
    }

    fn tx_iterator_for_payload(
        &self,
        payload: &TempoExecutionData,
    ) -> Result<impl ExecutableTxIterator<Self>, Self::Error> {
        self.inner.tx_iterator_for_payload(payload)
    }
}

/// An [`L1StorageReader`] wrapper that records successful Tempo storage reads, with the L1 block
/// each was anchored at and the value it returned.
#[derive(Clone, Debug)]
pub struct RecordingL1StorageReader<L1> {
    inner: L1,
    reads: Arc<Mutex<HashMap<(TempoStorageRead, u64), B256>>>,
}

impl<L1> RecordingL1StorageReader<L1> {
    /// Records the successful reads made through `inner`.
    pub fn new(inner: L1) -> Self {
        Self {
            inner,
            reads: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    /// Takes and returns the deduplicated storage reads recorded so far, whatever L1 block they
    /// were anchored at.
    pub fn take_reads(&self) -> HashSet<TempoStorageRead> {
        self.take_values()
            .into_keys()
            .map(|(read, _)| read)
            .collect()
    }

    /// Takes and returns the reads recorded so far, each with the L1 block it was anchored at
    /// and the value it returned.
    pub fn take_values(&self) -> HashMap<(TempoStorageRead, u64), B256> {
        std::mem::take(&mut self.reads.lock().expect("L1 read recorder lock poisoned"))
    }

    fn record(&self, read: TempoStorageRead, block_number: u64, value: B256) {
        self.reads
            .lock()
            .expect("L1 read recorder lock poisoned")
            .insert((read, block_number), value);
    }
}

impl<L1: L1StorageReader> L1StorageReader for RecordingL1StorageReader<L1> {
    fn read_l1_storage(
        &self,
        account: Address,
        slot: B256,
        block_number: u64,
    ) -> Result<B256, zone_precompiles::L1StateError> {
        let value = self.inner.read_l1_storage(account, slot, block_number)?;
        let read = TempoStorageRead {
            account,
            slot: Some(slot),
        };
        self.record(read, block_number, value);
        Ok(value)
    }

    fn read_l1_commitment(
        &self,
        account: Address,
        block_number: u64,
    ) -> Result<B256, zone_precompiles::L1StateError> {
        let commitment = self.inner.read_l1_commitment(account, block_number)?;
        let read = TempoStorageRead {
            account,
            slot: None,
        };
        self.record(read, block_number, commitment);
        Ok(commitment)
    }
}

/// A Tempo L1 account, or one of its storage slots, accessed while replaying a Zone block.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct TempoStorageRead {
    /// Tempo account whose storage was accessed.
    pub account: Address,
    /// Accessed storage slot, or `None` for an account-only read of the TIP-1108 commitment.
    pub slot: Option<B256>,
}

#[cfg(test)]
mod tests {
    use super::*;

    use alloy_consensus::{Sealable as _, SignableTransaction, TxLegacy};
    use alloy_primitives::{B256, Bytes, U256, address};
    use alloy_sol_types::SolCall;
    use evm2::{
        bytecode::Bytecode,
        evm::{AccountInfo, InMemoryDB},
    };
    use reth_chainspec::EthChainSpec;
    use reth_primitives_traits::Recovered;
    use tempo_chainspec::{
        hardfork::TempoHardfork,
        spec::{MODERATO, TempoHardforks},
    };
    use tempo_contracts::zones::IZoneInbox;
    use tempo_precompiles::{
        PATH_USD_ADDRESS, TIP403_REGISTRY_ADDRESS,
        storage::StorageKey,
        tip20::{self, ITIP20},
        tip403_registry::{ITIP403Registry, tip403_registry_slots},
        zone_factory::ZonePortalStorage,
    };
    use tempo_primitives::transaction::envelope::{
        TEMPO_SYSTEM_TX_SENDER, TEMPO_SYSTEM_TX_SIGNATURE,
    };
    use test_case::test_case;
    use zone_precompiles::{
        tempo_state::{TEMPO_BLOCK_NUMBER_SLOT, slots::TEMPO_BLOCK_HASH},
        test_utils::MockL1Reader,
    };
    use zone_primitives::constants::{TEMPO_STATE_ADDRESS, ZONE_INBOX_ADDRESS, zone_chain_id};

    /// A token without an account on the Zone.
    const NEW_TOKEN: Address = address!("0x20C00000000000000000000000000000000000AA");

    #[test]
    fn l1_storage_recorder_deduplicates_successful_reads() {
        let account = Address::repeat_byte(0xaa);
        let slot = B256::repeat_byte(0xbb);
        let value = B256::repeat_byte(0xcc);
        let reader = RecordingL1StorageReader::new(MockL1Reader::returning(value));

        assert_eq!(reader.read_l1_storage(account, slot, 10).unwrap(), value);
        assert_eq!(reader.read_l1_storage(account, slot, 10).unwrap(), value);
        assert_eq!(
            reader.take_reads(),
            HashSet::from_iter([TempoStorageRead {
                account,
                slot: Some(slot)
            }])
        );

        // Values are kept per L1 anchor; take_reads above already took them.
        assert_eq!(reader.read_l1_storage(account, slot, 10).unwrap(), value);
        assert_eq!(reader.read_l1_storage(account, slot, 11).unwrap(), value);
        let read = TempoStorageRead {
            account,
            slot: Some(slot),
        };
        assert_eq!(
            reader.take_values(),
            HashMap::from_iter([((read, 10), value), ((read, 11), value)])
        );

        let failing = RecordingL1StorageReader::new(MockL1Reader::failing_storage());
        assert!(failing.read_l1_storage(account, slot, 10).is_err());
        assert!(failing.take_reads().is_empty());
    }

    fn system_tx_env(to: Address, input: Bytes) -> Recovered<TempoTxEnv> {
        let tx = Recovered::new_unchecked(
            TempoTxEnvelope::Legacy(
                TxLegacy {
                    to: to.into(),
                    input,
                    ..Default::default()
                }
                .into_signed(TEMPO_SYSTEM_TX_SIGNATURE),
            ),
            TEMPO_SYSTEM_TX_SENDER,
        );
        Recovered::new_unchecked(tx.into(), TEMPO_SYSTEM_TX_SENDER)
    }

    #[test]
    fn advance_tempo_keeps_overlay_reads_on_child_anchor() {
        const PARENT: u64 = 0;
        const CHILD: u64 = 1;
        let portal = Address::repeat_byte(0x42);
        let sequencer = Address::repeat_byte(0xa1);
        let token = address!("0x20C00000000000000000000000000000000000AA");
        let reader = MockL1Reader::default();

        reader.seed_active_sequencer(portal, CHILD, sequencer);
        let enabled_token = IZoneInbox::EnabledToken {
            token,
            name: "Adversarial Token".into(),
            symbol: "ADV".into(),
            currency: "USD".into(),
        };
        let portal_storage = ZonePortalStorage::new(portal);
        reader.insert(
            portal,
            portal_storage.token_enablement_hash.slot(),
            CHILD,
            enabled_token.hash_with_previous(B256::ZERO).into(),
        );

        let policy_slot = token.mapping_slot(tip403_registry_slots::TOKEN_TRANSFER_POLICIES);
        let packed_policy = |policy_id: u64| U256::from(policy_id) | (U256::ONE << 64);
        let parent_policy = packed_policy(0xaaaa);
        let child_policy = packed_policy(0xbbbb);
        reader.insert(TIP403_REGISTRY_ADDRESS, policy_slot, PARENT, parent_policy);
        reader.insert(TIP403_REGISTRY_ADDRESS, policy_slot, CHILD, child_policy);

        let counter_slot = tip403_registry_slots::POLICY_ID_COUNTER;
        reader.insert(
            TIP403_REGISTRY_ADDRESS,
            counter_slot,
            PARENT,
            U256::from(100),
        );
        reader.insert(
            TIP403_REGISTRY_ADDRESS,
            counter_slot,
            CHILD,
            U256::from(200),
        );

        let policy_id_tx = system_tx_env(
            TIP403_REGISTRY_ADDRESS,
            ITIP403Registry::tokenTransferPolicyIdCall { token }
                .abi_encode()
                .into(),
        );
        let child = child_header(TempoHeader::default().hash_slow(), CHILD);
        // T9 initializes tokens through the registry, which `enable_tokens` then restores.
        let mut evm = genesis_zone_evm(&reader, portal, TempoHardfork::T9);
        let counter_tx = system_tx_env(
            TIP403_REGISTRY_ADDRESS,
            ITIP403Registry::policyIdCounterCall {}.abi_encode().into(),
        );

        let tx = advance_tempo_tx(&child, vec![enabled_token]);
        let result = evm
            .transact(&tx)
            .expect("advanceTempo execution must not fail")
            .commit();
        assert!(result.status, "advanceTempo reverted: {result:?}");
        assert_eq!(
            evm.database_as::<L1OverlayDB<InMemoryDB, MockL1Reader>>()
                .unwrap()
                .l1_state()
                .get_anchor(),
            None,
            "transaction completion must clear the shared L1 anchor"
        );

        let requests = reader.storage_requests();
        let portal = ZonePortalStorage::new(portal);
        let child_policy_request = (TIP403_REGISTRY_ADDRESS, B256::from(policy_slot), CHILD);
        let parent_policy_request = (TIP403_REGISTRY_ADDRESS, B256::from(policy_slot), PARENT);
        assert!(!reader.requested(CHILD, &portal.role[sequencer]));
        assert!(!reader.requested(PARENT, &portal.role[sequencer]));
        assert!(requests.contains(&child_policy_request));
        assert!(!requests.contains(&parent_policy_request));
        assert!(reader.requested(CHILD, &portal.current_deposit_queue_hash));

        // A second transaction must read the checkpoint accepted by EVM2, not the backing DB.
        // The counter is not read by advanceTempo, so this also exercises an uncached L1 slot.
        assert_eq!(
            evm.state_mut()
                .storage_slot_untracked(&TEMPO_STATE_ADDRESS, &TEMPO_BLOCK_NUMBER_SLOT)
                .unwrap(),
            U256::from(CHILD),
        );
        let reads_before = reader.storage_requests().len();
        let result = evm.transact(&counter_tx).unwrap().discard();
        assert!(result.status, "registry read reverted: {result:?}");
        assert_eq!(
            ITIP403Registry::policyIdCounterCall::abi_decode_returns(&result.output).unwrap(),
            200,
        );
        assert!(reader.storage_requests()[reads_before..].contains(&(
            TIP403_REGISTRY_ADDRESS,
            B256::from(counter_slot),
            CHILD,
        )));

        let result = evm.transact(&policy_id_tx).unwrap().discard();
        assert!(result.status, "registry read reverted: {result:?}");
        let policy =
            ITIP403Registry::tokenTransferPolicyIdCall::abi_decode_returns(&result.output).unwrap();
        assert!(policy.isSet);
        assert_eq!(policy.policyId, 0xbbbb);

        // Later transactions at the same anchor reuse the cached registry entries.
        let reads_before = reader.storage_requests().len();
        for tx in [&counter_tx, &policy_id_tx] {
            assert!(evm.transact(tx).unwrap().discard().status);
        }
        assert_eq!(reader.storage_requests().len(), reads_before);
    }

    #[test]
    fn tip20_pause_flag_follows_l1_at_the_active_anchor_from_t15() {
        const CHILD: u64 = 1;
        let portal = Address::repeat_byte(0x42);
        let token = address!("0x20C00000000000000000000000000000000000AA");
        let enabled_token = IZoneInbox::EnabledToken {
            token,
            name: "Paused Token".into(),
            symbol: "PSD".into(),
            currency: "USD".into(),
        };
        let reader = MockL1Reader::default();
        reader.insert(
            portal,
            ZonePortalStorage::new(portal).token_enablement_hash.slot(),
            CHILD,
            enabled_token.hash_with_previous(B256::ZERO).into(),
        );
        // Paused on L1 at the child checkpoint, while the local Zone flag stays unset.
        reader.insert(token, tip20::slots::PAUSED, CHILD, U256::ONE);

        let child = child_header(TempoHeader::default().hash_slow(), CHILD);
        let paused_tx = system_tx_env(token, ITIP20::pausedCall {}.abi_encode().into());
        let paused = |evm: &mut ZoneEvm<'_>| {
            let result = evm.transact(&paused_tx).unwrap().discard();
            assert!(result.status, "paused() reverted: {result:?}");
            ITIP20::pausedCall::abi_decode_returns(&result.output).unwrap()
        };
        for (spec, paused_at_child) in [(TempoHardfork::T14, false), (TempoHardfork::T15, true)] {
            let mut evm = genesis_zone_evm(&reader, portal, spec);
            let tx = advance_tempo_tx(&child, vec![enabled_token.clone()]);
            assert!(evm.transact(&tx).unwrap().commit().status);
            assert_eq!(paused(&mut evm), paused_at_child, "{spec:?}");
        }
    }

    /// From T16, enabling a token renamed on Tempo after `enableToken` neither stores the old name
    /// and symbol, which would fail with `L1Write`, nor hides the new ones.
    ///
    /// While it is enabled, a new token still reads as empty, but pathUSD, which exists since the
    /// Zone's genesis, already reads its values from Tempo.
    #[test_case(NEW_TOKEN, TempoHardfork::T15, "Old Dollar", "OLD")]
    #[test_case(NEW_TOKEN, TempoHardfork::T16, "New Dollar", "NEW")]
    #[test_case(PATH_USD_ADDRESS, TempoHardfork::T16, "New Dollar", "NEW")]
    fn enabled_token_has_its_tempo_name_and_symbol_from_t16(
        token: Address,
        spec: TempoHardfork,
        name: &str,
        symbol: &str,
    ) {
        const CHILD: u64 = 1;
        let portal = Address::repeat_byte(0x42);
        let enabled_token = IZoneInbox::EnabledToken {
            token,
            name: "Old Dollar".into(),
            symbol: "OLD".into(),
            currency: "USD".into(),
        };
        let reader = MockL1Reader::default();
        reader.insert(
            portal,
            ZonePortalStorage::new(portal).token_enablement_hash.slot(),
            CHILD,
            enabled_token.hash_with_previous(B256::ZERO).into(),
        );
        reader.insert_token_name_and_symbol(token, CHILD, "New Dollar", "NEW");

        let mut evm = genesis_zone_evm(&reader, portal, spec);
        let child = child_header(TempoHeader::default().hash_slow(), CHILD);
        let tx = advance_tempo_tx(&child, vec![enabled_token]);
        let result = evm.transact(&tx).unwrap().commit();
        assert!(result.status, "advanceTempo reverted: {result:?}");

        let name_tx = system_tx_env(token, ITIP20::nameCall {}.abi_encode().into());
        let result = evm.transact(&name_tx).unwrap().discard();
        assert_eq!(
            ITIP20::nameCall::abi_decode_returns(&result.output).unwrap(),
            name
        );
        let symbol_tx = system_tx_env(token, ITIP20::symbolCall {}.abi_encode().into());
        let result = evm.transact(&symbol_tx).unwrap().discard();
        assert_eq!(
            ITIP20::symbolCall::abi_decode_returns(&result.output).unwrap(),
            symbol
        );
    }

    /// Returns a Tempo header for checkpoint `number` whose parent hashes to `parent_hash`.
    fn child_header(parent_hash: B256, number: u64) -> TempoHeader {
        TempoHeader {
            inner: alloy_consensus::Header {
                parent_hash,
                number,
                ..Default::default()
            },
            ..Default::default()
        }
    }

    /// Returns a Zone EVM at `spec` anchored to the default Tempo genesis header, with pathUSD and
    /// the TIP-403 registry deployed and no token enabled.
    fn genesis_zone_evm(
        reader: &MockL1Reader,
        portal: Address,
        spec: TempoHardfork,
    ) -> ZoneEvm<'static> {
        let mut db = InMemoryDB::default();
        db.insert_account_info(&TEMPO_STATE_ADDRESS, Default::default());
        for precompile in [PATH_USD_ADDRESS, TIP403_REGISTRY_ADDRESS] {
            db.insert_account_info(
                &precompile,
                AccountInfo::default().with_code(Bytecode::new_raw(Bytes::from_static(&[0xef]))),
            );
        }
        db.insert_account_storage(
            &TEMPO_STATE_ADDRESS,
            &TEMPO_BLOCK_HASH,
            &TempoHeader::default().hash_slow().into(),
        );
        db.insert_account_storage(&TEMPO_STATE_ADDRESS, &TEMPO_BLOCK_NUMBER_SLOT, &U256::ZERO);

        let mut zone_genesis = tempo_chainspec::spec::DEV.genesis().clone();
        zone_genesis.config.chain_id =
            zone_chain_id(tempo_chainspec::spec::DEV.chain_id(), 1).unwrap();
        let config = ZoneEvmConfig::new(
            Arc::new(ZoneChainSpec::from_genesis(zone_genesis).unwrap()),
            reader.clone(),
            portal,
        );
        let env = TempoEvmEnv {
            spec,
            ..Default::default()
        };
        BlockExecutorFactory::evm_with_env(&config, db, env)
    }

    /// Returns the system `advanceTempo` transaction importing `header`.
    fn advance_tempo_tx(
        header: &TempoHeader,
        enabled_tokens: Vec<IZoneInbox::EnabledToken>,
    ) -> Recovered<TempoTxEnv> {
        let calldata = IZoneInbox::advanceTempo_0Call {
            header: alloy_rlp::encode(header).into(),
            deposits: Vec::new(),
            decryptions: Vec::new(),
            enabledTokens: enabled_tokens,
        }
        .abi_encode();
        system_tx_env(ZONE_INBOX_ADDRESS, calldata.into())
    }

    #[test]
    fn tempo_evm_selects_parent_fork_from_zone_block_timestamp() {
        let mut genesis = MODERATO.genesis().clone();
        genesis
            .config
            .extra_fields
            .retain(|name, _| !name.ends_with("Time"));
        genesis.config.chain_id = zone_chain_id(MODERATO.chain_id(), 1).unwrap();
        let composed = Arc::new(ZoneChainSpec::from_genesis(genesis).unwrap());
        let activation_timestamp = TempoHardfork::VARIANTS
            .iter()
            .filter_map(|&hardfork| MODERATO.tempo_fork_activation(hardfork).as_timestamp())
            .find(|&timestamp| timestamp > 0)
            .expect("Moderato must have a post-genesis Tempo hardfork");
        let config = ZoneEvmConfig::new(composed, MockL1Reader::default(), Address::ZERO);
        for timestamp in [activation_timestamp - 1, activation_timestamp] {
            let header = TempoHeader {
                inner: alloy_consensus::Header {
                    timestamp,
                    ..Default::default()
                },
                ..Default::default()
            };
            let env = config.evm_env(&header).expect("valid EVM environment");
            let expected = MODERATO.tempo_hardfork_at(timestamp);
            assert_eq!(env.spec, expected);

            let evm = BlockExecutorFactory::evm_with_env(&config, InMemoryDB::default(), env);
            assert_eq!(evm.config_spec_id(), expected);
        }
    }

    #[test]
    fn zone_envs_carry_the_zone_gas_schedule() {
        let mut genesis = tempo_chainspec::spec::DEV.genesis().clone();
        genesis.config.chain_id = zone_chain_id(tempo_chainspec::spec::DEV.chain_id(), 1).unwrap();
        let config = ZoneEvmConfig::new(
            Arc::new(ZoneChainSpec::from_genesis(genesis).unwrap()),
            MockL1Reader::default(),
            Address::ZERO,
        );
        let header = TempoHeader::default();
        let zone = config.evm_env(&header).unwrap();
        let tempo = config.inner.evm_env(&header).unwrap();
        assert!(zone.spec.is_t14());
        let payload = tempo_payload_types::TempoExecutionData {
            block: reth_primitives_traits::SealedBlock::seal_slow(Block {
                header,
                body: Default::default(),
            })
            .into(),
        };
        assert_eq!(
            config
                .evm_env_for_payload(&payload)
                .unwrap()
                .version
                .gas_params,
            zone.version.gas_params
        );
        assert_eq!(
            zone.version.gas_params.cold_account_additional_cost(),
            tempo.version.gas_params.cold_account_additional_cost()
                + tempo_chainspec::constants::gas::L1_COMMITMENT_READ_GAS
        );
    }

    #[tokio::test]
    async fn offline_evm_uses_no_l1_portal() {
        let mut genesis = MODERATO.genesis().clone();
        genesis.config.chain_id = zone_chain_id(MODERATO.chain_id(), 7).unwrap();
        let chain_spec = Arc::new(ZoneChainSpec::from_genesis(genesis).unwrap());
        let config = ZoneEvmConfig::new_without_l1(chain_spec);
        assert_eq!(config.zone_factory.portal_address, Address::ZERO);
    }
}
