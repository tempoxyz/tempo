//! Tempo EVM implementation.

#![cfg_attr(not(test), warn(unused_crate_dependencies))]
#![cfg_attr(docsrs, feature(doc_cfg))]

mod action_replay;
mod assemble;
mod block;
mod common;
pub mod consensus;
mod context;
#[cfg(feature = "engine")]
mod engine;
pub mod error;
pub mod evm;
mod fee_manager;
mod handler;
mod instructions;
#[cfg(feature = "jit")]
pub mod jit;
mod signature_gas;
#[cfg(test)]
mod test_utils;
mod transaction;
pub mod transaction_error;

pub use action_replay::{
    AccountRead, ExpiringNonceReplay, StorageActionReplay, StorageActionReplayError,
    StorageActionReplayOutcome, StorageActionReplayState,
};
pub use assemble::TempoBlockAssembler;
pub use block::{
    ExecutorState, TempoBlockExecutor, TempoReceiptBuilder, TempoTxResult,
    deploy_precompile_at_boundary,
};
pub use common::{DkgCeremonyConfig, TempoStateAccess, TempoTx};
pub use context::{TempoBlockExecutionCtx, TempoNextBlockEnvAttributes};
pub use error::TempoEvmError;
pub use evm::{PrecompilesBuilder, SYSTEM_CALL_GAS_LIMIT, TempoEvm, TempoEvmFactory};
pub use fee_manager::{
    FeeTokenResolver, ProtocolFeeContext, ProtocolFeeManager, ResolvedFeeToken, TempoFeeManager,
    fee_token_inference_target,
};
pub use handler::{
    TempoBlockEnv, TempoBlockExt, TempoConfig, TempoConfigSelector, TempoEvmExt, TempoEvmTypes,
    TempoTxResultExt, build_tempo_evm, configurable_account::account_access_gas,
    tempo_execution_config, tempo_opcode_config, tempo_tx_registry,
};
pub use transaction::{ExecutionContext, RecoveredTxEnvelope, TempoAaTx, TempoEvmTx, TempoTxEnv};
pub use transaction_error::{FeePaymentError, TempoInvalidTransaction};
#[cfg(feature = "genesis")]
pub mod genesis;
use core::num::NonZeroU64;
use std::{borrow::Cow, sync::Arc};

use alloy_consensus::{BlockHeader as _, Transaction as _};
use alloy_eips::eip7840::BlobParams;
use alloy_primitives::{Address, B256, TxKind, U256};
use evm2::{
    ExecutionConfig,
    env::BlockEnv,
    evm::{Database, Db, DynDatabase, precompile::PrecompileProvider},
};
use reth_chainspec::EthChainSpec;
use reth_evm::{
    BlockExecutorFactory, ConfigureEvm, EvmEnvFor, EvmFor, SenderRecoveryCache, SpecFor,
    precompile_cache::PrecompileCacheMap,
};
use reth_evm_ethereum::{EthBlockExecutionCtx, EthEvmEnv};
use reth_primitives_traits::{SealedBlock, SealedHeader};
use tempo_chainspec::{
    TempoChainSpec,
    hardfork::{TempoHardfork, TempoHardforks},
};
use tempo_precompiles::{error::Result as TempoResult, storage::StorageActions, tip20::TIP20Token};
use tempo_primitives::{Block, TempoHeader, TempoPrimitives, TempoReceipt, TempoTxEnvelope};

#[cfg(feature = "engine")]
use rayon as _;

/// Fully resolved Tempo execution environment.
pub type TempoEvmEnv = EthEvmEnv<TempoEvmTypes>;

/// Tempo-related EVM configuration.
#[derive(Debug, Clone)]
pub struct TempoEvmConfig {
    chain_spec: Arc<TempoChainSpec>,
    evm_factory: TempoEvmFactory,
    sender_recovery_cache: Option<SenderRecoveryCache>,
    /// Block assembler used by payload construction.
    pub block_assembler: TempoBlockAssembler,
}

impl FeeTokenResolver for TempoEvmConfig {
    fn resolve_fee_token<S, M>(
        &self,
        state: &mut S,
        tx: &TempoTxEnv,
        fee_payer: Address,
        spec: TempoHardfork,
        actions: StorageActions,
    ) -> TempoResult<Address>
    where
        S: TempoStateAccess<M>,
    {
        TempoFeeManager::new().resolve_fee_token(state, tx, fee_payer, spec, actions)
    }
}

impl TempoEvmConfig {
    /// Creates a Tempo EVM config for `chain_spec`.
    pub fn new(chain_spec: Arc<TempoChainSpec>) -> Self {
        Self {
            evm_factory: TempoEvmFactory::default(),
            sender_recovery_cache: None,
            block_assembler: TempoBlockAssembler::new(chain_spec.clone()),
            chain_spec,
        }
    }

    /// Uses the provided sender recovery cache.
    pub fn with_sender_recovery_cache(mut self, cache: SenderRecoveryCache) -> Self {
        self.sender_recovery_cache = Some(cache);
        self
    }

    /// Uses the supplied EVM factory for execution and custom precompile construction.
    pub fn with_evm_factory(mut self, factory: TempoEvmFactory) -> Self {
        self.evm_factory = factory;
        self
    }

    /// Returns the chain spec
    pub const fn chain_spec(&self) -> &Arc<TempoChainSpec> {
        &self.chain_spec
    }

    fn evm_ext(&self) -> TempoEvmExt {
        let mut ext = self.evm_factory.evm_ext(TempoEvmExt::default());
        ext.zone_verifier_pcrs = self.chain_spec.zone_verifier_pcrs.clone();
        ext
    }

    /// Starts recording `evm`'s storage actions, including its native precompiles'.
    pub fn record_storage_actions(&self, evm: &mut TempoEvm<'_>) {
        evm.ext_mut().actions.enable();
        // Enabling replaces the disabled recorder, so reconnect native precompiles to the new buffer.
        reth_evm_ethereum::EvmFactory::configure_evm(&self.evm_factory, evm);
    }

    /// Returns the moderato EVM config.
    pub fn moderato() -> Self {
        Self::new(Arc::new(TempoChainSpec::moderato()))
    }

    /// Returns the mainnet EVM config.
    pub fn mainnet() -> Self {
        Self::new(Arc::new(TempoChainSpec::mainnet()))
    }

    fn resolved_env(
        &self,
        tempo_spec: tempo_chainspec::hardfork::TempoHardfork,
        block: BlockEnv<TempoEvmTypes>,
        blob_params: Option<BlobParams>,
    ) -> TempoEvmEnv {
        let config = tempo_execution_config(tempo_spec, self.chain_spec.chain().id());
        let mut version = *config.version();
        version.tx_gas_limit_cap = tempo_spec.tx_gas_limit_cap().unwrap_or(u64::MAX);
        if let Some(blob_params) = blob_params {
            version.max_blobs_per_tx = blob_params.max_blobs_per_tx as usize;
        }
        TempoEvmEnv::new_with_version(tempo_spec, block, version)
    }

    fn build_evm<'a, DB>(
        &self,
        db: DB,
        env: TempoEvmEnv,
        ext: TempoEvmExt,
        precompiles: Box<dyn PrecompileProvider<TempoEvmTypes>>,
    ) -> TempoEvm<'a>
    where
        DB: DynDatabase + 'a,
    {
        #[cfg_attr(not(feature = "jit"), allow(unused_mut))]
        let mut evm = evm2::Evm::new_with_execution_config_and_ext(
            ExecutionConfig::for_spec_and_version(env.spec, env.version),
            env.spec,
            env.block,
            tempo_tx_registry(env.spec.into()),
            db,
            precompiles,
            ext,
        );
        #[cfg(feature = "jit")]
        self.evm_factory.configure_jit(&mut evm);
        evm
    }
}

impl BlockExecutorFactory for TempoEvmConfig {
    type EvmFactory = TempoEvmFactory;
    type EvmTypes = TempoEvmTypes;
    type Transaction = TempoTxEnvelope;
    type Receipt = TempoReceipt;
    type Evm<'a> = TempoEvm<'a>;
    type EvmEnv = TempoEvmEnv;
    type ExecutionCtx<'a> = TempoBlockExecutionCtx<'a>;
    type Executor<'a> = TempoBlockExecutor<'a>;

    fn create_executor<'a>(
        &'a self,
        evm: Self::Evm<'a>,
        ctx: Self::ExecutionCtx<'a>,
    ) -> Self::Executor<'a>
    where
        Self: 'a,
    {
        TempoBlockExecutor::new(evm, ctx, self.chain_spec())
    }

    fn evm_factory(&self) -> &Self::EvmFactory {
        &self.evm_factory
    }

    fn evm_with_env<'a, DB>(&self, db: DB, env: Self::EvmEnv) -> Self::Evm<'a>
    where
        DB: DynDatabase + 'a,
    {
        let ext = self.evm_ext();
        let precompiles = self.evm_factory.precompiles(&env, &ext);
        self.build_evm(db, env, ext, precompiles)
    }
}

impl ConfigureEvm for TempoEvmConfig {
    type Primitives = TempoPrimitives;
    type Error = TempoEvmError;
    type NextBlockEnvCtx = TempoNextBlockEnvAttributes;
    type BlockExecutorFactory = Self;
    type BlockAssembler = TempoBlockAssembler;

    fn block_executor_factory(&self) -> &Self::BlockExecutorFactory {
        self
    }

    fn block_assembler(&self) -> &Self::BlockAssembler {
        &self.block_assembler
    }

    #[cfg(feature = "jit")]
    fn with_jit_support_enabled(mut self, enabled: bool) -> Self {
        self.evm_factory.set_jit_support(enabled);
        self
    }

    fn evm_with_precompile_cache<'a, DB>(
        &self,
        db: DB,
        evm_env: EvmEnvFor<Self>,
        cache_map: PrecompileCacheMap<SpecFor<Self>>,
        metrics_enabled: bool,
    ) -> EvmFor<'a, Self>
    where
        DB: Database + 'a,
    {
        let ext = self.evm_ext();
        let precompiles =
            self.evm_factory
                .cached_precompiles(&evm_env, &ext, cache_map, metrics_enabled);
        self.build_evm(Db::new(db), evm_env, ext, precompiles)
    }

    #[cfg(feature = "jit")]
    fn jit_backend(&self) -> Option<&dyn reth_evm::JitBackend> {
        self.evm_factory
            .jit_backend()
            .is_some()
            .then_some(&self.evm_factory as _)
    }

    fn evm_env(&self, header: &TempoHeader) -> Result<EvmEnvFor<Self>, Self::Error> {
        let blob_params = self.chain_spec.blob_params_at_timestamp(header.timestamp());
        let tempo_spec = self.chain_spec.tempo_hardfork_at(header.timestamp());
        let block = TempoBlockEnv {
            number: U256::from(header.number()),
            beneficiary: header.beneficiary(),
            timestamp: U256::from(header.timestamp()),
            gas_limit: U256::from(header.gas_limit()),
            basefee: U256::from(header.base_fee_per_gas().unwrap_or_default()),
            difficulty: header.difficulty(),
            prevrandao: header
                .mix_hash()
                .map(|hash| U256::from_be_slice(hash.as_slice()))
                .unwrap_or_default(),
            blob_basefee: header
                .excess_blob_gas()
                .zip(blob_params)
                .map(|(excess, params)| U256::from(params.calc_blob_fee(excess)))
                .unwrap_or_default(),
            slot_num: U256::from(header.slot_number().unwrap_or_default()),
            ext: TempoBlockExt {
                timestamp_millis_part: header.timestamp_millis_part,
                epoch_length: self
                    .chain_spec
                    .info
                    .epoch_length()
                    .unwrap_or(NonZeroU64::MIN),
                proposer_public_key: header.consensus_context.map(|ctx| ctx.proposer),
            },
            _non_exhaustive: (),
        };
        Ok(self.resolved_env(tempo_spec, block, blob_params))
    }

    fn next_evm_env(
        &self,
        parent: &TempoHeader,
        attributes: &Self::NextBlockEnvCtx,
    ) -> Result<EvmEnvFor<Self>, Self::Error> {
        let blob_params = self
            .chain_spec
            .blob_params_at_timestamp(attributes.timestamp);
        let excess_blob_gas = parent
            .maybe_next_block_excess_blob_gas(blob_params)
            .or_else(|| blob_params.map(|_| 0));
        let tempo_spec = self.chain_spec.tempo_hardfork_at(attributes.timestamp);
        let block = TempoBlockEnv {
            number: U256::from(parent.number().saturating_add(1)),
            beneficiary: attributes.suggested_fee_recipient,
            timestamp: U256::from(attributes.timestamp),
            gas_limit: U256::from(attributes.gas_limit),
            basefee: U256::from(
                self.chain_spec
                    .next_block_base_fee(parent, attributes.timestamp)
                    .unwrap_or_default(),
            ),
            difficulty: U256::ZERO,
            prevrandao: U256::from_be_slice(attributes.prev_randao.as_slice()),
            blob_basefee: excess_blob_gas
                .zip(blob_params)
                .map(|(excess, params)| U256::from(params.calc_blob_fee(excess)))
                .unwrap_or_default(),
            slot_num: U256::from(attributes.slot_number.unwrap_or_default()),
            ext: TempoBlockExt {
                timestamp_millis_part: attributes.timestamp_millis_part,
                epoch_length: self
                    .chain_spec
                    .info
                    .epoch_length()
                    .unwrap_or(NonZeroU64::MIN),
                proposer_public_key: attributes.consensus_context.map(|ctx| ctx.proposer),
            },
            _non_exhaustive: (),
        };
        Ok(self.resolved_env(tempo_spec, block, blob_params))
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
                // no ommers in tempo
                ommers: &[],
                withdrawals: block
                    .body()
                    .withdrawals
                    .as_ref()
                    .map(|w| Cow::Borrowed(w.as_slice())),
                extra_data: block.extra_data().clone(),
                tx_count_hint: Some(block.body().transactions.len()),
                slot_number: block.slot_number(),
            },
            general_gas_limit: block.header().general_gas_limit,
            shared_gas_limit: block.header().shared_gas_limit,
            consensus_context: block.header().consensus_context,
        })
    }

    fn context_for_next_block(
        &self,
        parent: &SealedHeader<TempoHeader>,
        attributes: Self::NextBlockEnvCtx,
    ) -> Result<TempoBlockExecutionCtx<'_>, Self::Error> {
        Ok(TempoBlockExecutionCtx {
            inner: EthBlockExecutionCtx {
                parent_hash: parent.hash(),
                parent_beacon_block_root: attributes.parent_beacon_block_root,
                slot_number: attributes.slot_number,
                ommers: &[],
                withdrawals: attributes
                    .inner
                    .withdrawals
                    .map(|w| Cow::Owned(w.into_inner())),
                extra_data: attributes.inner.extra_data,
                tx_count_hint: None,
            },
            general_gas_limit: attributes.general_gas_limit,
            shared_gas_limit: attributes.shared_gas_limit,
            consensus_context: attributes.consensus_context,
        })
    }

    fn warms_tx_targets(&self) -> bool {
        true
    }

    /// Reports the sender, every call target, the access list and, for AA transactions whose
    /// sender pays an explicit fee token, the sender's balance slot of that token.
    fn tx_warm_targets(
        &self,
        tx: &TempoTxEnvelope,
        signer: Address,
        target: &mut dyn FnMut(Address, &[B256]),
    ) {
        target(signer, &[]);
        for (kind, _) in tx.calls() {
            if let TxKind::Call(to) = kind {
                target(to, &[]);
            }
        }
        if let Some(access_list) = tx.access_list() {
            for item in access_list.iter() {
                target(item.address, &item.storage_keys);
            }
        }
        // A fee payer signature means another account pays, which takes a signature recovery to
        // find, so only the sender-paid case is warmed. Fee tokens without a TIP-20 address are
        // rejected by validation, so they have no balance slot to warm.
        if let Some(aa) = tx.as_aa()
            && aa.tx().fee_payer_signature.is_none()
            && let Some(fee_token) = aa.tx().fee_token
            && let Ok(token) = TIP20Token::from_address(fee_token)
        {
            target(fee_token, &[token.balances[signer].slot().into()]);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_utils::test_chainspec;
    use alloy_consensus::{BlockHeader, SignableTransaction, TxLegacy};
    use alloy_eips::eip2930::{AccessList, AccessListItem};
    use alloy_primitives::{Address, B256, Bytes, Signature, TxKind};
    use alloy_rlp::{Encodable, bytes::BytesMut};
    use evm2::evm::{EmptyDB, precompile::NoPrecompiles};
    use reth_evm::{
        ConfigureEvm, NextBlockEnvAttributes, precompile_cache::CachedPrecompileProvider,
    };
    use tempo_chainspec::{hardfork::TempoHardfork, spec::DEV};
    use tempo_contracts::precompiles::PATH_USD_ADDRESS;
    use tempo_precompiles::TempoPrecompiles;
    use tempo_primitives::{
        BlockBody, SubBlockMetadata, TempoConsensusContext, TempoTxEnvelope,
        ed25519::PublicKey,
        subblock::SubBlockVersion,
        transaction::{Call, TempoTransaction, envelope::TEMPO_SYSTEM_TX_SIGNATURE},
    };

    #[test]
    fn test_evm_config_can_query_tempo_hardforks() {
        let evm_config = TempoEvmConfig::new(test_chainspec());
        let activation = evm_config
            .chain_spec()
            .tempo_fork_activation(TempoHardfork::Genesis);
        assert_eq!(activation, reth_chainspec::ForkCondition::Timestamp(0));
    }

    #[test]
    fn test_evm_env() {
        let evm_config = TempoEvmConfig::new(test_chainspec());

        let header = TempoHeader {
            inner: alloy_consensus::Header {
                number: 100,
                timestamp: 1000,
                gas_limit: 30_000_000,
                base_fee_per_gas: Some(1000),
                beneficiary: alloy_primitives::Address::repeat_byte(0x01),
                ..Default::default()
            },
            general_gas_limit: 10_000_000,
            timestamp_millis_part: 500,
            shared_gas_limit: 3_000_000,
            ..Default::default()
        };

        let result = evm_config.evm_env(&header);
        assert!(result.is_ok());

        let evm_env = result.unwrap();

        // Verify block env fields
        assert_eq!(evm_env.block.number, U256::from(header.number()));
        assert_eq!(evm_env.block.timestamp, U256::from(header.timestamp()));
        assert_eq!(evm_env.block.gas_limit, U256::from(header.gas_limit()));
        assert_eq!(evm_env.block.beneficiary, header.beneficiary());

        // Verify Tempo-specific field
        assert_eq!(evm_env.block.ext.timestamp_millis_part, 500);
        assert_eq!(evm_env.block.ext.proposer_public_key, None);

        let proposer = PublicKey::from_seed(0xab);
        let evm_env = evm_config
            .evm_env(&TempoHeader {
                consensus_context: Some(TempoConsensusContext {
                    epoch: 1,
                    view: 2,
                    parent_view: 1,
                    proposer,
                }),
                ..header
            })
            .unwrap();
        assert_eq!(evm_env.block.ext.proposer_public_key, Some(proposer));
    }

    /// Test that evm_env sets 30M gas limit cap for T1 hardfork as per [TIP-1000].
    ///
    /// [TIP-1000]: <https://docs.tempo.xyz/protocol/tips/tip-1000>
    #[test]
    fn test_evm_env_t1_gas_cap() {
        // DEV chainspec has T1 activated at timestamp 0
        let chainspec = DEV.clone();
        let evm_config = TempoEvmConfig::new(chainspec.clone());

        let header = TempoHeader {
            inner: alloy_consensus::Header {
                number: 100,
                timestamp: 1000, // After T1 activation
                gas_limit: 30_000_000,
                base_fee_per_gas: Some(1000),
                ..Default::default()
            },
            general_gas_limit: 10_000_000,
            timestamp_millis_part: 0,
            shared_gas_limit: 3_000_000,
            ..Default::default()
        };

        // Verify we're in T1
        assert!(chainspec.tempo_hardfork_at(header.timestamp()).is_t1());

        let evm_env = evm_config.evm_env(&header).unwrap();

        // Verify TIP-1000 gas limit cap is set
        assert_eq!(
            evm_env.version.tx_gas_limit_cap,
            tempo_chainspec::spec::TEMPO_T1_TX_GAS_LIMIT_CAP,
            "TIP-1000 requires 30M gas limit cap for T1 hardfork"
        );
    }

    #[test]
    fn test_next_evm_env() {
        let evm_config = TempoEvmConfig::new(test_chainspec());

        let parent = TempoHeader {
            inner: alloy_consensus::Header {
                number: 99,
                timestamp: 900,
                gas_limit: 30_000_000,
                base_fee_per_gas: Some(1000),
                ..Default::default()
            },
            general_gas_limit: 10_000_000,
            timestamp_millis_part: 0,
            shared_gas_limit: 3_000_000,
            ..Default::default()
        };

        let attributes = TempoNextBlockEnvAttributes {
            inner: NextBlockEnvAttributes {
                timestamp: 1000,
                suggested_fee_recipient: alloy_primitives::Address::repeat_byte(0x02),
                prev_randao: B256::repeat_byte(0x03),
                gas_limit: 30_000_000,
                parent_beacon_block_root: Some(B256::ZERO),
                withdrawals: None,
                extra_data: Default::default(),
                slot_number: None,
            },
            general_gas_limit: 10_000_000,
            shared_gas_limit: 3_000_000,
            timestamp_millis_part: 750,
            consensus_context: None,
        };

        let result = evm_config.next_evm_env(&parent, &attributes);
        assert!(result.is_ok());

        let evm_env = result.unwrap();

        // Verify block env uses attributes
        // parent + 1
        assert_eq!(evm_env.block.number, U256::from(100));
        assert_eq!(evm_env.block.timestamp, U256::from(1000));
        assert_eq!(evm_env.block.beneficiary, Address::repeat_byte(0x02));
        assert_eq!(evm_env.block.gas_limit, U256::from(30_000_000));

        // Verify Tempo-specific field
        assert_eq!(evm_env.block.ext.timestamp_millis_part, 750);
        assert_eq!(evm_env.block.ext.proposer_public_key, None);

        let proposer = PublicKey::from_seed(0xcd);
        let evm_env = evm_config
            .next_evm_env(
                &parent,
                &TempoNextBlockEnvAttributes {
                    consensus_context: Some(TempoConsensusContext {
                        epoch: 1,
                        view: 2,
                        parent_view: 1,
                        proposer,
                    }),
                    ..attributes
                },
            )
            .unwrap();
        assert_eq!(evm_env.block.ext.proposer_public_key, Some(proposer));
    }

    #[test]
    fn test_context_for_block() {
        let chainspec = test_chainspec();
        let evm_config = TempoEvmConfig::new(chainspec.clone());

        // Create subblock metadata
        let validator_key = B256::repeat_byte(0x01);
        let fee_recipient = alloy_primitives::Address::repeat_byte(0x02);
        let metadata = vec![SubBlockMetadata {
            version: SubBlockVersion::V1,
            validator: validator_key,
            fee_recipient,
            signature: Bytes::from_static(&[0; 64]),
        }];

        // Create system tx with metadata
        let block_number = 1u64;
        let mut input = BytesMut::new();
        metadata.encode(&mut input);
        input.extend_from_slice(&U256::from(block_number).to_be_bytes::<32>());

        let system_tx = TempoTxEnvelope::Legacy(
            TxLegacy {
                chain_id: Some(chainspec.chain_id()),
                nonce: 0,
                gas_price: 0,
                gas_limit: 0,
                to: TxKind::Call(Address::ZERO),
                value: U256::ZERO,
                input: input.freeze().into(),
            }
            .into_signed(TEMPO_SYSTEM_TX_SIGNATURE),
        );

        let header = TempoHeader {
            inner: alloy_consensus::Header {
                number: block_number,
                timestamp: 1000,
                gas_limit: 30_000_000,
                parent_beacon_block_root: Some(B256::ZERO),
                ..Default::default()
            },
            general_gas_limit: 10_000_000,
            timestamp_millis_part: 500,
            shared_gas_limit: 3_000_000,
            ..Default::default()
        };

        let body = BlockBody {
            transactions: vec![system_tx],
            ommers: vec![],
            withdrawals: None,
        };

        let block = Block { header, body };
        let sealed_block = SealedBlock::seal_slow(block);

        let result = evm_config.context_for_block(&sealed_block);
        assert!(result.is_ok());

        let context = result.unwrap();

        // Verify context fields
        assert_eq!(context.general_gas_limit, 10_000_000);
        assert_eq!(context.shared_gas_limit, 3_000_000);
    }

    #[test]
    fn test_context_for_block_t4_without_metadata() {
        let chainspec = DEV.clone();
        let evm_config = TempoEvmConfig::new(chainspec);

        let header = TempoHeader {
            inner: alloy_consensus::Header {
                number: 1,
                timestamp: 1000,
                gas_limit: 30_000_000,
                parent_beacon_block_root: Some(B256::ZERO),
                ..Default::default()
            },
            general_gas_limit: 10_000_000,
            timestamp_millis_part: 500,
            shared_gas_limit: 3_000_000,
            ..Default::default()
        };

        let body = BlockBody {
            transactions: vec![],
            ommers: vec![],
            withdrawals: None,
        };

        let block = Block { header, body };
        let sealed_block = SealedBlock::seal_slow(block);

        let context = evm_config.context_for_block(&sealed_block).unwrap();
        assert_eq!(context.general_gas_limit, 10_000_000);
    }

    #[test]
    fn test_context_for_next_block() {
        let evm_config = TempoEvmConfig::new(test_chainspec());

        let parent_header = TempoHeader {
            inner: alloy_consensus::Header {
                number: 99,
                timestamp: 900,
                gas_limit: 30_000_000,
                ..Default::default()
            },
            general_gas_limit: 10_000_000,
            timestamp_millis_part: 0,
            shared_gas_limit: 0,
            ..Default::default()
        };
        let parent = SealedHeader::seal_slow(parent_header);

        let attributes = TempoNextBlockEnvAttributes {
            inner: NextBlockEnvAttributes {
                timestamp: 1000,
                suggested_fee_recipient: alloy_primitives::Address::repeat_byte(0x03),
                prev_randao: B256::repeat_byte(0x04),
                gas_limit: 30_000_000,
                parent_beacon_block_root: Some(B256::repeat_byte(0x05)),
                withdrawals: None,
                extra_data: Default::default(),
                slot_number: None,
            },
            general_gas_limit: 12_000_000,
            shared_gas_limit: 4_000_000,
            timestamp_millis_part: 999,
            consensus_context: None,
        };

        let result = evm_config.context_for_next_block(&parent, attributes);
        assert!(result.is_ok());

        let context = result.unwrap();

        // Verify context fields from attributes
        assert_eq!(context.general_gas_limit, 12_000_000);
        assert_eq!(context.shared_gas_limit, 4_000_000);
        assert_eq!(context.inner.parent_hash, parent.hash());
        assert_eq!(
            context.inner.parent_beacon_block_root,
            Some(B256::repeat_byte(0x05))
        );
    }

    #[test]
    fn test_engine_evm_caches_only_ethereum_precompiles() {
        let evm_config = TempoEvmConfig::new(test_chainspec());
        let evm_env = evm_config.evm_env(&TempoHeader::default()).unwrap();

        let evm = evm_config.evm_with_precompile_cache(
            EmptyDB::default(),
            evm_env.clone(),
            PrecompileCacheMap::default(),
            false,
        );
        assert!(
            evm.precompiles_as::<TempoPrecompiles<
                TempoEvmTypes,
                CachedPrecompileProvider<TempoEvmTypes, TempoHardfork>,
            >>()
            .is_some()
        );

        let evm_config =
            evm_config.with_evm_factory(TempoEvmFactory::new_with_precompiles(|_, _| {
                Box::new(NoPrecompiles::default())
            }));
        let evm = evm_config.evm_with_precompile_cache(
            EmptyDB::default(),
            evm_env,
            PrecompileCacheMap::default(),
            false,
        );
        assert!(evm.precompiles_as::<NoPrecompiles>().is_some());
    }

    #[test]
    fn tx_warm_targets_reports_calls_access_list_and_fee_balance() {
        let sender = Address::repeat_byte(1);
        let to = Address::repeat_byte(2);
        let slot = B256::repeat_byte(4);
        let aa = |fee_token, fee_payer_signature| {
            TempoTxEnvelope::AA(
                TempoTransaction {
                    fee_token: Some(fee_token),
                    calls: vec![Call::new(to, Bytes::new())],
                    access_list: AccessList(vec![AccessListItem {
                        address: to,
                        storage_keys: vec![slot],
                    }]),
                    fee_payer_signature,
                    ..Default::default()
                }
                .into_signed(Signature::test_signature().into()),
            )
        };
        let targets = |tx: &TempoTxEnvelope| {
            let mut targets = Vec::new();
            TempoEvmConfig::moderato().tx_warm_targets(tx, sender, &mut |address, slots| {
                targets.push((address, slots.to_vec()))
            });
            targets
        };
        let fee_slot = TIP20Token::from_address_unchecked(PATH_USD_ADDRESS).balances[sender]
            .slot()
            .into();

        assert_eq!(
            targets(&aa(PATH_USD_ADDRESS, None)),
            [
                (sender, vec![]),
                (to, vec![]),
                (to, vec![slot]),
                (PATH_USD_ADDRESS, vec![fee_slot]),
            ]
        );
        // Another account pays the fee, so the sender's fee token balance is not read.
        assert_eq!(
            targets(&aa(PATH_USD_ADDRESS, Some(Signature::test_signature()))),
            [(sender, vec![]), (to, vec![]), (to, vec![slot])]
        );
        // Not a TIP-20 address, so there is no balance slot.
        assert_eq!(
            targets(&aa(Address::repeat_byte(3), None)),
            [(sender, vec![]), (to, vec![]), (to, vec![slot])]
        );
    }
}
