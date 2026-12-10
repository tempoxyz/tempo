//! Zone block executor.
//!
//! A simplified block executor for zone nodes that wraps [`EthBlockExecutor`] directly.
//! Unlike the Tempo L1 `TempoBlockExecutor`, this executor does **not** enforce subblock
//! ordering, shared-gas accounting, or the end-of-block subblock metadata system transaction.

use alloy_consensus::{Transaction as _, TxReceipt as _, transaction::TxHashRef as _};
use alloy_eip7928::{BlockAccessIndex, BlockAccessList};
use alloy_primitives::{Address, Bytes, TxKind};
use alloy_sol_types::{SolCall as _, SolEvent as _};
use evm2::{
    SpecId, TxResultWithState,
    block::ethereum::execution::map_transaction_error,
    bytecode::Bytecode,
    evm::{Bal, HISTORY_STORAGE_ADDRESS, PendingState, SystemTx},
};
use reth_chainspec::EthereumHardforks as _;
use reth_evm::{
    BlockExecutionError, BlockExecutionOutput, BlockExecutor, BlockTransactionResult,
    BlockValidationError, ExecutorTx, GasOutput, RecoveredTx,
    execute::{map_database_error, map_handler_error},
};
use reth_evm_ethereum::{EthBlockExecutor, EthTransactionResultWithState};
use reth_execution_types::StateUpdate;
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use tempo_contracts::{
    MULTICALL3_ADDRESS, PERMIT2_ADDRESS,
    zones::{IZoneInbox, IZoneOutbox, TempoAdvanced},
};
use tempo_evm::{
    TempoBlockExecutionCtx, TempoEvmTypes, TempoReceiptBuilder, deploy_precompile_at_boundary,
    execution_gas_used,
};
use tempo_primitives::{TempoReceipt, TempoTxEnvelope, TempoTxType};
use zone_chainspec::ZoneChainSpec;
use zone_precompiles::{ADVANCE_TEMPO_HEADERS_SELECTOR, ADVANCE_TEMPO_SELECTOR};
use zone_primitives::constants::{ZONE_IDENTITY_ADDRESS, ZONE_INBOX_ADDRESS, ZONE_OUTBOX_ADDRESS};

use crate::{
    ZoneEvm,
    database::{
        strip_bundle_commitment_overlays, strip_update_commitment_overlays, validate_pending_state,
    },
};

/// Predeploys whose code T15 removes from zones, since zone transfers would make them reachable.
///
/// Permit2's allowance and nonce getters are public, which would expose approvals, and anyone can
/// make Multicall3 call a TIP-20 token as itself.
const T15_REMOVED_PREDEPLOYS: [Address; 2] = [PERMIT2_ADDRESS, MULTICALL3_ADDRESS];

/// The current transaction-ordering phase of a zone block.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
enum ZoneBlockPhase {
    /// The block has not yet committed its required opening `advanceTempo` transaction.
    AwaitingAdvanceTempo,
    /// The block has committed `advanceTempo`; a TIP-1094 key initialization may still follow.
    AdvancedTempo,
    /// The block has committed `advanceTempo` and may execute ordinary transactions.
    Executing,
    /// The block authenticated Tempo headers and must contain no further transactions.
    CheckpointOnly,
    /// The block has finalized withdrawals and cannot accept any more transactions.
    WithdrawalsFinalized,
}

impl ZoneBlockPhase {
    fn validate_transaction(self, tx: &TempoTxEnvelope) -> Result<Self, BlockExecutionError> {
        if tx.has_sub_block_nonce_key_prefix() {
            return Err(BlockValidationError::msg(
                "subblock transactions are not supported in zone blocks",
            )
            .into());
        }

        let tx_kind = ZoneTransactionKind::classify(tx.is_system_tx(), || tx.calls());

        match (self, tx_kind) {
            (Self::AwaitingAdvanceTempo, ZoneTransactionKind::AdvanceTempo) => {
                Ok(Self::AdvancedTempo)
            }
            (Self::AwaitingAdvanceTempo, ZoneTransactionKind::AdvanceTempoHeaders) => {
                Ok(Self::CheckpointOnly)
            }
            (Self::AwaitingAdvanceTempo, _) => Err(BlockValidationError::msg(
                "advanceTempo must be the first transaction in a zone block",
            )
            .into()),
            (Self::AdvancedTempo | Self::Executing, ZoneTransactionKind::AdvanceTempo) => Err(
                BlockValidationError::msg("advanceTempo must only execute once per zone block")
                    .into(),
            ),
            (Self::AdvancedTempo | Self::Executing, ZoneTransactionKind::AdvanceTempoHeaders) => {
                Err(
                    BlockValidationError::msg("advanceTempoHeaders must only open a zone block")
                        .into(),
                )
            }
            (Self::AdvancedTempo, ZoneTransactionKind::InitializeVirtualAddressKey) => {
                Ok(Self::Executing)
            }
            (Self::Executing, ZoneTransactionKind::InitializeVirtualAddressKey) => {
                Err(BlockValidationError::msg(
                    "initializeVirtualAddressKey must directly follow advanceTempo and run at \
                     most once per zone block",
                )
                .into())
            }
            (Self::AdvancedTempo | Self::Executing, ZoneTransactionKind::Regular) => {
                Ok(Self::Executing)
            }
            (
                Self::AdvancedTempo | Self::Executing,
                ZoneTransactionKind::FinalizeWithdrawalBatch,
            ) => Ok(Self::WithdrawalsFinalized),
            (Self::AdvancedTempo | Self::Executing, ZoneTransactionKind::UnexpectedSystem) => {
                Err(BlockValidationError::msg(
                    "system transactions after advanceTempo must call \
                     ZoneOutbox.finalizeWithdrawalBatch",
                )
                .into())
            }
            (Self::WithdrawalsFinalized, _) => Err(BlockValidationError::msg(
                "finalizeWithdrawalBatch must be the last transaction in a zone block",
            )
            .into()),
            (Self::CheckpointOnly, _) => Err(BlockValidationError::msg(
                "advanceTempoHeaders must be the only transaction in a zone block",
            )
            .into()),
        }
    }

    /// Commit a successfully executed transition without allowing stale results to regress phase.
    fn advance_to(&mut self, next: Self) {
        *self = (*self).max(next);
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ZoneTransactionKind {
    AdvanceTempo,
    AdvanceTempoHeaders,
    Regular,
    /// TIP-1094 key initialization; the inbox only accepts it from T15.
    InitializeVirtualAddressKey,
    FinalizeWithdrawalBatch,
    UnexpectedSystem,
}

impl ZoneTransactionKind {
    fn classify<'a, I>(is_system_tx: bool, calls: impl Fn() -> I) -> Self
    where
        I: Iterator<Item = (TxKind, &'a Bytes)>,
    {
        if !is_system_tx {
            return Self::Regular;
        }

        if calls().any(|(kind, input)| {
            kind.to() == Some(&ZONE_INBOX_ADDRESS) && input.starts_with(&ADVANCE_TEMPO_SELECTOR)
        }) {
            return Self::AdvanceTempo;
        }

        if calls().any(|(kind, input)| {
            kind.to() == Some(&ZONE_INBOX_ADDRESS)
                && input.starts_with(&ADVANCE_TEMPO_HEADERS_SELECTOR)
        }) {
            return Self::AdvanceTempoHeaders;
        }

        // The prover rebuilds this transaction from its decoded arguments, so only the canonical
        // encoding is accepted; trailing or non-canonical bytes would make the block unprovable.
        if calls().any(|(kind, input)| {
            kind.to() == Some(&ZONE_INBOX_ADDRESS)
                && input.starts_with(&IZoneInbox::initializeVirtualAddressKeyCall::SELECTOR)
                && IZoneInbox::initializeVirtualAddressKeyCall::abi_decode(input)
                    .is_ok_and(|call| call.abi_encode() == input.as_ref())
        }) {
            return Self::InitializeVirtualAddressKey;
        }

        if calls().any(|(kind, input)| {
            kind.to() == Some(&ZONE_OUTBOX_ADDRESS)
                && input.starts_with(&IZoneOutbox::finalizeWithdrawalBatchCall::SELECTOR)
        }) {
            return Self::FinalizeWithdrawalBatch;
        }

        Self::UnexpectedSystem
    }
}

/// Zone transaction result with the block phase to apply if the result is committed.
#[derive(Debug)]
pub struct ZoneTxResult {
    inner: EthTransactionResultWithState<TempoEvmTypes, TempoTxType>,
    next_phase: ZoneBlockPhase,
}

impl BlockTransactionResult<TempoEvmTypes> for ZoneTxResult {
    fn result(&self) -> &TxResultWithState<TempoEvmTypes> {
        self.inner.result()
    }

    fn into_result(self) -> TxResultWithState<TempoEvmTypes> {
        self.inner.into_result()
    }
}

/// Block-level state of a [`ZoneBlockExecutor`] between transactions, from
/// [`ZoneBlockExecutor::executor_state`].
#[doc(hidden)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ZoneExecutorState {
    /// Phase the next transaction is admitted in.
    phase: ZoneBlockPhase,
    /// Inner executor's cumulative gas used.
    cumulative_gas_used: u64,
    /// Inner executor's blob gas used.
    blob_gas_used: u64,
}

/// Simplified block executor for zone nodes.
///
/// Enforces the successful block-opening `advanceTempo` system transaction and same-block
/// finalization of requested withdrawals and T13 processed deposits, then delegates ordinary
/// execution to [`EthBlockExecutor`] without Tempo subblock validation, gas-section tracking, or
/// end-of-block metadata requirements. With TIP-1016 enabled, only refund-adjusted execution
/// gas consumes block capacity and appears in the header; receipts retain total fee-paying gas.
pub struct ZoneBlockExecutor<'a> {
    inner: EthBlockExecutor<'a, TempoEvmTypes, TempoReceiptBuilder>,
    phase: ZoneBlockPhase,
    prague_active: bool,
    execution_gas_used: u64,
}

impl<'a> ZoneBlockExecutor<'a> {
    /// Create a zone block executor for `evm` and the current block context.
    pub fn new(
        evm: ZoneEvm<'a>,
        ctx: TempoBlockExecutionCtx<'a>,
        chain_spec: &'a ZoneChainSpec,
    ) -> Self {
        let prague_active =
            chain_spec.is_prague_active_at_timestamp(evm.block().timestamp.saturating_to::<u64>());
        Self {
            inner: EthBlockExecutor::new(
                evm,
                ctx.inner,
                chain_spec,
                TempoReceiptBuilder::default(),
            ),
            phase: ZoneBlockPhase::AwaitingAdvanceTempo,
            prague_active,
            execution_gas_used: 0,
        }
    }

    /// Block-level state after all prior transactions were committed.
    ///
    /// With [`Self::with_executor_state`] this executes one transaction from its exact prestate
    /// (as `tempo-corpus` does), not a whole block. The inner executor's separate regular/state
    /// block gas counters and the TIP-1016 execution gas counter are not restored. They
    /// only gate block-gas admission, which a canonical transaction passes either way.
    #[doc(hidden)]
    pub fn executor_state(&self) -> ZoneExecutorState {
        ZoneExecutorState {
            phase: self.phase,
            cumulative_gas_used: self.inner.inner.cumulative_gas_used,
            blob_gas_used: self.inner.inner.blob_gas_used,
        }
    }

    /// Restores [`Self::executor_state`] into a fresh executor over the matching prestate.
    ///
    /// Do not apply pre-execution changes again or finalize this executor.
    #[doc(hidden)]
    pub fn with_executor_state(&mut self, state: ZoneExecutorState) {
        self.phase = state.phase;
        self.inner.inner.cumulative_gas_used = state.cumulative_gas_used;
        self.inner.inner.blob_gas_used = state.blob_gas_used;
    }

    /// Validate TIP-1016 capacity against committed execution gas, including detached results.
    fn validate_execution_gas(&self, gas_used: u64) -> Result<u64, BlockExecutionError> {
        let block_gas_limit = self.inner.evm().block().gas_limit.to::<u64>();
        let available = block_gas_limit
            .checked_sub(self.execution_gas_used)
            .ok_or_else(|| {
                BlockValidationError::msg(
                    "committed execution gas exceeds the zone block gas limit",
                )
            })?;
        if gas_used > available {
            return Err(
                BlockValidationError::TransactionGasLimitMoreThanAvailableBlockGas {
                    transaction_gas_limit: gas_used,
                    block_available_gas: available,
                }
                .into(),
            );
        }
        self.execution_gas_used
            .checked_add(gas_used)
            .ok_or_else(|| BlockValidationError::msg("zone block execution gas overflow").into())
    }

    /// Clears the code of [`T15_REMOVED_PREDEPLOYS`], keeping their balance, nonce, and storage.
    ///
    /// Runs before every T15 block and changes nothing once the code is gone, which also covers
    /// zones whose genesis omits these contracts. Contract creation is disabled, so the code
    /// cannot return.
    fn remove_t15_predeploys(&mut self) -> Result<(), BlockExecutionError> {
        let mut state = PendingState::default();
        for address in T15_REMOVED_PREDEPLOYS {
            let original = self
                .inner
                .evm_mut()
                .state_mut()
                .account_info_untracked(&address)
                .map_err(map_database_error)?;
            if let Some(info) = original.as_ref().filter(|info| !info.is_empty_code_hash()) {
                let current = info.clone().with_code(Bytecode::default());
                state.insert_account(address, original, Some(current));
            }
        }
        if !state.is_empty() {
            self.inner.commit_pending_state(&state);
        }
        Ok(())
    }

    /// Gives the TIP-1094 zone address registry and ZoneIdentity their marker code at the T15
    /// boundary, so their accounts are never empty. Runs before every T15 block and changes
    /// nothing once the code is set.
    fn deploy_t15_precompiles(&mut self) -> Result<(), BlockExecutionError> {
        deploy_precompile_at_boundary(
            &mut self.inner,
            tempo_contracts::zones::ZONE_ADDRESS_REGISTRY_ADDRESS,
            &[],
        )?;
        deploy_precompile_at_boundary(&mut self.inner, ZONE_IDENTITY_ADDRESS, &[])
    }
}

impl<'a> BlockExecutor for ZoneBlockExecutor<'a> {
    type Transaction = TempoTxEnvelope;
    type Receipt = TempoReceipt;
    type Evm = ZoneEvm<'a>;
    type TransactionResultWithState = ZoneTxResult;
    type BlockAccessList = Bal;

    fn apply_pre_execution_changes(&mut self) -> Result<(), BlockExecutionError> {
        if self
            .inner
            .context()
            .withdrawals
            .as_ref()
            .is_some_and(|withdrawals| !withdrawals.is_empty())
        {
            return Err(BlockValidationError::msg("withdrawals are not permitted").into());
        }

        if self.inner.evm().config_spec_id().is_t13() {
            // TIP-1119: Zones explicitly select history storage and omit Ethereum system calls.
            if self.prague_active && !self.inner.evm().block().number.is_zero() {
                let parent_hash = self.inner.context().parent_hash;
                let result = self
                    .inner
                    .evm_mut()
                    .system_call(SystemTx::new(HISTORY_STORAGE_ADDRESS, parent_hash.0.into()))
                    .map_err(map_handler_error)?
                    .detach();
                self.inner.commit_pending_state(&result.pending_state);
            }
            if self.inner.evm().config_spec_id().is_t15() {
                self.remove_t15_predeploys()?;
                self.deploy_t15_precompiles()?;
            }
            Ok(())
        } else {
            self.inner.apply_pre_execution_changes()
        }
    }

    fn execute_transaction_without_commit(
        &mut self,
        tx: impl ExecutorTx<Self>,
    ) -> Result<Self::TransactionResultWithState, BlockExecutionError> {
        let (mut tx_env, recovered) = tx.into_parts();
        // Remove any prewarming-specific context that was added to the tx env.
        tx_env.inner_mut().set_expiring_nonce_idx(None);

        let next_phase = self.phase.validate_transaction(recovered.tx())?;

        let inner = if self.evm().version().feature(evm2::EvmFeatures::EIP8037) {
            // Reth also caps state gas. Use the zone's execution-only admission check instead.
            self.validate_transaction_gas_limit(recovered.tx().gas_limit())?;
            if self.evm().state().bal_builder().is_some() {
                let index = u64::try_from(self.inner.receipts().len())
                    .map_err(|_| BlockValidationError::msg("zone block access index overflow"))?
                    .checked_add(1)
                    .ok_or_else(|| BlockValidationError::msg("zone block access index overflow"))?;
                self.inner
                    .set_block_access_index(BlockAccessIndex::new(index));
            }
            let original = recovered.tx();
            let result = self
                .inner
                .evm_mut()
                .transact(&tx_env)
                .map_err(|error| map_transaction_error(error, *original.tx_hash()))?
                .detach();
            self.validate_execution_gas(execution_gas_used(&result.result))?;
            EthTransactionResultWithState::new(
                result,
                original.tx_type(),
                original.blob_gas_used().unwrap_or_default(),
            )
        } else {
            self.inner
                .execute_transaction_without_commit((tx_env, recovered))?
        };
        validate_pending_state(&inner.result().pending_state)
            .map_err(BlockExecutionError::other)?;

        Ok(ZoneTxResult { inner, next_phase })
    }

    fn commit_transaction(
        &mut self,
        output: Self::TransactionResultWithState,
    ) -> Result<GasOutput, BlockExecutionError> {
        let execution_gas = self
            .evm()
            .version()
            .feature(evm2::EvmFeatures::EIP8037)
            .then(|| execution_gas_used(&output.inner.result().result));
        let cumulative_execution_gas = execution_gas
            .map(|gas| self.validate_execution_gas(gas))
            .transpose()?;
        let gas_output = self.inner.commit_transaction(output.inner)?;
        self.phase.advance_to(output.next_phase);
        if let Some(cumulative) = cumulative_execution_gas {
            self.execution_gas_used = cumulative;
        }
        Ok(if let Some(execution_gas) = execution_gas {
            GasOutput::new_with_regular(
                gas_output.tx_gas_used(),
                execution_gas,
                gas_output.state_gas_used(),
            )
        } else {
            gas_output
        })
    }

    fn finish_with_block_access_list(
        mut self,
    ) -> Result<(BlockExecutionOutput<Self::Receipt>, Option<BlockAccessList>), BlockExecutionError>
    {
        if self.phase == ZoneBlockPhase::AwaitingAdvanceTempo {
            return Err(BlockValidationError::msg(
                "zone block is missing its advanceTempo system transaction",
            )
            .into());
        }

        let requested_withdrawal = self
            .inner
            .receipts()
            .iter()
            .flat_map(|receipt| receipt.logs())
            .any(|log| {
                log.address == ZONE_OUTBOX_ADDRESS
                    && log.topics().first()
                        == Some(&IZoneOutbox::WithdrawalRequested::SIGNATURE_HASH)
            });
        if requested_withdrawal && self.phase != ZoneBlockPhase::WithdrawalsFinalized {
            return Err(BlockValidationError::msg(
                "zone block with withdrawal requests is missing its finalizeWithdrawalBatch \
                 system transaction",
            )
            .into());
        }

        let processed_deposit = self.inner.evm().config_spec_id().is_t13()
            && self
                .inner
                .receipts()
                .iter()
                .flat_map(|receipt| receipt.logs())
                .filter(|log| {
                    log.address == ZONE_INBOX_ADDRESS
                        && log.topics().first() == Some(&TempoAdvanced::SIGNATURE_HASH)
                })
                .any(|log| {
                    TempoAdvanced::decode_log(log)
                        .is_ok_and(|event| !event.depositsProcessed.is_zero())
                });
        if processed_deposit && self.phase != ZoneBlockPhase::WithdrawalsFinalized {
            return Err(BlockValidationError::msg(
                "zone block with processed deposits is missing its finalizeWithdrawalBatch \
                 system transaction",
            )
            .into());
        }

        let use_execution_gas = self.evm().version().feature(evm2::EvmFeatures::EIP8037);
        if self.inner.evm().config_spec_id().is_t13() {
            // TIP-1119: omit Ethereum requests and post-execution system calls. Both are gated on
            // Prague, so finish under Shanghai rules. Zones reject withdrawals and pay no block
            // rewards, so no balance increments remain.
            self.inner.set_spec_id(SpecId::SHANGHAI);
        }

        let (mut output, block_access_list) = self.inner.finish_with_block_access_list()?;
        if use_execution_gas {
            output.result.gas_used = self.execution_gas_used;
        }
        strip_bundle_commitment_overlays(&mut output.state);
        Ok((output, block_access_list))
    }

    fn evm_mut(&mut self) -> &mut Self::Evm {
        self.inner.evm_mut()
    }

    fn evm(&self) -> &Self::Evm {
        self.inner.evm()
    }

    fn receipts(&self) -> &[Self::Receipt] {
        self.inner.receipts()
    }

    fn set_state_hook(&mut self, mut hook: impl FnMut(StateUpdate) + Send + 'static) -> bool {
        self.inner.set_state_hook(move |mut update| {
            strip_update_commitment_overlays(&mut update);
            hook(update);
        })
    }

    fn into_state(self) -> reth_evm::BundleState {
        let mut state = self.inner.into_state();
        strip_bundle_commitment_overlays(&mut state);
        state
    }

    fn validate_transaction_gas_limit(
        &mut self,
        transaction_gas_limit: u64,
    ) -> Result<(), BlockExecutionError> {
        if self.evm().version().feature(evm2::EvmFeatures::EIP8037) {
            let execution_limit = transaction_gas_limit.min(self.evm().version().tx_gas_limit_cap);
            self.validate_execution_gas(execution_limit).map(|_| ())
        } else {
            self.inner
                .validate_transaction_gas_limit(transaction_gas_limit)
        }
    }

    fn convert_block_access_list(
        block_access_list: &BlockAccessList,
    ) -> Result<Self::BlockAccessList, BlockExecutionError> {
        Bal::try_from(block_access_list.as_slice()).map_err(BlockExecutionError::other)
    }

    fn set_block_access_list(&mut self, block_access_list: Arc<Self::BlockAccessList>) {
        self.inner.set_block_access_list(block_access_list);
    }

    fn set_block_access_index(&mut self, index: BlockAccessIndex) {
        self.inner.set_block_access_index(index);
    }

    fn enable_block_access_list_builder(&mut self) {
        self.inner.enable_block_access_list_builder();
    }

    fn take_block_access_list(&mut self) -> Option<BlockAccessList> {
        self.inner.take_block_access_list()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use alloy_consensus::{Header, Sealable as _, SignableTransaction, TxLegacy};
    use alloy_eips::{
        eip2935::{HISTORY_STORAGE_ADDRESS, HISTORY_STORAGE_CODE},
        eip4788::BEACON_ROOTS_ADDRESS,
        eip7002::WITHDRAWAL_REQUEST_PREDEPLOY_ADDRESS,
        eip7251::CONSOLIDATION_REQUEST_PREDEPLOY_ADDRESS,
    };
    use alloy_primitives::{Address, B256, Bytes, Log, Signature, U256};
    use alloy_sol_types::{SolCall, SolEvent};
    use evm2::{
        EvmFeatures, TxResult,
        bytecode::Bytecode,
        evm::{
            AccountInfo, BUILDER_DEPOSIT_REQUEST_ADDRESS, BUILDER_EXIT_REQUEST_ADDRESS,
            DynDatabase as _, InMemoryDB,
        },
        registry::HandlerError,
    };
    use reth_chainspec::EthChainSpec as _;
    use reth_evm::{
        BlockExecutor, BlockExecutorFactory, CommitChanges, InternalBlockExecutionError,
    };
    use reth_evm_ethereum::EthBlockExecutionCtx;
    use reth_primitives_traits::Recovered;
    use tempo_chainspec::{hardfork::TempoHardfork, spec::DEV};
    use tempo_contracts::{
        precompiles::{ITIP403Registry, TIP403_REGISTRY_ADDRESS},
        zones::{
            ChaumPedersenProof, DecryptionData, IZoneInbox, IZoneOutbox, LegacyTempoAdvanced,
            TempoAdvanced,
        },
    };
    use tempo_evm::{TempoBlockExecutionCtx, TempoEvmEnv, TempoTxEnv};
    use tempo_precompiles::{
        DEFAULT_FEE_TOKEN, TIP_FEE_MANAGER_ADDRESS,
        storage::{ContractStorage, Handler, StorageCtx, hashmap::HashMapStorageProvider},
        test_util::TIP20Setup,
        tip_fee_manager::{TipFeeManager, amm::PoolKey},
    };
    use tempo_primitives::{
        TempoHeader, TempoReceipt, TempoTxEnvelope, TempoTxType,
        subblock::TEMPO_SUBBLOCK_NONCE_KEY_PREFIX,
        transaction::{
            Call, TempoSignature, TempoTransaction,
            envelope::{TEMPO_SYSTEM_TX_SENDER, TEMPO_SYSTEM_TX_SIGNATURE},
        },
    };
    use test_case::test_case;
    use zone_chainspec::ZoneChainSpec;
    use zone_precompiles::{
        tempo_state::{TEMPO_BLOCK_NUMBER_SLOT, slots::TEMPO_BLOCK_HASH},
        test_utils::MockL1Reader,
    };
    use zone_primitives::constants::{TEMPO_STATE_ADDRESS, zone_chain_id};

    use alloy_signer::SignerSync;
    use alloy_signer_local::PrivateKeySigner;
    use tempo_primitives::transaction::{
        ConfigurableAccountConfig, ConfigurableAccountOwner, ConfigurableAccountSignature,
        PrimitiveSignature, configurable_account_digest,
    };

    use crate::{ZoneDbError, ZoneEvmConfig, zone_evm::tests::fee_free_env};

    fn gas_executor(
        config: &ZoneEvmConfig<MockL1Reader>,
        db: InMemoryDB,
        enabled: bool,
        gas_limit: u64,
    ) -> ZoneBlockExecutor<'_> {
        let mut env = fee_free_env(TempoHardfork::T17);
        env.version.features.set(EvmFeatures::EIP8037, enabled);
        env.block.gas_limit = U256::from(gas_limit);
        let mut executor = ZoneBlockExecutor::new(
            config.evm_with_env(db, env),
            TempoBlockExecutionCtx {
                inner: EthBlockExecutionCtx {
                    parent_hash: B256::ZERO,
                    parent_beacon_block_root: None,
                    ommers: &[],
                    withdrawals: None,
                    extra_data: Bytes::new(),
                    tx_count_hint: None,
                    slot_number: None,
                },
                general_gas_limit: gas_limit,
                shared_gas_limit: 0,
                consensus_context: None,
            },
            config.chain_spec(),
        );
        executor.phase = ZoneBlockPhase::Executing;
        executor
    }

    fn gas_tx(
        nonce: u64,
        to: Address,
        chain_id: u64,
        gas_limit: u64,
    ) -> Recovered<TempoTxEnvelope> {
        Recovered::new_unchecked(
            TempoTxEnvelope::Legacy(
                TxLegacy {
                    chain_id: Some(chain_id),
                    nonce,
                    to: to.into(),
                    gas_limit,
                    ..Default::default()
                }
                .into_signed(Signature::test_signature()),
            ),
            Address::repeat_byte(0x77),
        )
    }

    #[test]
    fn tip1016_state_gas_does_not_consume_zone_block_capacity() {
        let config = crate::zone_evm::tests::config(MockL1Reader::default());
        let mut db = crate::zone_evm::tests::sender_db(Address::repeat_byte(0x77));
        let code = (0..160u8)
            .flat_map(|slot| [0x60, 1, 0x60, slot, 0x55])
            .collect::<Vec<_>>();
        for address in [
            Address::repeat_byte(0x31),
            Address::repeat_byte(0x32),
            Address::repeat_byte(0x33),
        ] {
            db.insert_account_info(
                &address,
                AccountInfo::default().with_code(Bytecode::new_legacy(code.clone().into())),
            );
        }
        let mut executor = gas_executor(&config, db, true, 30_000_000);
        executor.enable_block_access_list_builder();
        assert!(executor.validate_transaction_gas_limit(70_000_000).is_ok());
        let mut paid = 0;
        let mut execution = 0;
        for nonce in 1..=3u8 {
            let tx = gas_tx(
                u64::from(nonce),
                Address::repeat_byte(0x30 + nonce),
                executor.evm().version().chain_id,
                70_000_000,
            );
            if nonce == 1 {
                // This was the zone execution path before the TIP-1016 admission override.
                let error = executor
                    .inner
                    .execute_transaction_without_commit(tx.clone())
                    .unwrap_err();
                assert!(matches!(
                    error,
                    BlockExecutionError::Validation(
                        BlockValidationError::TransactionGasLimitMoreThanAvailableBlockGas {
                            transaction_gas_limit: 70_000_000,
                            block_available_gas: 30_000_000,
                        }
                    )
                ));
            }
            let gas = if nonce == 2 {
                assert_eq!(
                    executor
                        .execute_transaction_with_commit_condition(tx.clone(), |result, _| {
                            assert!(result.status);
                            CommitChanges::No
                        })
                        .unwrap(),
                    None
                );
                assert_eq!(executor.execution_gas_used, execution);
                assert_eq!(executor.receipts().len(), 1);
                executor
                    .execute_transaction_with_commit_condition(tx, |result, _| {
                        assert!(result.status);
                        CommitChanges::Yes
                    })
                    .unwrap()
                    .unwrap()
            } else {
                let result = executor.execute_transaction_without_commit(tx).unwrap();
                assert!(result.result().result.status);
                executor.commit_transaction(result).unwrap()
            };
            assert!(gas.state_gas_used() > 30_000_000);
            assert_eq!(
                gas.regular_gas_used(),
                gas.tx_gas_used() - gas.state_gas_used()
            );
            paid += gas.tx_gas_used();
            execution += gas.regular_gas_used();
            assert_eq!(
                executor.receipts().last().unwrap().cumulative_gas_used,
                paid
            );
        }
        assert!(paid > 90_000_000);
        let (output, bal) = executor.finish_with_block_access_list().unwrap();
        assert_eq!(output.result.gas_used, execution);
        assert!(output.result.gas_used < 30_000_000);
        assert_eq!(
            output.result.receipts.last().unwrap().cumulative_gas_used,
            paid
        );
        let bal = bal.unwrap();
        for index in 1..=3u8 {
            let account = bal
                .iter()
                .find(|account| account.address == Address::repeat_byte(0x30 + index))
                .unwrap();
            assert_eq!(account.storage_changes.len(), 160);
            for slot in &account.storage_changes {
                assert_eq!(slot.changes.len(), 1);
                assert_eq!(
                    slot.changes[0].block_access_index,
                    BlockAccessIndex::new(u64::from(index))
                );
                assert_eq!(slot.changes[0].new_value, U256::ONE);
            }
        }
    }

    #[test_case(0)]
    #[test_case(1)]
    fn tip1016_detached_commit_revalidates_execution_capacity(excess: u64) {
        let config = crate::zone_evm::tests::config(MockL1Reader::default());
        let db = crate::zone_evm::tests::sender_db(Address::repeat_byte(0x77));
        let mut executor = gas_executor(&config, db, true, 30_000_000);
        let tx = gas_tx(
            1,
            Address::repeat_byte(0x33),
            executor.evm().version().chain_id,
            70_000_000,
        );
        let result = executor.execute_transaction_without_commit(tx).unwrap();
        let gas_used = execution_gas_used(&result.result().result);
        executor.execution_gas_used = 30_000_000 - gas_used + excess;
        let committed = executor.commit_transaction(result);
        if excess == 0 {
            assert_eq!(committed.unwrap().regular_gas_used(), gas_used);
            assert_eq!(executor.execution_gas_used, 30_000_000);
            assert_eq!(executor.receipts().len(), 1);
        } else {
            assert!(
                matches!(committed.unwrap_err(), BlockExecutionError::Validation(
                BlockValidationError::TransactionGasLimitMoreThanAvailableBlockGas {
                    transaction_gas_limit, block_available_gas,
                }
            ) if transaction_gas_limit == gas_used && block_available_gas == gas_used - 1)
            );
            assert_eq!(executor.receipts().len(), 0);
        }
    }

    #[test]
    fn tip1016_transaction_gas_limit_rejects_over_capacity_before_conditional_callback() {
        let config = crate::zone_evm::tests::config(MockL1Reader::default());
        let db = crate::zone_evm::tests::sender_db(Address::repeat_byte(0x77));
        let mut executor = gas_executor(&config, db, true, 30_000_000);
        executor.execution_gas_used = 20_000_000;
        let cap = executor.evm().version().tx_gas_limit_cap;
        let tx = gas_tx(
            1,
            Address::repeat_byte(0x33),
            executor.evm().version().chain_id,
            70_000_000,
        );
        let error = executor
            .execute_transaction_with_commit_condition(tx, |_, _| {
                panic!("over-capacity transaction must not reach the callback")
            })
            .unwrap_err();
        assert!(matches!(error, BlockExecutionError::Validation(
            BlockValidationError::TransactionGasLimitMoreThanAvailableBlockGas {
                transaction_gas_limit, block_available_gas: 10_000_000,
            }
        ) if transaction_gas_limit == cap));
        assert_eq!(executor.execution_gas_used, 20_000_000);
        assert!(executor.receipts().is_empty());
    }

    #[test]
    fn tip1016_invalid_nonce_preserves_transaction_classification() {
        let config = crate::zone_evm::tests::config(MockL1Reader::default());
        let db = crate::zone_evm::tests::sender_db(Address::repeat_byte(0x77));
        let mut executor = gas_executor(&config, db, true, 30_000_000);
        let tx = gas_tx(
            0,
            Address::repeat_byte(0x33),
            executor.evm().version().chain_id,
            70_000_000,
        );
        let hash = *tx.tx().tx_hash();
        let error = executor.execute_transaction_without_commit(tx).unwrap_err();
        let BlockExecutionError::Validation(BlockValidationError::InvalidTx {
            hash: actual_hash,
            error,
        }) = error
        else {
            panic!("expected invalid transaction, got {error:?}");
        };
        assert_eq!(actual_hash, hash);
        assert!(error.is_nonce_too_low());
    }

    #[test_case(true, 53_000, 53_000)]
    #[test_case(true, 21_000, 50_000)]
    #[test_case(false, 53_000, 295_000)]
    fn tip1016_commit_uses_refund_aware_execution_gas(
        enabled: bool,
        floor_gas: u64,
        expected: u64,
    ) {
        let config = crate::zone_evm::tests::config(MockL1Reader::default());
        let mut executor = gas_executor(&config, InMemoryDB::default(), enabled, 30_000_000);
        let gas = executor
            .commit_transaction(ZoneTxResult {
                inner: EthTransactionResultWithState::new(
                    TxResultWithState {
                        result: TxResult::<TempoEvmTypes> {
                            status: true,
                            total_gas_spent: 300_000,
                            state_gas_spent: 245_000,
                            refunded: 5_000,
                            floor_gas,
                            ..Default::default()
                        },
                        ..Default::default()
                    },
                    TempoTxType::Legacy,
                    0,
                ),
                next_phase: ZoneBlockPhase::Executing,
            })
            .unwrap();
        assert_eq!(gas.tx_gas_used(), 295_000);
        if enabled {
            assert_eq!(gas.regular_gas_used(), expected);
        }
        let output = executor.finish().unwrap();
        assert_eq!(output.result.gas_used, expected);
        assert_eq!(output.result.receipts[0].cumulative_gas_used, 295_000);
    }

    #[test]
    fn tip1016_disabled_preserves_admission_and_header_gas() {
        let config = crate::zone_evm::tests::config(MockL1Reader::default());
        let db = crate::zone_evm::tests::sender_db(Address::repeat_byte(0x77));
        let mut executor = gas_executor(&config, db, false, 1_000_000);
        let tx = gas_tx(
            1,
            Address::repeat_byte(0x33),
            executor.evm().version().chain_id,
            1_000_001,
        );
        let error = executor.execute_transaction_without_commit(tx).unwrap_err();
        assert!(matches!(
            error,
            BlockExecutionError::Validation(
                BlockValidationError::TransactionGasLimitMoreThanAvailableBlockGas {
                    transaction_gas_limit: 1_000_001,
                    block_available_gas: 1_000_000,
                }
            )
        ));
        let tx = gas_tx(
            1,
            Address::repeat_byte(0x33),
            executor.evm().version().chain_id,
            1_000_000,
        );
        let gas = executor.execute_transaction(tx).unwrap();
        let output = executor.finish().unwrap();
        assert_eq!(output.result.gas_used, gas.tx_gas_used());
        assert_eq!(
            output.result.receipts[0].cumulative_gas_used,
            gas.tx_gas_used()
        );
    }

    fn system_tx(to: Address, input: Bytes) -> TempoTxEnvelope {
        TempoTxEnvelope::Legacy(
            TxLegacy {
                to: to.into(),
                input,
                ..Default::default()
            }
            .into_signed(TEMPO_SYSTEM_TX_SIGNATURE),
        )
    }

    fn advance_tempo_tx() -> TempoTxEnvelope {
        system_tx(ZONE_INBOX_ADDRESS, ADVANCE_TEMPO_SELECTOR.into())
    }

    fn finalize_withdrawal_batch_tx() -> TempoTxEnvelope {
        system_tx(
            ZONE_OUTBOX_ADDRESS,
            IZoneOutbox::finalizeWithdrawalBatchCall {
                count: U256::ZERO,
                blockNumber: 1,
                encryptedSenders: vec![],
            }
            .abi_encode()
            .into(),
        )
    }

    fn withdrawal_requested_receipt(address: Address) -> TempoReceipt {
        let event = IZoneOutbox::WithdrawalRequested {
            withdrawalIndex: 0,
            sender: Address::repeat_byte(0x11),
            token: Address::repeat_byte(0x22),
            to: Address::repeat_byte(0x33),
            amount: 1,
            fee: 0,
            memo: B256::ZERO,
            gasLimit: 0,
            fallbackNonce: 1,
            data: Bytes::new(),
            revealTo: Bytes::new(),
        };
        TempoReceipt {
            tx_type: TempoTxType::Legacy,
            success: true,
            cumulative_gas_used: 0,
            logs: vec![Log {
                address,
                data: event.encode_log_data(),
            }],
        }
    }

    fn ordinary_tx(to: Address, input: Bytes) -> TempoTxEnvelope {
        TempoTxEnvelope::Legacy(
            TxLegacy {
                to: to.into(),
                input,
                ..Default::default()
            }
            .into_signed(Signature::test_signature()),
        )
    }

    fn subblock_tx() -> TempoTxEnvelope {
        let mut nonce_key = [0u8; 32];
        nonce_key[0] = TEMPO_SUBBLOCK_NONCE_KEY_PREFIX;

        TempoTxEnvelope::AA(
            TempoTransaction {
                calls: vec![Call {
                    to: Address::ZERO.into(),
                    value: U256::ZERO,
                    input: Bytes::new(),
                }],
                nonce_key: U256::from_be_bytes(nonce_key),
                ..Default::default()
            }
            .into_signed(TempoSignature::from(Signature::test_signature())),
        )
    }

    #[test]
    fn discarded_advance_tempo_does_not_change_committed_ordering_state() {
        let advance_tempo = advance_tempo_tx();
        let mut phase = ZoneBlockPhase::AwaitingAdvanceTempo;

        let next_phase = phase.validate_transaction(&advance_tempo).unwrap();
        assert_eq!(phase, ZoneBlockPhase::AwaitingAdvanceTempo);
        assert_eq!(next_phase, ZoneBlockPhase::AdvancedTempo);

        // Only committing the result records the opening transaction.
        phase.advance_to(next_phase);
        assert_eq!(phase, ZoneBlockPhase::AdvancedTempo);
    }

    #[test]
    fn virtual_address_key_initialization_must_follow_advance_tempo_once() {
        let init = system_tx(
            ZONE_INBOX_ADDRESS,
            IZoneInbox::initializeVirtualAddressKeyCall {
                version: 1,
                key: Default::default(),
            }
            .abi_encode()
            .into(),
        );
        let ordinary = ordinary_tx(Address::repeat_byte(0x11), Bytes::new());

        let mut phase = ZoneBlockPhase::AwaitingAdvanceTempo;
        assert!(phase.validate_transaction(&init).is_err());
        phase.advance_to(phase.validate_transaction(&advance_tempo_tx()).unwrap());
        let next = phase.validate_transaction(&init).unwrap();
        assert_eq!(next, ZoneBlockPhase::Executing);
        phase.advance_to(next);
        assert!(phase.validate_transaction(&init).is_err());

        // A user transaction closes the window.
        let mut phase = ZoneBlockPhase::AdvancedTempo;
        phase.advance_to(phase.validate_transaction(&ordinary).unwrap());
        assert!(phase.validate_transaction(&init).is_err());

        // A checkpoint-only block takes no key initialization.
        assert!(
            ZoneBlockPhase::CheckpointOnly
                .validate_transaction(&init)
                .is_err()
        );
    }

    #[test]
    fn advance_tempo_ordering_errors_are_reported() {
        let advance_tempo = advance_tempo_tx();
        let ordinary = system_tx(Address::ZERO, Bytes::new());

        let missing_first = ZoneBlockPhase::AwaitingAdvanceTempo
            .validate_transaction(&ordinary)
            .unwrap_err();
        assert_eq!(
            missing_first.to_string(),
            "advanceTempo must be the first transaction in a zone block"
        );

        let duplicate = ZoneBlockPhase::Executing
            .validate_transaction(&advance_tempo)
            .unwrap_err();
        assert_eq!(
            duplicate.to_string(),
            "advanceTempo must only execute once per zone block"
        );
    }

    #[test]
    fn only_withdrawal_finalization_system_transactions_are_allowed_after_advance_tempo() {
        let finalize = finalize_withdrawal_batch_tx();
        assert_eq!(
            ZoneBlockPhase::Executing
                .validate_transaction(&finalize)
                .unwrap(),
            ZoneBlockPhase::WithdrawalsFinalized
        );

        let setter = system_tx(
            ZONE_OUTBOX_ADDRESS,
            IZoneOutbox::setMaxWithdrawalsPerBlockCall {
                _maxWithdrawalsPerBlock: 1,
            }
            .abi_encode()
            .into(),
        );
        let error = ZoneBlockPhase::Executing
            .validate_transaction(&setter)
            .unwrap_err();
        assert_eq!(
            error.to_string(),
            "system transactions after advanceTempo must call \
             ZoneOutbox.finalizeWithdrawalBatch"
        );

        let malformed_finalize = system_tx(
            ZONE_OUTBOX_ADDRESS,
            IZoneOutbox::finalizeWithdrawalBatchCall::SELECTOR.into(),
        );
        assert_eq!(
            ZoneBlockPhase::Executing
                .validate_transaction(&malformed_finalize)
                .unwrap(),
            ZoneBlockPhase::WithdrawalsFinalized
        );

        let mut trailing_calldata = IZoneOutbox::finalizeWithdrawalBatchCall {
            count: U256::ZERO,
            blockNumber: 1,
            encryptedSenders: vec![],
        }
        .abi_encode();
        trailing_calldata.extend_from_slice(&[0; 32]);
        let trailing_finalize = system_tx(ZONE_OUTBOX_ADDRESS, trailing_calldata.into());
        assert_eq!(
            ZoneBlockPhase::Executing
                .validate_transaction(&trailing_finalize)
                .unwrap(),
            ZoneBlockPhase::WithdrawalsFinalized
        );
    }

    #[test]
    fn malformed_t11_finalization_does_not_advance_block_phase() {
        let mut zone_genesis = DEV.genesis().clone();
        zone_genesis.config.chain_id = zone_chain_id(DEV.chain_id(), 2).unwrap();
        let chain_spec = std::sync::Arc::new(ZoneChainSpec::from_genesis(zone_genesis).unwrap());
        let config = ZoneEvmConfig::new(chain_spec.clone(), MockL1Reader::default(), Address::ZERO);
        let env = TempoEvmEnv {
            spec: TempoHardfork::T11,
            ..Default::default()
        };
        let evm = config.evm_with_env(InMemoryDB::default(), env);
        let ctx = TempoBlockExecutionCtx {
            inner: EthBlockExecutionCtx {
                parent_hash: B256::ZERO,
                parent_beacon_block_root: None,
                ommers: &[],
                withdrawals: None,
                extra_data: Bytes::new(),
                tx_count_hint: Some(1),
                slot_number: None,
            },
            general_gas_limit: 0,
            shared_gas_limit: 0,
            consensus_context: None,
        };
        let mut executor = ZoneBlockExecutor::new(evm, ctx, &chain_spec);
        executor.phase = ZoneBlockPhase::Executing;

        let tx = Recovered::new_unchecked(
            system_tx(
                ZONE_OUTBOX_ADDRESS,
                IZoneOutbox::finalizeWithdrawalBatchCall::SELECTOR.into(),
            ),
            TEMPO_SYSTEM_TX_SENDER,
        );
        let error = executor.execute_transaction_without_commit(tx).unwrap_err();

        assert!(
            error
                .to_string()
                .contains("system transaction execution failed"),
            "unexpected error: {error}"
        );
        assert_eq!(executor.phase, ZoneBlockPhase::Executing);
    }

    #[test]
    fn ordinary_transactions_are_allowed_after_advance_tempo() {
        let ordinary = ordinary_tx(Address::ZERO, Bytes::new());
        assert_eq!(
            ZoneBlockPhase::Executing
                .validate_transaction(&ordinary)
                .unwrap(),
            ZoneBlockPhase::Executing
        );
    }

    #[test]
    fn withdrawal_requests_require_same_block_finalization() {
        let mut zone_genesis = DEV.genesis().clone();
        zone_genesis.config.chain_id = zone_chain_id(DEV.chain_id(), 2).unwrap();
        let chain_spec = std::sync::Arc::new(ZoneChainSpec::from_genesis(zone_genesis).unwrap());
        let config = ZoneEvmConfig::new(chain_spec.clone(), MockL1Reader::default(), Address::ZERO);
        let evm = config.evm_with_env(InMemoryDB::default(), TempoEvmEnv::default());
        let ctx = TempoBlockExecutionCtx {
            inner: EthBlockExecutionCtx {
                parent_hash: B256::ZERO,
                parent_beacon_block_root: None,
                ommers: &[],
                withdrawals: None,
                extra_data: Bytes::new(),
                tx_count_hint: Some(1),
                slot_number: None,
            },
            general_gas_limit: 0,
            shared_gas_limit: 0,
            consensus_context: None,
        };
        let mut executor = ZoneBlockExecutor::new(evm, ctx, &chain_spec);
        executor.phase = ZoneBlockPhase::Executing;
        executor
            .inner
            .inner
            .receipts
            .push(withdrawal_requested_receipt(ZONE_OUTBOX_ADDRESS));

        let error = match executor.finish() {
            Ok(_) => panic!("withdrawal request block without finalization was accepted"),
            Err(error) => error,
        };
        assert_eq!(
            error.to_string(),
            "zone block with withdrawal requests is missing its finalizeWithdrawalBatch system \
             transaction"
        );
    }

    #[test]
    fn processed_deposits_require_same_block_finalization() {
        use ZoneBlockPhase::{Executing, WithdrawalsFinalized};

        for (address, deposits, phase, legacy, spec, must_reject) in [
            (
                ZONE_INBOX_ADDRESS,
                1,
                Executing,
                false,
                TempoHardfork::T12,
                false,
            ),
            (
                ZONE_INBOX_ADDRESS,
                1,
                Executing,
                true,
                TempoHardfork::T12,
                false,
            ),
            (
                ZONE_INBOX_ADDRESS,
                1,
                Executing,
                false,
                TempoHardfork::T13,
                true,
            ),
            (
                ZONE_INBOX_ADDRESS,
                0,
                Executing,
                false,
                TempoHardfork::T13,
                false,
            ),
            (
                ZONE_INBOX_ADDRESS,
                1,
                WithdrawalsFinalized,
                false,
                TempoHardfork::T13,
                false,
            ),
            (
                Address::ZERO,
                1,
                Executing,
                false,
                TempoHardfork::T13,
                false,
            ),
        ] {
            let mut zone_genesis = DEV.genesis().clone();
            zone_genesis.config.chain_id = zone_chain_id(DEV.chain_id(), 2).unwrap();
            let chain_spec =
                std::sync::Arc::new(ZoneChainSpec::from_genesis(zone_genesis).unwrap());
            let config =
                ZoneEvmConfig::new(chain_spec.clone(), MockL1Reader::default(), Address::ZERO);
            let env = TempoEvmEnv {
                spec,
                ..Default::default()
            };
            let evm = config.evm_with_env(InMemoryDB::default(), env);
            let ctx = TempoBlockExecutionCtx {
                inner: EthBlockExecutionCtx {
                    parent_hash: B256::ZERO,
                    parent_beacon_block_root: None,
                    ommers: &[],
                    withdrawals: None,
                    extra_data: Bytes::new(),
                    tx_count_hint: Some(1),
                    slot_number: None,
                },
                general_gas_limit: 0,
                shared_gas_limit: 0,
                consensus_context: None,
            };
            let mut executor = ZoneBlockExecutor::new(evm, ctx, &chain_spec);
            executor.phase = phase;
            let event = TempoAdvanced {
                tempoBlockHash: B256::ZERO,
                tempoBlockNumber: 1,
                depositsProcessed: U256::from(deposits),
                newProcessedDepositQueueHash: B256::ZERO,
                lastProcessedDepositNumber: deposits,
                lastProcessedEnabledTokenCount: 0,
            };
            let data = if legacy {
                LegacyTempoAdvanced {
                    tempoBlockHash: event.tempoBlockHash,
                    tempoBlockNumber: event.tempoBlockNumber,
                    depositsProcessed: event.depositsProcessed,
                    newProcessedDepositQueueHash: event.newProcessedDepositQueueHash,
                    lastProcessedDepositNumber: event.lastProcessedDepositNumber,
                }
                .encode_log_data()
            } else {
                event.encode_log_data()
            };
            executor.inner.inner.receipts.push(TempoReceipt {
                tx_type: TempoTxType::Legacy,
                success: true,
                cumulative_gas_used: 0,
                logs: vec![Log { address, data }],
            });

            let result = executor.finish();
            if must_reject {
                let error = match result {
                    Ok(_) => panic!("deposit block without finalization was accepted"),
                    Err(error) => error,
                };
                assert_eq!(
                    error.to_string(),
                    "zone block with processed deposits is missing its finalizeWithdrawalBatch system transaction"
                );
            } else {
                assert!(
                    result.is_ok(),
                    "unexpected rejection: address={address}, deposits={deposits}, phase={phase:?}, legacy={legacy}, spec={spec:?}"
                );
            }
        }
    }

    #[test_case(ZoneBlockPhase::AwaitingAdvanceTempo)]
    #[test_case(ZoneBlockPhase::Executing)]
    #[test_case(ZoneBlockPhase::WithdrawalsFinalized)]
    fn subblock_transactions_are_rejected_in_every_block_phase(phase: ZoneBlockPhase) {
        let subblock = subblock_tx();
        assert!(subblock.has_sub_block_nonce_key_prefix());

        let error = phase.validate_transaction(&subblock).unwrap_err();
        assert_eq!(
            error.to_string(),
            "subblock transactions are not supported in zone blocks"
        );
    }

    #[test]
    fn withdrawal_finalization_is_the_last_transaction() {
        let finalize = finalize_withdrawal_batch_tx();
        let ordinary = ordinary_tx(Address::ZERO, Bytes::new());
        let advance_tempo = advance_tempo_tx();
        let mut phase = ZoneBlockPhase::Executing;

        let next_phase = phase.validate_transaction(&finalize).unwrap();
        assert_eq!(phase, ZoneBlockPhase::Executing);

        phase.advance_to(next_phase);
        for tx in [&ordinary, &finalize, &advance_tempo] {
            let error = phase.validate_transaction(tx).unwrap_err();
            assert_eq!(
                error.to_string(),
                "finalizeWithdrawalBatch must be the last transaction in a zone block"
            );
        }
    }

    #[test]
    fn zone_block_phase_transition_table_is_exhaustive() {
        let advance = advance_tempo_tx();
        let regular = ordinary_tx(Address::ZERO, Bytes::new());
        let finalize = finalize_withdrawal_batch_tx();
        let unexpected_system = system_tx(Address::ZERO, Bytes::new());

        assert_eq!(
            ZoneBlockPhase::AwaitingAdvanceTempo
                .validate_transaction(&advance)
                .unwrap(),
            ZoneBlockPhase::AdvancedTempo
        );
        assert_eq!(
            ZoneBlockPhase::AdvancedTempo
                .validate_transaction(&regular)
                .unwrap(),
            ZoneBlockPhase::Executing
        );
        assert_eq!(
            ZoneBlockPhase::AdvancedTempo
                .validate_transaction(&finalize)
                .unwrap(),
            ZoneBlockPhase::WithdrawalsFinalized
        );
        for tx in [&regular, &finalize, &unexpected_system] {
            assert_eq!(
                ZoneBlockPhase::AwaitingAdvanceTempo
                    .validate_transaction(tx)
                    .unwrap_err()
                    .to_string(),
                "advanceTempo must be the first transaction in a zone block"
            );
        }

        assert_eq!(
            ZoneBlockPhase::Executing
                .validate_transaction(&regular)
                .unwrap(),
            ZoneBlockPhase::Executing
        );
        assert_eq!(
            ZoneBlockPhase::Executing
                .validate_transaction(&finalize)
                .unwrap(),
            ZoneBlockPhase::WithdrawalsFinalized
        );
        assert_eq!(
            ZoneBlockPhase::Executing
                .validate_transaction(&advance)
                .unwrap_err()
                .to_string(),
            "advanceTempo must only execute once per zone block"
        );
        assert_eq!(
            ZoneBlockPhase::Executing
                .validate_transaction(&unexpected_system)
                .unwrap_err()
                .to_string(),
            "system transactions after advanceTempo must call \
             ZoneOutbox.finalizeWithdrawalBatch"
        );

        for tx in [&advance, &regular, &finalize, &unexpected_system] {
            assert_eq!(
                ZoneBlockPhase::WithdrawalsFinalized
                    .validate_transaction(tx)
                    .unwrap_err()
                    .to_string(),
                "finalizeWithdrawalBatch must be the last transaction in a zone block"
            );
        }
    }

    #[test]
    fn discarded_finalization_and_stale_results_do_not_regress_phase() {
        let finalize = finalize_withdrawal_batch_tx();
        let ordinary = ordinary_tx(Address::ZERO, Bytes::new());
        let mut phase = ZoneBlockPhase::Executing;

        let ordinary_phase = phase.validate_transaction(&ordinary).unwrap();
        let finalized_phase = phase.validate_transaction(&finalize).unwrap();
        assert_eq!(phase, ZoneBlockPhase::Executing);

        phase.advance_to(finalized_phase);
        phase.advance_to(ordinary_phase);
        assert_eq!(phase, ZoneBlockPhase::WithdrawalsFinalized);
    }

    #[test]
    fn non_system_selector_lookalikes_are_regular_transactions() {
        let advance_lookalike = ordinary_tx(ZONE_INBOX_ADDRESS, ADVANCE_TEMPO_SELECTOR.into());
        let finalize_lookalike = ordinary_tx(
            ZONE_OUTBOX_ADDRESS,
            IZoneOutbox::finalizeWithdrawalBatchCall {
                count: U256::ZERO,
                blockNumber: 1,
                encryptedSenders: vec![],
            }
            .abi_encode()
            .into(),
        );

        assert_eq!(
            ZoneTransactionKind::classify(advance_lookalike.is_system_tx(), || {
                advance_lookalike.calls()
            }),
            ZoneTransactionKind::Regular
        );
        assert_eq!(
            ZoneTransactionKind::classify(finalize_lookalike.is_system_tx(), || {
                finalize_lookalike.calls()
            }),
            ZoneTransactionKind::Regular
        );
        assert_eq!(
            ZoneBlockPhase::Executing
                .validate_transaction(&advance_lookalike)
                .unwrap(),
            ZoneBlockPhase::Executing
        );
        assert_eq!(
            ZoneBlockPhase::Executing
                .validate_transaction(&finalize_lookalike)
                .unwrap(),
            ZoneBlockPhase::Executing
        );
    }

    #[test]
    fn reverted_advance_tempo_does_not_satisfy_block_guard() {
        let genesis = TempoHeader::default();
        let genesis_hash = genesis.hash_slow();
        let child = TempoHeader {
            inner: Header {
                parent_hash: genesis_hash,
                number: 1,
                ..Default::default()
            },
            ..Default::default()
        };

        let mut db = InMemoryDB::default();
        db.insert_account_info(&TEMPO_STATE_ADDRESS, Default::default());
        db.insert_account_storage(
            &TEMPO_STATE_ADDRESS,
            &TEMPO_BLOCK_HASH,
            &genesis_hash.into(),
        );
        db.insert_account_storage(&TEMPO_STATE_ADDRESS, &TEMPO_BLOCK_NUMBER_SLOT, &U256::ZERO);
        let mut zone_genesis = DEV.genesis().clone();
        zone_genesis.config.chain_id = zone_chain_id(DEV.chain_id(), 1).unwrap();
        let chain_spec = std::sync::Arc::new(ZoneChainSpec::from_genesis(zone_genesis).unwrap());
        let config = ZoneEvmConfig::new(chain_spec.clone(), MockL1Reader::default(), Address::ZERO);
        let evm = config.evm_with_env(db, TempoEvmEnv::default());
        let ctx = TempoBlockExecutionCtx {
            inner: EthBlockExecutionCtx {
                parent_hash: B256::ZERO,
                parent_beacon_block_root: None,
                ommers: &[],
                withdrawals: None,
                extra_data: Bytes::new(),
                tx_count_hint: Some(1),
                slot_number: None,
            },
            general_gas_limit: 0,
            shared_gas_limit: 0,
            consensus_context: None,
        };
        let mut executor = ZoneBlockExecutor::new(evm, ctx, &chain_spec);

        // The header is the valid next checkpoint, but a decryption entry without an encrypted
        // deposit makes the Inbox precompile revert after attempting the checkpoint transition.
        let calldata = IZoneInbox::advanceTempoCall {
            header: alloy_rlp::encode(&child).into(),
            deposits: Vec::new(),
            decryptions: vec![DecryptionData {
                sharedSecret: B256::ZERO,
                sharedSecretYParity: 2,
                cpProof: ChaumPedersenProof {
                    s: B256::ZERO,
                    c: B256::ZERO,
                },
            }],
            enabledTokens: Vec::new(),
        }
        .abi_encode();
        let tx = Recovered::new_unchecked(
            system_tx(ZONE_INBOX_ADDRESS, calldata.into()),
            TEMPO_SYSTEM_TX_SENDER,
        );
        let error = executor.execute_transaction_without_commit(tx).unwrap_err();

        assert!(
            error
                .to_string()
                .contains("system transaction execution failed"),
            "unexpected error: {error}"
        );
        let finish_error = match executor.finish() {
            Ok(_) => panic!("reverted advanceTempo unexpectedly satisfied the block guard"),
            Err(error) => error,
        };
        assert_eq!(
            finish_error.to_string(),
            "zone block is missing its advanceTempo system transaction"
        );
    }

    #[test]
    fn direct_and_block_execution_reject_zero_sender_tip403_writes() {
        let mut db = InMemoryDB::default();
        db.insert_account_storage(&TEMPO_STATE_ADDRESS, &TEMPO_BLOCK_NUMBER_SLOT, &U256::ZERO);
        let mut zone_genesis = DEV.genesis().clone();
        zone_genesis.config.chain_id = zone_chain_id(DEV.chain_id(), 1).unwrap();
        let chain_spec = std::sync::Arc::new(ZoneChainSpec::from_genesis(zone_genesis).unwrap());
        let config = ZoneEvmConfig::new(chain_spec.clone(), MockL1Reader::default(), Address::ZERO);
        let mut env = TempoEvmEnv {
            spec: TempoHardfork::T7,
            ..Default::default()
        };
        // Zero-sender operator simulations run without fee charging.
        env.version.features.remove(EvmFeatures::BALANCE_CHECK);
        env.version.features.remove(EvmFeatures::BALANCE_TOP_UP);
        env.version.features.remove(EvmFeatures::FEE_CHARGE);
        let evm = config.evm_with_env(db, env);
        let ctx = TempoBlockExecutionCtx {
            inner: EthBlockExecutionCtx {
                parent_hash: B256::ZERO,
                parent_beacon_block_root: None,
                ommers: &[],
                withdrawals: None,
                extra_data: Bytes::new(),
                tx_count_hint: Some(1),
                slot_number: None,
            },
            general_gas_limit: 0,
            shared_gas_limit: 0,
            consensus_context: None,
        };
        let mut executor = ZoneBlockExecutor::new(evm, ctx, &chain_spec);
        executor.phase = ZoneBlockPhase::Executing;

        let create_policy = ITIP403Registry::createPolicyCall {
            admin: Address::repeat_byte(0x11),
            policyType: ITIP403Registry::PolicyType::WHITELIST,
        };
        let envelope = TempoTxEnvelope::AA(
            TempoTransaction {
                calls: vec![Call {
                    to: TIP403_REGISTRY_ADDRESS.into(),
                    value: U256::ZERO,
                    input: create_policy.abi_encode().into(),
                }],
                chain_id: 1,
                fee_token: Some(DEFAULT_FEE_TOKEN),
                gas_limit: 1_000_000,
                ..Default::default()
            }
            .into_signed(TempoSignature::from(Signature::test_signature())),
        );
        let tx = Recovered::new_unchecked(envelope, Address::ZERO);

        let direct = executor
            .evm_mut()
            .call_tx(&Recovered::new_unchecked(tx.clone().into(), Address::ZERO))
            .unwrap_err();
        let is_registry_write = |error: &HandlerError| {
            matches!(
                error,
                HandlerError::Fatal(error) if matches!(
                    error.downcast_ref::<ZoneDbError>(),
                    Some(ZoneDbError::L1Write {
                        address: TIP403_REGISTRY_ADDRESS,
                        ..
                    })
                )
            )
        };
        assert!(is_registry_write(&direct), "{direct}");

        let block = executor.execute_transaction_without_commit(tx).unwrap_err();
        let Some(InternalBlockExecutionError::EVM { error, .. }) = block.as_internal() else {
            panic!("unexpected block execution error: {block}");
        };
        let block = error.downcast_ref::<HandlerError>();
        assert!(block.is_some_and(is_registry_write), "{block:?}");
    }

    /// A Tempo-registered account executes as the account marker, so its owners sign for it, and
    /// the streamed state and the block output keep its zone-local view.
    #[test]
    fn registered_account_signs_and_keeps_its_local_view() {
        let owner = PrivateKeySigner::random();
        let config = ConfigurableAccountConfig {
            salt: B256::ZERO,
            version: 0,
            threshold: 1,
            owners: vec![ConfigurableAccountOwner {
                owner: owner.address(),
                weight: 1,
            }],
        };
        let account = config.derive_account().unwrap();
        let mut db = InMemoryDB::default();
        db.insert_account_storage(&TEMPO_STATE_ADDRESS, &TEMPO_BLOCK_NUMBER_SLOT, &U256::ZERO);
        db.insert_account_info(&account, AccountInfo::default().with_nonce(1));
        let l1 = MockL1Reader::default();
        l1.insert_commitment(account, 0, config.commitment().unwrap());
        let zone_config = crate::zone_evm::tests::config(l1);
        let block = Default::default();
        let mut executor = ZoneBlockExecutor::new(
            zone_config.evm_with_env(db, fee_free_env(TempoHardfork::T14)),
            reth_evm::ConfigureEvm::context_for_block(&zone_config, &block).unwrap(),
            zone_config.chain_spec(),
        );
        executor.phase = ZoneBlockPhase::Executing;
        let updates = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let hook_updates = updates.clone();
        executor.set_state_hook(move |update| hook_updates.lock().unwrap().push(update));

        let tx = TempoTransaction {
            calls: vec![Call {
                to: Address::repeat_byte(0x33).into(),
                value: U256::ZERO,
                input: Bytes::new(),
            }],
            chain_id: executor.evm().version().chain_id,
            fee_token: Some(DEFAULT_FEE_TOKEN),
            gas_limit: 1_000_000,
            nonce: 1,
            ..Default::default()
        };
        let digest = configurable_account_digest(tx.signature_hash(), account, 0);
        let approval = PrimitiveSignature::Secp256k1(owner.sign_hash_sync(&digest).unwrap());
        let signature = TempoSignature::ConfigurableAccount(
            ConfigurableAccountSignature::try_new(account, config, vec![approval]).unwrap(),
        );
        let envelope = TempoTxEnvelope::AA(tx.into_signed(signature));
        executor
            .execute_transaction(Recovered::new_unchecked(envelope, account))
            .unwrap();

        let local = AccountInfo::default().with_nonce(2);
        let streamed = updates
            .lock()
            .unwrap()
            .iter()
            .flat_map(|update| &update.accounts)
            .find(|update| update.address == account)
            .and_then(|update| update.current.clone());
        assert_eq!(streamed, Some(local.clone()));
        let state = executor.into_state();
        assert_eq!(state.state[&account].info, Some(local));
    }

    #[test]
    fn clears_only_prewarming_expiring_nonce_index() {
        let mut tx_env: TempoTxEnv = Recovered::new_unchecked(
            TempoTxEnvelope::AA(
                TempoTransaction {
                    valid_before: std::num::NonZeroU64::new(123),
                    ..Default::default()
                }
                .into_signed(TempoSignature::from(Signature::test_signature())),
            ),
            Address::ZERO,
        )
        .into();
        tx_env.set_expiring_nonce_idx(Some(3));

        tx_env.set_expiring_nonce_idx(None);

        let tempo_tx_env = tx_env.as_aa().unwrap();
        assert_eq!(tempo_tx_env.expiring_nonce_idx(), None);
        assert_eq!(
            tempo_tx_env.inner().tx().valid_before,
            std::num::NonZeroU64::new(123)
        );
    }

    /// Simulates the zone executor's per-tx validator token override and runs
    /// the full fee lifecycle across multiple TIP-20 tokens, verifying:
    ///
    /// 1. Default validator token is PATH_USD (no explicit preference set).
    /// 2. No FeeAMM liquidity exists for any token pair.
    /// 3. Paying fees in betaUSD, gammaUSD, and pathUSD all succeed when the
    ///    validator token is overridden per-tx.
    /// 4. Fees are credited in the user's token (no conversion).
    /// 5. FeeAMM pool reserves remain zero throughout.
    #[test]
    fn multi_token_fees_with_validator_override() -> eyre::Result<()> {
        let mut storage = HashMapStorageProvider::new(1);
        let admin = Address::random();
        let user = Address::random();
        let sequencer = Address::random();

        StorageCtx::enter(&mut storage, || {
            // Deploy three tokens.
            let path_usd = TIP20Setup::create("PathUSD", "pUSD", admin)
                .with_issuer(admin)
                .with_mint(user, U256::from(10_000_000u64))
                .with_approval(user, TIP_FEE_MANAGER_ADDRESS, U256::MAX)
                .apply()?;
            let beta_usd = TIP20Setup::create("BetaUSD", "bUSD", admin)
                .with_issuer(admin)
                .with_mint(user, U256::from(10_000_000u64))
                .with_approval(user, TIP_FEE_MANAGER_ADDRESS, U256::MAX)
                .apply()?;
            let gamma_usd = TIP20Setup::create("GammaUSD", "gUSD", admin)
                .with_issuer(admin)
                .with_mint(user, U256::from(10_000_000u64))
                .with_approval(user, TIP_FEE_MANAGER_ADDRESS, U256::MAX)
                .apply()?;

            let fee_manager = TipFeeManager::new();

            // 1. Validator token defaults to PATH_USD.
            assert_eq!(
                fee_manager.get_validator_token(sequencer)?,
                DEFAULT_FEE_TOKEN
            );

            // 2. No FeeAMM pools exist.
            for (a, b) in [
                (beta_usd.address(), DEFAULT_FEE_TOKEN),
                (gamma_usd.address(), DEFAULT_FEE_TOKEN),
                (beta_usd.address(), gamma_usd.address()),
            ] {
                let pool = fee_manager.pools[PoolKey::new(a, b).get_id()].read()?;
                assert_eq!(pool.reserve_user_token, 0);
                assert_eq!(pool.reserve_validator_token, 0);
            }

            // 3. Three transactions, each paying in a different token.
            let txs = [
                (
                    beta_usd.address(),
                    U256::from(5_000u64),
                    U256::from(3_000u64),
                ),
                (
                    gamma_usd.address(),
                    U256::from(8_000u64),
                    U256::from(7_000u64),
                ),
                (
                    path_usd.address(),
                    U256::from(4_000u64),
                    U256::from(2_000u64),
                ),
            ];

            let mut fee_manager = TipFeeManager::new();
            for (token, max, used) in &txs {
                // Zone executor override: validatorTokens[sequencer] = fee_token.
                fee_manager.validator_tokens[sequencer].write(*token)?;

                fee_manager.collect_fee_pre_tx(user, *token, *max, sequencer, false)?;
                fee_manager.collect_fee_post_tx(user, *used, *max - *used, *token, sequencer)?;
            }

            // 4. Fees credited per-token — no conversion happened.
            for (token, _, used) in &txs {
                let collected = fee_manager.collected_fees[sequencer][*token].read()?;
                assert_eq!(collected, *used, "fees should be credited in {token}");
            }

            // 5. FeeAMM pools still empty — never touched.
            for (a, b) in [
                (beta_usd.address(), DEFAULT_FEE_TOKEN),
                (gamma_usd.address(), DEFAULT_FEE_TOKEN),
                (beta_usd.address(), gamma_usd.address()),
            ] {
                let pool = fee_manager.pools[PoolKey::new(a, b).get_id()].read()?;
                assert_eq!(
                    pool.reserve_user_token, 0,
                    "pool {a}-{b} user reserve should be 0"
                );
                assert_eq!(
                    pool.reserve_validator_token, 0,
                    "pool {a}-{b} validator reserve should be 0"
                );
            }

            Ok(())
        })
    }

    /// Validator token slot computation is deterministic and the storage
    /// write produces the expected value when read back via TipFeeManager.
    #[test]
    fn validator_token_slot_roundtrip() -> eyre::Result<()> {
        let mut storage = HashMapStorageProvider::new(1);
        let sequencer = Address::random();
        let token = Address::random();

        StorageCtx::enter(&mut storage, || {
            let mut fee_manager = TipFeeManager::new();

            // Write via the Mapping handler (what the executor does via journal sstore).
            fee_manager.validator_tokens[sequencer].write(token)?;

            // Read back via TipFeeManager API.
            let read_back = fee_manager.get_validator_token(sequencer)?;
            assert_eq!(read_back, token);

            Ok(())
        })
    }

    #[test_case(0, TempoHardfork::T12, true)]
    #[test_case(0, TempoHardfork::T13, false)]
    #[test_case(0, TempoHardfork::T13, true)]
    #[test_case(1, TempoHardfork::T12, true)]
    #[test_case(1, TempoHardfork::T13, false)]
    #[test_case(1, TempoHardfork::T13, true)]
    fn system_calls_activation_selects_history_only(
        block_number: u64,
        fork: TempoHardfork,
        has_code: bool,
    ) {
        let mut genesis = DEV.genesis().clone();
        genesis.config.chain_id = zone_chain_id(DEV.chain_id(), 2).unwrap();
        let chain_spec = std::sync::Arc::new(ZoneChainSpec::from_genesis(genesis).unwrap());
        let config = ZoneEvmConfig::new(chain_spec.clone(), MockL1Reader::default(), Address::ZERO);
        let excluded = [
            BEACON_ROOTS_ADDRESS,
            WITHDRAWAL_REQUEST_PREDEPLOY_ADDRESS,
            CONSOLIDATION_REQUEST_PREDEPLOY_ADDRESS,
            BUILDER_DEPOSIT_REQUEST_ADDRESS,
            BUILDER_EXIT_REQUEST_ADDRESS,
        ];
        let mut db = InMemoryDB::default();
        if has_code {
            // Every excluded contract writes slot zero if automatically called.
            let marker = Bytecode::new_raw(alloy_primitives::bytes!("600160005500"));
            for address in excluded {
                db.insert_account_info(&address, AccountInfo::default().with_code(marker.clone()));
            }
            db.insert_account_info(
                &HISTORY_STORAGE_ADDRESS,
                AccountInfo::default().with_code(Bytecode::new_raw(HISTORY_STORAGE_CODE.clone())),
            );
        }
        let mut env = TempoEvmEnv {
            spec: fork,
            ..Default::default()
        };
        env.block.number = U256::from(block_number);
        let evm = config.evm_with_env(&mut db, env);
        let ctx = TempoBlockExecutionCtx {
            inner: EthBlockExecutionCtx {
                parent_hash: B256::repeat_byte(0x42),
                parent_beacon_block_root: has_code.then_some(B256::ZERO),
                ommers: &[],
                withdrawals: None,
                extra_data: Bytes::new(),
                tx_count_hint: None,
                slot_number: None,
            },
            general_gas_limit: 0,
            shared_gas_limit: 0,
            consensus_context: None,
        };
        let mut executor = ZoneBlockExecutor::new(evm, ctx, &chain_spec);
        executor.apply_pre_execution_changes().unwrap();
        // Isolate automatic system calls from the required opening transaction.
        executor.phase = ZoneBlockPhase::Executing;
        let receipt = TempoReceipt {
            tx_type: TempoTxType::Legacy,
            success: true,
            cumulative_gas_used: 21_000,
            // Malformed Ethereum deposit logs must remain ordinary receipt logs.
            logs: if has_code {
                vec![]
            } else {
                vec![Log::new_unchecked(
                    chain_spec.deposit_contract().unwrap().address,
                    vec![B256::repeat_byte(0x01)],
                    Bytes::new(),
                )]
            },
        };
        executor.inner.inner.receipts.push(receipt.clone());
        executor.inner.inner.cumulative_gas_used = 21_000;
        executor.inner.inner.blob_gas_used = 131_072;
        let output = executor.finish().unwrap();
        db.commit_source(&reth_execution_types::BundleSource(&output.state));
        let result = output.result;
        assert_eq!(result.receipts, vec![receipt]);
        assert!(result.requests.is_empty());
        assert_eq!(result.gas_used, 21_000);
        assert_eq!(result.blob_gas_used, 131_072);
        assert_eq!(
            db.get_storage(&HISTORY_STORAGE_ADDRESS, &U256::ZERO)
                .unwrap(),
            if has_code && block_number > 0 {
                U256::from_be_bytes([0x42; 32])
            } else {
                U256::ZERO
            },
        );
        for address in excluded {
            // Zones execute pre-T13 blocks under Osaka, before the builder request
            // contracts exist.
            let called = !fork.is_t13()
                && address != BUILDER_DEPOSIT_REQUEST_ADDRESS
                && address != BUILDER_EXIT_REQUEST_ADDRESS
                && (address != BEACON_ROOTS_ADDRESS || block_number > 0);
            assert_eq!(
                db.get_storage(&address, &U256::ZERO).unwrap(),
                U256::from(u64::from(called)),
                "{address} at {fork:?}, block {block_number}"
            );
        }
    }

    #[test]
    fn t15_removes_permit2_and_multicall3_code() {
        let mut genesis = DEV.genesis().clone();
        genesis.config.chain_id = zone_chain_id(DEV.chain_id(), 2).unwrap();
        let chain_spec = std::sync::Arc::new(ZoneChainSpec::from_genesis(genesis).unwrap());
        let config = ZoneEvmConfig::new(chain_spec.clone(), MockL1Reader::default(), Address::ZERO);
        let account = AccountInfo::default()
            .with_balance(U256::from(7))
            .with_nonce(1)
            .with_code(Bytecode::new_raw(alloy_primitives::bytes!("00")));
        for (fork, removed) in [(TempoHardfork::T14, false), (TempoHardfork::T15, true)] {
            let mut db = InMemoryDB::default();
            for address in T15_REMOVED_PREDEPLOYS {
                db.insert_account_info(&address, account.clone());
                db.insert_account_storage(&address, &U256::ZERO, &U256::from(1));
            }
            let evm = config.evm_with_env(
                &mut db,
                TempoEvmEnv {
                    spec: fork,
                    ..Default::default()
                },
            );
            let ctx = TempoBlockExecutionCtx {
                inner: EthBlockExecutionCtx {
                    parent_hash: B256::ZERO,
                    parent_beacon_block_root: None,
                    ommers: &[],
                    withdrawals: None,
                    extra_data: Bytes::new(),
                    tx_count_hint: None,
                    slot_number: None,
                },
                general_gas_limit: 0,
                shared_gas_limit: 0,
                consensus_context: None,
            };
            let mut executor = ZoneBlockExecutor::new(evm, ctx, &chain_spec);
            executor.apply_pre_execution_changes().unwrap();
            // Isolate the pre-execution change from the required opening transaction.
            executor.phase = ZoneBlockPhase::Executing;
            let output = executor.finish().unwrap();
            db.commit_source(&reth_execution_types::BundleSource(&output.state));

            for address in T15_REMOVED_PREDEPLOYS {
                let info = db.get_account(&address).unwrap().unwrap();
                assert_eq!(info.is_empty_code_hash(), removed, "{address} at {fork:?}");
                assert_eq!(info.balance, account.balance, "{address} at {fork:?}");
                assert_eq!(info.nonce, account.nonce, "{address} at {fork:?}");
                assert_eq!(
                    db.get_storage(&address, &U256::ZERO).unwrap(),
                    U256::from(1),
                    "{address} at {fork:?}"
                );
            }
        }
    }
}
