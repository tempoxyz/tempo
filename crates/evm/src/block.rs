use crate::{
    SYSTEM_CALL_GAS_LIMIT, StorageActionReplayState, TempoBlockExecutionCtx, TempoEvm,
    TempoEvmTypes,
};
use alloy_consensus::{Transaction, transaction::TxHashRef};
use alloy_eip7928::{BlockAccessIndex, BlockAccessList};
use alloy_primitives::{Address, B256, Bytes, U256};
use alloy_rlp::Decodable;
use alloy_sol_types::SolCall;
use commonware_codec::{DecodeExt as _, ReadExt};
use evm2::{
    EvmTypes, TxResult, TxResultWithState, TxStateChanges,
    bytecode::Bytecode,
    evm::{Bal, BalContext, Cache, PendingState, SystemTx},
};
use reth_chainspec::{EthChainSpec as _, EthereumHardforks as _};
use reth_evm::{
    BlockExecutionError, BlockExecutionOutput, BlockExecutor, BlockTransactionResult,
    BlockValidationError, CommitChanges, ExecutorTx, GasOutput, ReceiptBuilder, ReceiptBuilderCtx,
    RecoveredTx,
    execute::{map_database_error, map_handler_error},
};
use reth_evm_ethereum::{EthBlockExecutor, EthTransactionResultWithState};
use reth_execution_types::StateUpdate;
use std::{mem, sync::Arc};
use tempo_chainspec::{
    TempoChainSpec,
    hardfork::{TempoHardfork, TempoHardforks},
};
use tempo_contracts::precompiles::{
    ADDRESS_REGISTRY_ADDRESS, CONFIGURABLE_ACCOUNT_ADDRESS, CURRENT_COMMITTEE_ADDRESS,
    ICurrentCommittee, INITIAL_FACTORY_OWNER, InitialZoneFactoryAccount,
    RECEIVE_POLICY_GUARD_ADDRESS, SIGNATURE_VERIFIER_ADDRESS, STORAGE_CREDITS_ADDRESS,
    TIP20_CHANNEL_RESERVE_ADDRESS, VALIDATOR_CONFIG_V2_ADDRESS, initial_zone_factory_state,
    t13_zone_factory_state, t14_zone_factory_state, t15_zone_factory_state,
};
use tempo_primitives::{SubBlockMetadata, TempoReceipt, TempoTxEnvelope, TempoTxType};
use tracing::trace;

use crate::expiring_nonces::{
    BlockExpiringNonces, CommittedNonces, ExpiringNonce, ExpiringNonceSets,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum BlockSection {
    /// Start of block system transactions.
    StartOfBlock,
    /// Basic section of the block. Includes arbitrary transactions chosen by the proposer.
    ///
    /// Must use at most `non_shared_gas_left` gas.
    NonShared,
    /// End of block system transactions.
    System { seen_subblocks_signatures: bool },
}

impl serde::Serialize for BlockSection {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_u8(match self {
            Self::StartOfBlock => 0,
            Self::NonShared => 1,
            // 2 was the removed gas incentive section; stored boundaries keep their ids.
            Self::System {
                seen_subblocks_signatures: false,
            } => 3,
            Self::System {
                seen_subblocks_signatures: true,
            } => 4,
        })
    }
}

impl<'de> serde::Deserialize<'de> for BlockSection {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        Ok(match u8::deserialize(deserializer)? {
            0 => Self::StartOfBlock,
            1 => Self::NonShared,
            3 => Self::System {
                seen_subblocks_signatures: false,
            },
            4 => Self::System {
                seen_subblocks_signatures: true,
            },
            id => {
                return Err(serde::de::Error::invalid_value(
                    serde::de::Unexpected::Unsigned(id.into()),
                    &"a block section id of 0, 1, 3 or 4",
                ));
            }
        })
    }
}

/// Block-level counters of a [`TempoBlockExecutor`] between transactions, from
/// [`TempoBlockExecutor::executor_state`]. The section serializes as its numeric id, and
/// deserializing an unknown id fails.
#[doc(hidden)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct ExecutorState {
    /// Section the next transaction is admitted in.
    section: BlockSection,
    /// Gas left for non-shared transactions.
    non_shared_gas_left: u64,
    /// Gas left for non-payment transactions.
    non_payment_gas_left: u64,
    /// Slot of the removed gas incentive counter, kept so stored boundaries keep their layout.
    /// Always zero.
    reserved: ReservedZero,
    /// Block gas used.
    block_gas_used: u64,
    /// Inner executor's cumulative gas used.
    cumulative_gas_used: u64,
    /// Inner executor's blob gas used.
    blob_gas_used: u64,
}

/// A `u64` that is always zero: serializes as `0` and fails to deserialize anything else.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct ReservedZero;

impl serde::Serialize for ReservedZero {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_u64(0)
    }
}

impl<'de> serde::Deserialize<'de> for ReservedZero {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        match u64::deserialize(deserializer)? {
            0 => Ok(Self),
            value => Err(serde::de::Error::invalid_value(
                serde::de::Unexpected::Unsigned(value),
                &"zero in the removed gas incentive counter",
            )),
        }
    }
}

/// Builder for [`TempoReceipt`].
#[derive(Debug, Clone, Copy, Default)]
#[non_exhaustive]
pub struct TempoReceiptBuilder;

impl ReceiptBuilder for TempoReceiptBuilder {
    type Transaction = TempoTxEnvelope;
    type Receipt = TempoReceipt;

    fn build_receipt<T: EvmTypes>(
        &self,
        ctx: ReceiptBuilderCtx<TempoTxType, TxResult<T>>,
    ) -> Self::Receipt {
        let ReceiptBuilderCtx {
            tx_type,
            result,
            cumulative_gas_used,
        } = ctx;
        TempoReceipt {
            tx_type,
            // Success flag was added in `EIP-658: Embedding transaction status code in
            // receipts`.
            success: result.status,
            cumulative_gas_used,
            logs: result.logs,
        }
    }
}

/// The result of executing a Tempo transaction.
///
/// This is an extension of [`TxResultWithState`] with context necessary for committing a Tempo transaction.
#[derive(Debug)]
pub struct TempoTxResult {
    /// Index read by an independent validator worker, never supplied by the peer.
    worker_index: Option<BlockAccessIndex>,
    /// Inner transaction execution result.
    inner: EthTransactionResultWithState<TempoEvmTypes, TempoTxType>,
    /// Transaction type retained separately because Reth's detached result metadata is private.
    tx_type: TempoTxType,
    /// Hash of the executed transaction.
    tx_hash: B256,
    /// Whether the transaction is a system transaction.
    ///
    /// The block section is not stored: results may be committed by a different executor than the
    /// one that produced them (e.g. BAL workers), so [`TempoBlockExecutor::commit_transaction`]
    /// derives it from the committing executor's state.
    is_system_tx: bool,
    /// Whether the transaction is a payment transaction.
    is_payment: bool,
    /// Block gas consumed by this transaction. The block `gas_used` field will be incremented by this value.
    block_gas_used: u64,
    /// Replay-protection entry recorded in the expiring nonce set once the transaction commits.
    expiring_nonce: Option<ExpiringNonce>,
}

impl Clone for TempoTxResult {
    fn clone(&self) -> Self {
        Self {
            worker_index: self.worker_index,
            inner: EthTransactionResultWithState::new(self.inner.result().clone(), self.tx_type, 0),
            tx_type: self.tx_type,
            tx_hash: self.tx_hash,
            is_system_tx: self.is_system_tx,
            is_payment: self.is_payment,
            block_gas_used: self.block_gas_used,
            expiring_nonce: self.expiring_nonce,
        }
    }
}

impl TempoTxResult {
    /// Creates a new [`TempoTxResult`] from a precomputed result and state.
    pub(crate) fn new_precomputed(
        tx: &TempoTxEnvelope,
        result: TxResult<TempoEvmTypes>,
        state: PendingState,
        is_system_tx: bool,
        is_payment: bool,
        block_gas_used: u64,
        expiring_nonce: Option<ExpiringNonce>,
    ) -> Self {
        Self {
            worker_index: None,
            inner: EthTransactionResultWithState::new(
                TxResultWithState {
                    result,
                    pending_state: state,
                    _non_exhaustive: (),
                },
                tx.tx_type(),
                0,
            ),
            tx_type: tx.tx_type(),
            tx_hash: *tx.tx_hash(),
            is_system_tx,
            is_payment,
            block_gas_used,
            expiring_nonce,
        }
    }

    /// Returns the EVM2 execution result.
    pub const fn result(&self) -> &TxResult<TempoEvmTypes> {
        &self.inner.result().result
    }

    /// Returns the block gas consumed by this transaction.
    pub fn block_gas_used(&self) -> u64 {
        self.block_gas_used
    }

    /// Returns the state gas consumed by this transaction.
    pub fn state_gas_used(&self) -> u64 {
        self.inner.result().result.state_gas_spent()
    }

    /// Returns the validator-credited fee amount (post-feeAMM haircut) for this transaction.
    pub fn validator_fee(&self) -> U256 {
        self.result().ext.validator_fee
    }

    /// Transfers a worker's detached state into the ordered builder for dependency checking.
    /// The closure must preserve execution, receipt and gas semantics or return `None` to
    /// discard the speculative result. No state is committed by this method.
    pub fn try_rebase(
        mut self,
        adjust: impl FnOnce(&mut PendingState) -> Option<()>,
    ) -> Option<Self> {
        let (mut output, tx_type, blob_gas_used) = self.inner.into_parts();
        adjust(&mut output.pending_state)?;
        self.inner = EthTransactionResultWithState::new(output, tx_type, blob_gas_used);
        Some(self)
    }

    /// Returns whether the transaction changes account data that EIP-7928 cannot convey.
    pub fn changes_account_extension(&self) -> bool {
        changes_account_extension(self.pending_state().changes())
    }

    /// Returns the transaction's pending EVM2 state.
    pub const fn pending_state(&self) -> &PendingState {
        &self.inner.result().pending_state
    }
}

impl BlockTransactionResult<TempoEvmTypes> for TempoTxResult {
    fn result(&self) -> &TxResultWithState<TempoEvmTypes> {
        self.inner.result()
    }

    fn into_result(self) -> TxResultWithState<TempoEvmTypes> {
        self.inner.into_result()
    }
}

impl AsRef<TxResult<TempoEvmTypes>> for TempoTxResult {
    fn as_ref(&self) -> &TxResult<TempoEvmTypes> {
        self.result()
    }
}

/// Deploys `0xEF` marker bytecode and initializes storage at a precompile address, unless the
/// account already has code.
///
/// This also dispatches the state change to the system caller's state hook so that the sparse
/// trie task is aware of the change.
pub fn deploy_precompile_at_boundary(
    executor: &mut EthBlockExecutor<'_, TempoEvmTypes, TempoReceiptBuilder>,
    address: Address,
    storage: &[(U256, U256)],
) -> Result<(), BlockExecutionError> {
    let original = match executor
        .evm_mut()
        .state_mut()
        .account_info_untracked(&address)
    {
        Ok(info) => info,
        Err(error) => return Err(map_database_error(error)),
    };
    if original
        .as_ref()
        .is_some_and(|info| !info.is_empty_code_hash())
    {
        return Ok(());
    }

    let code = Bytecode::new_raw(Bytes::from_static(&[0xef]));
    let current = original.clone().unwrap_or_default().with_code(code);
    let mut state = PendingState::default();
    state.insert_account(address, original, Some(current));
    for &(slot, value) in storage {
        let original = match executor
            .evm_mut()
            .state_mut()
            .storage_slot_untracked(&address, &slot)
        {
            Ok(value) => value,
            Err(error) => return Err(map_database_error(error)),
        };
        state.insert_storage(address, slot, original, value);
    }
    executor.commit_pending_state(&state);
    Ok(())
}

/// A move-only proposal prefix. Contains neither a backing database nor a state hook:
/// both belong to the receiving executor. The cache retains only the prefix's writes
/// and the initial system calls, not the speculative workers' read sets.
#[derive(Debug)]
pub struct PreparedExecution {
    counters: ExecutorState,
    regular_gas: u64,
    state_gas: u64,
    receipts: Vec<TempoReceipt>,
    state: reth_execution_types::BlockState,
    cache: Cache,
    bal: BalContext,
    expiring_nonces: CommittedNonces,
}

impl PreparedExecution {
    /// A full lane ends the prepared prefix before committing an independent result.
    pub const fn fits_lane(&self, result: &TempoTxResult) -> bool {
        result.block_gas_used <= self.counters.non_shared_gas_left
            && (result.is_payment || result.block_gas_used <= self.counters.non_payment_gas_left)
    }

    /// Ordered overlay for background retries. Reads taken at different prefix lengths
    /// are predictions and must all be checked again at the same commit boundary.
    pub const fn overlay(&self) -> &Cache {
        &self.cache
    }
}

/// Block executor for Tempo.
///
/// Wraps an inner [`EthBlockExecutor`] and layers Tempo-specific block execution
/// logic on top: section-based transaction ordering (`BlockSection`), system transaction
/// validation, shared/non-shared gas accounting, and gas incentive tracking.
#[expect(missing_debug_implementations)]
pub struct TempoBlockExecutor<'a> {
    /// Ordered access-list reconstruction for independently executed transactions.
    recorder: Option<Recorder>,
    /// Streaming hooks require the normal synchronous commit path.
    streams_state: bool,
    /// Diagnostic: canonical commit time separate from waiting for BAL workers.
    commit_time: std::time::Duration,
    /// Diagnostic: start of execution after input conversion.
    opened: std::time::Instant,
    pub(crate) inner: EthBlockExecutor<'a, TempoEvmTypes, TempoReceiptBuilder>,

    chain_spec: &'a TempoChainSpec,
    prague_active: bool,
    section: BlockSection,
    extra_data: Bytes,

    pub(crate) replay_state: StorageActionReplayState,

    non_shared_gas_left: u64,
    non_payment_gas_left: u64,
    block_gas_used: u64,

    /// The block's expiring nonce bookkeeping (TIP-1173).
    pub(crate) expiring_nonces: BlockExpiringNonces,
}

/// The canonical committer owns the live overlay, gas and receipts. Two bounded
/// stages consume its committed states in order, without cloning transaction data.
struct Recorder {
    /// Closing the producer drains every preceding transaction.
    send: std::sync::mpsc::SyncSender<(BlockAccessIndex, PendingState)>,
    /// Pre-execution through the final transaction, never the received list.
    task: std::thread::JoinHandle<BalContext>,
    /// Accumulate the canonical state transitions after recording each transaction.
    transitions: std::thread::JoinHandle<reth_execution_types::BlockState>,
}

impl<'a> TempoBlockExecutor<'a> {
    pub(crate) fn new(
        evm: TempoEvm<'a>,
        ctx: TempoBlockExecutionCtx<'a>,
        chain_spec: &'a TempoChainSpec,
        expiring_nonce_sets: ExpiringNonceSets,
    ) -> Self {
        let block_gas_limit = evm.block().gas_limit.saturating_to::<u64>();
        let timestamp = evm.block().timestamp.saturating_to::<u64>();
        let prague_active = chain_spec.is_prague_active_at_timestamp(timestamp);
        let shared_gas_limit = chain_spec.shared_gas_limit_at(timestamp, block_gas_limit);
        let general_gas_limit =
            chain_spec.general_gas_limit_at(timestamp, block_gas_limit, shared_gas_limit);
        let spec_id = reth_evm_ethereum::spec_id_by_timestamp_and_block_number(
            chain_spec,
            evm.block().timestamp.saturating_to::<u64>(),
            evm.block().number.saturating_to::<u64>(),
        );
        let extra_data = ctx.inner.extra_data.clone();
        let spec = evm.config_spec_id();
        let expiring_nonces = BlockExpiringNonces::new(
            Some(expiring_nonce_sets),
            &ctx,
            evm.block().number.saturating_to::<u64>(),
            timestamp,
            spec,
            crate::expiring_nonces::t16_activation_window(chain_spec, timestamp, spec),
        );
        let mut inner = EthBlockExecutor::new(evm, ctx.inner, chain_spec, TempoReceiptBuilder);
        inner.set_spec_id(spec_id);
        Self {
            recorder: None,
            streams_state: false,
            commit_time: Default::default(),
            opened: std::time::Instant::now(),
            chain_spec,
            prague_active,
            block_gas_used: 0,
            non_payment_gas_left: general_gas_limit,
            non_shared_gas_left: block_gas_limit.saturating_sub(ctx.shared_gas_limit),
            extra_data,
            inner,
            section: BlockSection::StartOfBlock,
            replay_state: StorageActionReplayState::default(),
            expiring_nonces,
        }
    }

    fn drain_recorder(&mut self) -> Result<(), BlockExecutionError> {
        if let Some(Recorder {
            send,
            task,
            transitions,
        }) = self.recorder.take()
        {
            drop(send);
            let context = task.join();
            let state = transitions.join();
            self.inner.inner.block_state = state.map_err(|_| {
                BlockExecutionError::other(std::io::Error::other("transition worker panicked"))
            })?;
            self.evm_mut().overlay_db_mut().bal_context = context.map_err(|_| {
                BlockExecutionError::other(std::io::Error::other("BAL recorder panicked"))
            })?;
        }
        Ok(())
    }

    /// Starts a movable accumulator immediately after pre-execution. The scratch executor
    /// keeps the small system-call overlay for checking reads and trying deferred work.
    pub fn prepare_execution(&mut self) -> PreparedExecution {
        let mut prefix = PreparedExecution {
            counters: self.executor_state(),
            regular_gas: 0,
            state_gas: 0,
            receipts: Vec::new(),
            state: Default::default(),
            cache: self.evm().overlay_db().cache.clone(),
            bal: Default::default(),
            expiring_nonces: CommittedNonces::default(),
        };
        self.swap_execution(&mut prefix);
        prefix
    }

    /// Swaps the execution output, gas budgets, replay entries, write overlay and BAL.
    /// The caller must use the identical parent and environment. This is only for local
    /// payload construction; the receiving proposer runs its own pre-execution checks.
    pub fn swap_execution(&mut self, prefix: &mut PreparedExecution) {
        assert!(
            self.recorder.is_none(),
            "only a local builder may swap prefixes"
        );
        let counters = self.executor_state();
        self.with_executor_state(mem::replace(&mut prefix.counters, counters));
        mem::swap(
            &mut prefix.expiring_nonces,
            &mut self.expiring_nonces.committed,
        );
        let inner = &mut self.inner.inner;
        mem::swap(&mut prefix.regular_gas, &mut inner.block_regular_gas_used);
        mem::swap(&mut prefix.state_gas, &mut inner.block_state_gas_used);
        mem::swap(&mut prefix.receipts, &mut inner.receipts);
        mem::swap(&mut prefix.state, &mut inner.block_state);
        let db = inner.evm.overlay_db_mut();
        mem::swap(&mut prefix.cache, &mut db.cache);
        mem::swap(&mut prefix.bal, &mut db.bal_context);
    }

    /// Block-level counters after all prior transactions were committed.
    ///
    /// With [`Self::with_executor_state`] this executes one transaction from its exact
    /// prestate (as `tempo-corpus` does), not a whole block. The inner executor's separate
    /// regular/state block gas counters are not restorable; they only gate block-gas
    /// admission, which a canonical transaction passes either way.
    #[doc(hidden)]
    pub fn executor_state(&self) -> ExecutorState {
        ExecutorState {
            section: self.section,
            non_shared_gas_left: self.non_shared_gas_left,
            non_payment_gas_left: self.non_payment_gas_left,
            reserved: ReservedZero,
            block_gas_used: self.block_gas_used,
            cumulative_gas_used: self.inner.inner.cumulative_gas_used,
            blob_gas_used: self.inner.inner.blob_gas_used,
        }
    }

    /// Restores [`Self::executor_state`] into a fresh executor over the matching prestate.
    ///
    /// Do not apply pre-execution changes again; finishing applies the block's post-execution
    /// changes from the restored state. Storage-action replay memoization is reset: an isolated
    /// transaction always executes normally.
    #[doc(hidden)]
    pub fn with_executor_state(&mut self, state: ExecutorState) {
        self.section = state.section;
        self.non_shared_gas_left = state.non_shared_gas_left;
        self.non_payment_gas_left = state.non_payment_gas_left;
        self.block_gas_used = state.block_gas_used;
        self.inner.inner.cumulative_gas_used = state.cumulative_gas_used;
        self.inner.inner.blob_gas_used = state.blob_gas_used;
        self.replay_state = StorageActionReplayState::default();
    }

    /// Deploys `0xEF` marker bytecode and initializes storage at a precompile address.
    ///
    /// See [`deploy_precompile_at_boundary`].
    fn deploy_precompile_at_boundary(
        &mut self,
        address: Address,
        storage: &[(U256, U256)],
    ) -> Result<(), BlockExecutionError> {
        deploy_precompile_at_boundary(&mut self.inner, address, storage)
    }

    /// Installs and initializes the complete TIP-1091 state when T10 first becomes active.
    fn deploy_zone_factory_at_boundary(&mut self) -> Result<(), BlockExecutionError> {
        let [factory, portal, verifier, messenger] =
            initial_zone_factory_state(INITIAL_FACTORY_OWNER);

        let original = match self
            .evm_mut()
            .state_mut()
            .account_info_untracked(&factory.address)
        {
            Ok(info) => info,
            Err(error) => return Err(map_database_error(error)),
        };
        // Genesis allocations are authoritative, and the marker also records a completed
        // post-genesis installation.
        if original
            .as_ref()
            .is_some_and(|info| !info.is_empty_code_hash())
        {
            return Ok(());
        }

        self.deploy_precompile_at_boundary(factory.address, factory.storage.as_slice())?;
        self.install_zone_runtimes([portal, verifier, messenger])?;
        Ok(())
    }

    /// Installs the shared Zone runtime set for `fork`, as returned by [`zone_runtime_fork`].
    /// T14 pause-gates refund claims, and T15 adds the transfer opt-in and unbounded deposit queue.
    fn upgrade_zone_runtimes(&mut self, fork: TempoHardfork) -> Result<(), BlockExecutionError> {
        let [_, portal, verifier, messenger] = if fork.is_t15() {
            t15_zone_factory_state(INITIAL_FACTORY_OWNER)
        } else if fork.is_t14() {
            t14_zone_factory_state(INITIAL_FACTORY_OWNER)
        } else {
            t13_zone_factory_state(INITIAL_FACTORY_OWNER)
        };
        self.install_zone_runtimes([portal, verifier, messenger])
    }

    /// Installs shared Zone runtimes without modifying their existing storage.
    fn install_zone_runtimes(
        &mut self,
        runtimes: [InitialZoneFactoryAccount; 3],
    ) -> Result<(), BlockExecutionError> {
        let mut state = PendingState::default();
        for runtime in runtimes {
            let destination = runtime.address;
            let original = match self
                .evm_mut()
                .state_mut()
                .account_info_untracked(&destination)
            {
                Ok(info) => info,
                Err(error) => return Err(map_database_error(error)),
            };
            let current = original
                .clone()
                .unwrap_or_default()
                .with_code(Bytecode::new_raw(runtime.code));
            if original
                .as_ref()
                .is_some_and(|info| info.code_hash == current.code_hash)
            {
                continue;
            }
            state.insert_account(destination, original, Some(current));
        }
        if !state.is_empty() {
            self.inner.commit_pending_state(&state);
        }
        Ok(())
    }

    /// From T15, checks the DKG outcome of a boundary block against the parent state.
    ///
    /// Consensus supplies only the ceremony output, and the payload builder fills in the
    /// outcome's epoch, next players and full-DKG flag from ValidatorConfigV2 in the parent state.
    /// This check makes those fields part of block validity. It reads the backing database, which
    /// holds the parent state, keeping these reads out of the block's state and access list.
    fn check_boundary_outcome(&mut self) -> Result<(), BlockExecutionError> {
        let spec = self.evm().config_spec_id();
        if !spec.is_t15() {
            return Ok(());
        }
        let epoch_length = self.evm().block().ext.epoch_length.get();
        let block_number = self.evm().block().number.saturating_to::<u64>();
        if !block_number.saturating_add(1).is_multiple_of(epoch_length) {
            return Ok(());
        }
        // `proposer_public_key` is derived from the header's or payload attributes'
        // `consensus_context` (`consensus_context.map(|ctx| ctx.proposer)` in the
        // `ConfigureEvm` env builders), so it is `None` exactly when the block has no
        // consensus context. Such blocks (RPC simulations, dev-mode blocks) carry no DKG
        // outcome, and their backing database may hold caller-supplied state rather than the
        // parent state, so the check is skipped for them.
        //
        // This relies on the consensus layer: it rejects proposals without a consensus context
        // (see the application's verify step), and imported blocks are pinned to finalized
        // hashes. The execution layer does not enforce the presence of a consensus context
        // itself, the same as for the proposer fee recipient check above.
        if self.evm().block().ext.proposer_public_key.is_none() {
            return Ok(());
        }
        let mut parent_state: &mut dyn evm2::evm::DynDatabase = self.evm_mut().database_mut();
        let config = crate::TempoStateAccess::<((), ())>::dkg_ceremony_config(
            &mut parent_state,
            spec,
            block_number,
        )
        .map_err(BlockExecutionError::other)?;
        // Before ValidatorConfigV2 was initialized, the players came from ValidatorConfig V1.
        let Some(config) = config else {
            return Ok(());
        };
        // Unlike the committee system call, this rejects trailing bytes.
        let proposed = tempo_dkg_onchain_artifacts::OnchainDkgOutcome::decode(
            commonware_codec::Copying(self.extra_data.as_ref()),
        )
        .map_err(|err| {
            BlockValidationError::msg(format!(
                "failed decoding boundary block extra data as DKG outcome: {err}"
            ))
        })?;
        let current_epoch = block_number / epoch_length;
        let next_epoch = current_epoch + 1;
        let expected = config.boundary_outcome(next_epoch, proposed.output.clone());
        if proposed != expected {
            return Err(BlockValidationError::msg(format!(
                "boundary block DKG outcome does not match the parent state:                 epoch {} (expected {}), next players {:?} (expected {:?}),                 full DKG {} (expected {})",
                proposed.epoch,
                expected.epoch,
                proposed.next_players(),
                expected.next_players(),
                proposed.is_next_full_dkg,
                expected.is_next_full_dkg,
            ))
            .into());
        }
        Ok(())
    }

    fn apply_current_committee_system_call(&mut self) -> Result<(), BlockExecutionError> {
        if !self.evm().config_spec_id().is_t8() {
            return Ok(());
        }

        let epoch_length = self.evm().block().ext.epoch_length.get();
        let block_number = self.evm().block().number.saturating_to::<u64>();
        if !block_number.saturating_add(1).is_multiple_of(epoch_length) {
            return Ok(());
        }

        let outcome = tempo_dkg_onchain_artifacts::OnchainDkgOutcome::read(
            &mut commonware_codec::Copying(self.extra_data.as_ref()),
        )
        .map_err(|err| {
            BlockValidationError::msg(format!(
                "failed decoding boundary block extra data as DKG outcome: {err}"
            ))
        })?;
        let epoch = outcome.epoch;
        let public_keys = outcome
            .players()
            .iter()
            .map(|key| B256::from_slice(key.as_ref()))
            .collect();

        let calldata = ICurrentCommittee::setCommitteeMembersCall {
            epoch,
            publicKeys: public_keys,
        }
        .abi_encode()
        .into();

        let result = self
            .evm_mut()
            .system_call(
                SystemTx::new(CURRENT_COMMITTEE_ADDRESS, calldata)
                    .with_caller(Address::ZERO)
                    .with_gas_limit(SYSTEM_CALL_GAS_LIMIT),
            )
            .map_err(map_handler_error)?
            .detach();

        if !result.result.status {
            return Err(BlockValidationError::msg("current committee system call failed").into());
        }

        self.inner.commit_pending_state(&result.pending_state);
        Ok(())
    }

    fn apply_post_execution_changes(&mut self) -> Result<(), BlockExecutionError> {
        self.drain_recorder()?;
        self.set_post_execution_block_access_index();
        self.apply_current_committee_system_call()
    }

    /// Starts processing the complete T13+ access list before finishing the replay set and bundle.
    ///
    /// The callback runs only when recording is enabled. Its result must not be published until
    /// this method succeeds: the expiring nonce commitment can still fail validation.
    pub fn finish_with_bal_task<T>(
        mut self,
        start_task: impl FnOnce(Bal) -> T,
    ) -> Result<(BlockExecutionOutput<TempoReceipt>, Option<T>), BlockExecutionError> {
        if !self.evm().config_spec_id().is_t13() {
            return Err(BlockExecutionError::msg(
                "native BAL finalization requires T13",
            ));
        }
        self.apply_post_execution_changes()?;
        let expiring_nonces = mem::take(&mut self.expiring_nonces);
        let elapsed = self.opened.elapsed();
        let commit = self.commit_time;
        let start = std::time::Instant::now();
        let sealed = SealedBlock::seal(self, start_task);
        expiring_nonces.finish()?;
        let seal = start.elapsed();
        let start = std::time::Instant::now();
        let out = sealed.into_output();
        if out.1.is_some() && out.0.result.receipts.len() >= 100 {
            tracing::debug!(target:"engine::tree::bal_execution_path", count=out.0.result.receipts.len(), wall_us=elapsed.as_micros() as u64,commit_us=commit.as_micros() as u64,seal_us=seal.as_micros() as u64,bundle_us=start.elapsed().as_micros() as u64, "BAL phase sample");
        }
        Ok(out)
    }

    /// Selects the EIP-7928 index reserved for post-execution system calls.
    fn set_post_execution_block_access_index(&mut self) {
        if self.evm().state().bal_builder().is_some() {
            // A rejected candidate can leave the index one past the last receipt.
            let index = BlockAccessIndex::from_tx_index(self.receipts().len() as u64);
            self.inner.set_block_access_index(index);
        }
    }

    /// Validates a system transaction.
    ///
    /// Its position in the block is validated by [`Self::validate_tx`].
    pub(crate) fn validate_system_tx(
        &self,
        tx: &TempoTxEnvelope,
    ) -> Result<(), BlockValidationError> {
        let block = self.evm().block();
        let block_number = block.number.to_be_bytes::<32>();
        let to = tx.to().unwrap_or_default();

        // Handle end-of-block system transactions (subblocks signatures only)
        if to.is_zero() {
            if self.evm().config_spec_id().is_t4() {
                return Err(BlockValidationError::msg("subblocks are disabled in T4+"));
            }

            let Some((metadata_input, input_block_number)) = tx.input().split_last_chunk::<32>()
            else {
                return Err(BlockValidationError::msg(
                    "invalid subblocks metadata system transaction",
                ));
            };

            if input_block_number != &block_number {
                return Err(BlockValidationError::msg(
                    "invalid subblocks metadata system transaction",
                ));
            }

            let mut buf = metadata_input;
            let Ok(_) = Vec::<SubBlockMetadata>::decode(&mut buf) else {
                return Err(BlockValidationError::msg(
                    "invalid subblocks metadata system transaction",
                ));
            };

            if !buf.is_empty() {
                return Err(BlockValidationError::msg(
                    "invalid subblocks metadata system transaction",
                ));
            }

            Ok(())
        } else {
            Err(BlockValidationError::msg("invalid system transaction"))
        }
    }

    /// Pre-validate a transaction before execution, returning whether it is a system transaction.
    ///
    /// Reject reserved subblock nonces before T16 and restrict system transactions to explicitly
    /// allowed actions, since they bypass regular block gas limit checks.
    pub(crate) fn validate_tx_pre_execution(
        &self,
        tx: &TempoTxEnvelope,
    ) -> Result<bool, BlockValidationError> {
        if tx.is_system_tx() {
            self.validate_system_tx(tx).map(|()| true)
        } else if !self.evm().config_spec_id().is_t16() && tx.has_sub_block_nonce_key_prefix() {
            Err(BlockValidationError::msg(
                "subblock transactions are not supported",
            ))
        } else {
            Ok(false)
        }
    }

    /// Returns whether `tx` qualifies for the payment lane under the active hardfork.
    ///
    /// T15+: TIP-1045 classification with bounded trailing calldata ([`is_payment_v3`]).
    /// T5+: TIP-1045 classification ([`is_payment_v2`]).
    /// Pre-T5: legacy TIP-20 prefix-only check ([`is_payment_v1`]).
    ///
    /// [`is_payment_v1`]: TempoTxEnvelope::is_payment_v1
    /// [`is_payment_v2`]: TempoTxEnvelope::is_payment_v2
    /// [`is_payment_v3`]: TempoTxEnvelope::is_payment_v3
    pub(crate) fn is_payment(&self, tx: &TempoTxEnvelope) -> bool {
        let spec = self.evm().config_spec_id();
        if spec.is_t15() {
            tx.is_payment_v3()
        } else if spec.is_t5() {
            tx.is_payment_v2()
        } else {
            tx.is_payment_v1()
        }
    }

    /// Returns the section an executed transaction enters at the current position in the block.
    pub(crate) fn validate_tx(
        &self,
        tx_hash: B256,
        is_system_tx: bool,
        is_payment: bool,
        gas_used: u64,
    ) -> Result<BlockSection, BlockValidationError> {
        Self::next_section(
            self.section,
            self.non_shared_gas_left,
            self.non_payment_gas_left,
            tx_hash,
            is_system_tx,
            is_payment,
            gas_used,
        )
    }

    /// Implements [`Self::validate_tx`] over copied section state, so it can run while the inner
    /// executor is borrowed.
    fn next_section(
        section: BlockSection,
        non_shared_gas_left: u64,
        non_payment_gas_left: u64,
        tx_hash: B256,
        is_system_tx: bool,
        is_payment: bool,
        gas_used: u64,
    ) -> Result<BlockSection, BlockValidationError> {
        if is_system_tx {
            // End-of-block system transactions are limited to a single subblocks metadata
            // transaction.
            if matches!(
                section,
                BlockSection::System {
                    seen_subblocks_signatures: true
                }
            ) {
                return Err(BlockValidationError::msg(
                    "duplicate subblocks metadata system transaction",
                ));
            }
            return Ok(BlockSection::System {
                seen_subblocks_signatures: true,
            });
        }

        match section {
            BlockSection::StartOfBlock | BlockSection::NonShared => {
                if gas_used > non_shared_gas_left
                    || (!is_payment && gas_used > non_payment_gas_left)
                {
                    trace!(
                        target: "tempo::block",
                        ?tx_hash,
                        gas_used,
                        "Rejecting: transaction exceeds its gas lane"
                    );
                    return Err(BlockValidationError::msg(
                        "transaction exceeds its gas lane",
                    ));
                }
                Ok(BlockSection::NonShared)
            }
            BlockSection::System { .. } => {
                trace!(target: "tempo::block", ?tx_hash, "Rejecting: regular transaction after system transaction");
                Err(BlockValidationError::msg(
                    "regular transaction can't follow system transaction",
                ))
            }
        }
    }

    // Detached transactions can execute in any order. Check the frozen slot and the
    // parent's replay set against the same ordered prefix as the lane budgets.
    fn check_expiring_nonce(
        &mut self,
        tx_hash: B256,
        entry: &ExpiringNonce,
    ) -> Result<(), BlockExecutionError> {
        let state = self.inner.evm_mut().state_mut();
        self.expiring_nonces.check(tx_hash, entry, |slot| {
            state
                .storage_slot_untracked(
                    &tempo_contracts::precompiles::NONCE_PRECOMPILE_ADDRESS,
                    &slot,
                )
                .map_err(BlockExecutionError::other)
        })
    }

    /// Advances the block section and lane budgets after a transaction was committed.
    fn record_committed_tx(
        &mut self,
        next_section: BlockSection,
        block_gas_used: u64,
        is_payment: bool,
        tx_hash: B256,
        expiring_nonce: Option<ExpiringNonce>,
    ) {
        self.block_gas_used = self.block_gas_used.saturating_add(block_gas_used);
        if let Some(expiring_nonce) = expiring_nonce {
            self.expiring_nonces.record(tx_hash, expiring_nonce);
        }

        self.section = next_section;

        match self.section {
            BlockSection::StartOfBlock => {
                // no gas spending for start-of-block system transactions
            }
            BlockSection::NonShared => {
                // Signed transactions never exceed the lanes; simulations may, and saturate.
                self.non_shared_gas_left = self.non_shared_gas_left.saturating_sub(block_gas_used);
                if !is_payment {
                    self.non_payment_gas_left =
                        self.non_payment_gas_left.saturating_sub(block_gas_used);
                }
            }
            BlockSection::System { .. } => {
                // no gas spending for end-of-block system transactions
            }
        }

        self.replay_state.commit_tx_changes();
    }
}

impl<'a> BlockExecutor for TempoBlockExecutor<'a> {
    type Transaction = TempoTxEnvelope;
    type Receipt = TempoReceipt;
    type Evm = TempoEvm<'a>;
    type TransactionResultWithState = TempoTxResult;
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

        // Consensus rejects proposals without a consensus context, so every proposed block
        // carries a proposer key. Resolved before any system call so reads see parent state.
        if self.evm().config_spec_id().is_t14()
            && let Some(proposer) = self.evm().block().ext.proposer_public_key
        {
            let proposer = B256::from(proposer);
            let spec = self.evm().config_spec_id();
            let number = self.evm().block().number;
            let expected = crate::TempoStateAccess::proposer_fee_recipient(
                self.evm_mut(),
                spec,
                number,
                proposer,
            )
            .map_err(BlockExecutionError::other)?
            .ok_or_else(|| {
                BlockValidationError::msg(format!(
                    "proposer {proposer} has no ValidatorConfigV2 entry"
                ))
            })?;
            let beneficiary = self.evm().block().beneficiary;
            if beneficiary != expected {
                return Err(BlockValidationError::msg(format!(
                    "block beneficiary {beneficiary} does not match proposer fee recipient {expected}"
                ))
                .into());
            }
        }

        self.check_boundary_outcome()?;

        if self.evm().config_spec_id().is_t13() {
            if self.prague_active && !self.evm().block().number.is_zero() {
                let parent_hash = self.inner.context().parent_hash;
                let result = self
                    .evm_mut()
                    .system_call(SystemTx::new(
                        alloy_eips::eip2935::HISTORY_STORAGE_ADDRESS,
                        parent_hash.0.into(),
                    ))
                    .map_err(map_handler_error)?
                    .detach();
                self.inner.commit_pending_state(&result.pending_state);
            }
        } else {
            self.inner.apply_pre_execution_changes()?;
        }

        // Deploy 0xEF marker bytecode to precompiles at their activation hardforks.
        if self.evm().config_spec_id().is_t2() {
            self.deploy_precompile_at_boundary(VALIDATOR_CONFIG_V2_ADDRESS, &[])?;
        }
        if self.evm().config_spec_id().is_t3() {
            self.deploy_precompile_at_boundary(SIGNATURE_VERIFIER_ADDRESS, &[])?;
            self.deploy_precompile_at_boundary(ADDRESS_REGISTRY_ADDRESS, &[])?;
        }
        if self.evm().config_spec_id().is_t5() {
            self.deploy_precompile_at_boundary(TIP20_CHANNEL_RESERVE_ADDRESS, &[])?;
        }
        if self.evm().config_spec_id().is_t6() {
            self.deploy_precompile_at_boundary(RECEIVE_POLICY_GUARD_ADDRESS, &[])?;
        }
        if self.evm().config_spec_id().is_t7() {
            self.deploy_precompile_at_boundary(STORAGE_CREDITS_ADDRESS, &[])?;
        }
        if self.evm().config_spec_id().is_t8() {
            self.deploy_precompile_at_boundary(CURRENT_COMMITTEE_ADDRESS, &[])?;
        }
        if self.evm().config_spec_id().is_t10() {
            self.deploy_zone_factory_at_boundary()?;
        }
        if self.evm().config_spec_id().is_t14() {
            self.deploy_precompile_at_boundary(CONFIGURABLE_ACCOUNT_ADDRESS, &[])?;
        }
        // Chains starting at a runtime-upgrade fork supply its runtime code in genesis. Preserve
        // those allocations (including locally compiled contracts on test chains). Chains that
        // activate the fork later follow the normal runtime upgrade path. Only the newest live
        // runtime set is installed, so older runtimes are never reinstalled over newer ones.
        let runtime_fork = zone_runtime_fork(self.evm().config_spec_id());
        let genesis_spec = self
            .chain_spec
            .tempo_hardfork_at(self.chain_spec.genesis().timestamp);
        if let Some(fork) = runtime_fork
            && runtime_fork != zone_runtime_fork(genesis_spec)
        {
            self.upgrade_zone_runtimes(fork)?;
        }

        Ok(())
    }

    fn receipts(&self) -> &[TempoReceipt] {
        self.inner.receipts()
    }

    fn execute_transaction_without_commit(
        &mut self,
        tx: impl ExecutorTx<Self>,
    ) -> Result<Self::TransactionResultWithState, BlockExecutionError> {
        self.drain_recorder()?;
        let (mut tx_env, recovered) = tx.into_parts();
        // Remove any prewarming-specific context that was added to the tx env.
        tx_env.inner_mut().set_expiring_nonce_idx(None);
        let original = recovered.tx();
        let is_system_tx = self.validate_tx_pre_execution(original)?;
        let tx_hash = *original.tx_hash();
        let tx_type = original.tx_type();
        let is_payment = self.is_payment(original);
        let expiring_nonce = self.expiring_nonces.entry(original, *recovered.signer());
        let inner = self
            .inner
            .execute_transaction_without_commit((tx_env, recovered))?;

        // TIP-1016 enabled: use block_regular_gas_used (excludes state gas) for section
        // validation, matching block gas limit semantics. TIP-1016 disabled: use tx_gas_used.
        let block_gas_used = if self.evm().version().feature(evm2::EvmFeatures::EIP8037) {
            inner.result().result.execution_gas_spent()
        } else {
            inner.result().result.tx_gas_used()
        };

        // Reject before the result is observed; `commit_transaction` derives the section again
        // from the committing executor's state.
        self.validate_tx(tx_hash, is_system_tx, is_payment, block_gas_used)?;
        Ok(TempoTxResult {
            worker_index: self
                .evm()
                .overlay_db()
                .bal_context
                .bal()
                .map(|_| self.evm().state().bal_index()),
            inner,
            tx_type,
            tx_hash,
            is_system_tx,
            is_payment,
            block_gas_used,
            expiring_nonce,
        })
    }

    fn commit_transaction(
        &mut self,
        output: Self::TransactionResultWithState,
    ) -> Result<GasOutput, BlockExecutionError> {
        let start = std::time::Instant::now();
        // EIP-7928 has no account-extension field. Never let a worker read an outdated
        // configurable-account commitment or send such a post-state to the trie.
        let pipelined = !self.streams_state
            && self.evm().config_spec_id().is_t16()
            && output.worker_index
                == Some(BlockAccessIndex::from_tx_index(self.receipts().len() as u64))
            && self.evm().overlay_db().bal_context.bal().is_none();
        if !pipelined {
            self.drain_recorder()?;
        }
        if (self.recorder.is_some() || self.evm().state().bal_builder().is_some())
            && output.changes_account_extension()
        {
            return Err(
                BlockValidationError::msg("account extension changed in a BAL block").into(),
            );
        }
        let TempoTxResult {
            worker_index,
            inner,
            tx_type: _,
            tx_hash,
            is_system_tx,
            is_payment,
            block_gas_used,
            expiring_nonce,
        } = output;

        // The result may have been produced by another executor (e.g. a BAL worker) whose
        // section and lane budgets do not reflect the transactions committed before it.
        let next_section = self.validate_tx(tx_hash, is_system_tx, is_payment, block_gas_used)?;
        if let Some(entry) = &expiring_nonce {
            self.check_expiring_nonce(tx_hash, entry)?;
        }

        let inner = if pipelined
            && let Some(index) = worker_index
            && (self.recorder.is_some() || self.evm().state().bal_builder().is_some())
        {
            if self.recorder.is_none() {
                let mut context = mem::take(&mut self.evm_mut().overlay_db_mut().bal_context);
                let (send, recv) =
                    std::sync::mpsc::sync_channel::<(BlockAccessIndex, PendingState)>(32);
                let mut block_state = mem::take(&mut self.inner.inner.block_state);
                let (forward, states) = std::sync::mpsc::sync_channel::<PendingState>(32);
                let transitions = std::thread::Builder::new()
                    .name("bal-transitions".into())
                    .spawn(move || {
                        for state in states {
                            for changes in state.account_changes() {
                                block_state.commit_account_changes(changes, None);
                            }
                        }
                        block_state
                    })
                    .map_err(BlockExecutionError::other)?;
                let task = std::thread::Builder::new()
                    .name("bal-recorder".into())
                    .spawn(move || {
                        for (index, state) in recv {
                            context.set_bal_index(index);
                            context.commit_pending(&state);
                            if forward.send(state).is_err() {
                                // The failed transition worker is joined in drain_recorder.
                                break;
                            }
                        }
                        context
                    })
                    .map_err(BlockExecutionError::other)?;
                self.recorder = Some(Recorder {
                    send,
                    task,
                    transitions,
                });
            }
            let (mut tx, ty, blob) = inner.into_parts();
            let state = mem::take(&mut tx.pending_state);
            // Keep every write visible to subsequent reads. Only the derived
            // block transitions and access list may trail the live overlay.
            self.evm_mut().overlay_db_mut().commit_pending(&state);
            self.recorder
                .as_ref()
                .expect("recorder started above")
                .send
                .send((index, state))
                .map_err(|_| {
                    BlockExecutionError::other(std::io::Error::other("BAL recorder closed"))
                })?;
            EthTransactionResultWithState::new(tx, ty, blob)
        } else {
            inner
        };
        let gas_output = self.inner.commit_transaction(inner)?;
        self.record_committed_tx(
            next_section,
            block_gas_used,
            is_payment,
            tx_hash,
            expiring_nonce,
        );
        self.commit_time += start.elapsed();
        Ok(gas_output)
    }

    fn execute_transaction_with_commit_condition(
        &mut self,
        tx: impl ExecutorTx<Self>,
        f: impl FnOnce(&TxResult<TempoEvmTypes>, TxStateChanges<'_>) -> CommitChanges,
    ) -> Result<Option<GasOutput>, BlockExecutionError> {
        self.drain_recorder()?;
        let (mut tx_env, recovered) = tx.into_parts();
        // Remove any prewarming-specific context that was added to the tx env.
        tx_env.inner_mut().set_expiring_nonce_idx(None);
        let original = recovered.tx();
        let is_system_tx = self.validate_tx_pre_execution(original)?;
        let tx_hash = *original.tx_hash();
        let is_payment = self.is_payment(original);
        let expiring_nonce = self.expiring_nonces.entry(original, *recovered.signer());
        if let Some(entry) = &expiring_nonce {
            self.check_expiring_nonce(tx_hash, entry)?;
        }
        let use_regular_gas = self.evm().version().feature(evm2::EvmFeatures::EIP8037);
        let (section, non_shared_gas_left, non_payment_gas_left) = (
            self.section,
            self.non_shared_gas_left,
            self.non_payment_gas_left,
        );

        // Validate the section inside the commit condition so the transaction commits in place
        // instead of detaching its state and reattaching it in `commit_transaction`.
        let building_bal = self.evm().state().bal_builder().is_some();
        let mut validated = None;
        let gas_output = self.inner.execute_transaction_with_commit_condition(
            (tx_env, recovered),
            |result, state_changes| {
                if building_bal && changes_account_extension(state_changes) {
                    validated = Some(Err(BlockValidationError::msg(
                        "account extension changed in a BAL block",
                    )));
                    return CommitChanges::No;
                }
                let block_gas_used = if use_regular_gas {
                    result.execution_gas_spent()
                } else {
                    result.tx_gas_used()
                };
                let next_section = Self::next_section(
                    section,
                    non_shared_gas_left,
                    non_payment_gas_left,
                    tx_hash,
                    is_system_tx,
                    is_payment,
                    block_gas_used,
                );
                let commit = if next_section.is_ok() {
                    f(result, state_changes)
                } else {
                    CommitChanges::No
                };
                validated = Some(next_section.map(|section| (section, block_gas_used)));
                commit
            },
        )?;

        let Some(gas_output) = gas_output else {
            return match validated {
                Some(Err(err)) => Err(err.into()),
                _ => Ok(None),
            };
        };
        if let Some(Ok((next_section, block_gas_used))) = validated {
            self.record_committed_tx(
                next_section,
                block_gas_used,
                is_payment,
                tx_hash,
                expiring_nonce,
            );
        }
        Ok(Some(gas_output))
    }

    fn finish_with_block_access_list(
        mut self,
    ) -> Result<(BlockExecutionOutput<TempoReceipt>, Option<BlockAccessList>), BlockExecutionError>
    {
        if self.evm().config_spec_id().is_t13() {
            return self.finish_with_bal_task(BlockAccessList::from);
        }
        self.apply_post_execution_changes()?;
        let expiring_nonces = mem::take(&mut self.expiring_nonces);
        let block_gas_used = self.block_gas_used;
        let use_regular_gas = self.evm().version().feature(evm2::EvmFeatures::EIP8037);
        let (mut output, block_access_list) = self.inner.finish_with_block_access_list()?;

        // TIP-1016 enabled: block header `gas_used` = block_regular_gas_used.
        // State gas is charged to users (in receipts) but exempted from block
        // capacity. block_regular_gas_used is accumulated per-tx as
        // max(total_spent - state_spent, floor) and is independent of refunds.
        //
        // TIP-1016 disabled: use the standard gas_used from the inner executor which equals
        // cumulative_tx_gas_used (total_spent - refunded), matching the original
        // block header semantics.
        if use_regular_gas {
            output.result.gas_used = block_gas_used;
        }

        // Before T16 the set runs in shadow mode next to the ring. From T16 it is authoritative:
        // a sealed block's header root must match, and a payload's set is staged until
        // `TempoBlockAssembler` assembles it and writes its root into the header.
        expiring_nonces.finish()?;
        Ok((output, block_access_list))
    }

    fn into_state(mut self) -> reth_evm::BundleState {
        self.drain_recorder()
            .expect("cannot return incomplete block transitions");
        self.inner.into_state()
    }

    fn evm_mut(&mut self) -> &mut Self::Evm {
        self.inner.evm_mut()
    }

    fn evm(&self) -> &Self::Evm {
        self.inner.evm()
    }

    fn set_state_hook(&mut self, hook: impl FnMut(StateUpdate) + Send + 'static) -> bool {
        self.streams_state = true;
        self.inner.set_state_hook(hook);
        true
    }

    fn validate_transaction_gas_limit(
        &mut self,
        gas_limit: u64,
    ) -> Result<(), BlockExecutionError> {
        self.inner.validate_transaction_gas_limit(gas_limit)
    }

    fn convert_block_access_list(
        block_access_list: &BlockAccessList,
    ) -> Result<Self::BlockAccessList, BlockExecutionError> {
        let start = std::time::Instant::now();
        let result =
            Bal::try_from(block_access_list.as_slice()).map_err(BlockExecutionError::other);
        tracing::debug!(target:"engine::tree::bal_execution_path",convert_us=start.elapsed().as_micros() as u64,"BAL conversion sample");
        result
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
        if let Err(error) = self.drain_recorder() {
            tracing::error!(%error,"failed to finish BAL");
            return None;
        }
        self.inner.take_block_access_list()
    }
}

fn changes_account_extension(state: TxStateChanges<'_>) -> bool {
    state.account_changes().any(|change| {
        change
            .original
            .map(|info| &info.extension)
            .filter(|ext| !ext.is_empty())
            != change
                .current
                .map(|info| &info.extension)
                .filter(|ext| !ext.is_empty())
    })
}

/// Returns the fork whose shared Zone runtimes are live under `spec`, or `None` before T13.
///
/// Like every other fork boundary, this follows the EVM spec, so an out-of-order schedule such as
/// T15 at genesis and T13 later runs the T15 runtimes from genesis.
fn zone_runtime_fork(spec: TempoHardfork) -> Option<TempoHardfork> {
    if spec.is_t15() {
        Some(TempoHardfork::T15)
    } else if spec.is_t14() {
        Some(TempoHardfork::T14)
    } else if spec.is_t13() {
        Some(TempoHardfork::T13)
    } else {
        None
    }
}

/// Finalized T13+ block whose EVM and state-update hook have been dropped.
///
/// Keeps `block_state` private with no mutation methods so post-state cannot be modified once
/// the parallel state-root hook is released.
struct SealedBlock<T> {
    block_state: reth_execution_types::BlockState,
    result: reth_execution_types::BlockExecutionResult<TempoReceipt>,
    block_access_list: Option<T>,
}

impl<T> SealedBlock<T> {
    /// Consumes `executor`, dropping its EVM and state-update hook before returning a frozen
    /// handle that can only materialize `BundleState`.
    fn seal(executor: TempoBlockExecutor<'_>, start_task: impl FnOnce(Bal) -> T) -> Self {
        let block_gas_used = executor.block_gas_used;
        let use_regular_gas = executor.evm().version().feature(evm2::EvmFeatures::EIP8037);
        let mut inner = executor.inner.inner;
        let block_access_list = inner.evm.state_mut().take_bal_builder().map(start_task);
        let gas_used = if use_regular_gas {
            block_gas_used
        } else {
            inner.cumulative_gas_used
        };
        // Moving `block_state` and `receipts` out leaves `inner.evm` and the executor's private
        // `state_update_hook` (a sibling field of `evm`) to drop when this function returns,
        // overlapping state-root finalization with `into_bundle()` in `into_output()`.
        Self {
            block_state: inner.block_state,
            result: reth_execution_types::BlockExecutionResult {
                receipts: inner.receipts,
                requests: Default::default(),
                gas_used,
                blob_gas_used: inner.blob_gas_used,
            },
            block_access_list,
        }
    }

    fn into_output(self) -> (BlockExecutionOutput<TempoReceipt>, Option<T>) {
        (
            BlockExecutionOutput::new(self.result, self.block_state.into_bundle()),
            self.block_access_list,
        )
    }
}

// Test-only methods to set internal state without exposing fields as pub(crate)
#[cfg(test)]
impl TempoBlockExecutor<'_> {
    /// Set the block section for testing section transition logic.
    pub(crate) fn set_section_for_test(&mut self, section: BlockSection) {
        self.section = section;
    }

    /// Get the current section for assertions.
    pub(crate) fn section(&self) -> BlockSection {
        self.section
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        TempoInvalidTransaction,
        expiring_nonces::staged_key,
        test_utils::{TestExecutorBuilder, chainspec_with_general_gas_limit, test_chainspec},
    };
    use alloy_consensus::{SignableTransaction, TxLegacy, transaction::Recovered};
    use alloy_eips::{
        eip2935::{HISTORY_STORAGE_ADDRESS, HISTORY_STORAGE_CODE},
        eip4788::BEACON_ROOTS_ADDRESS,
        eip7002::WITHDRAWAL_REQUEST_PREDEPLOY_ADDRESS,
        eip7251::CONSOLIDATION_REQUEST_PREDEPLOY_ADDRESS,
    };
    use alloy_primitives::{
        Bytes, Keccak256, Log, Signature, TxKind, address, bytes::BytesMut, keccak256,
    };
    use alloy_rlp::Encodable;
    use alloy_signer::SignerSync;
    use alloy_signer_local::PrivateKeySigner;
    use commonware_codec::Encode as _;
    use commonware_cryptography::{Signer, ed25519::PrivateKey};
    use commonware_utils::ordered;
    use evm2::{
        evm::{
            AccountInfo,
            BUILDER_DEPOSIT_REQUEST_ADDRESS as BUILDER_DEPOSIT_REQUEST_PREDEPLOY_ADDRESS,
            BUILDER_EXIT_REQUEST_ADDRESS as BUILDER_EXIT_REQUEST_PREDEPLOY_ADDRESS,
            DynDatabase as _, InMemoryDB,
        },
        interpreter::Host as _,
    };
    use reth_chainspec::{EthChainSpec, EthereumHardfork, ForkCondition};
    use reth_primitives_traits::SignedTransaction;
    use std::{
        collections::HashMap,
        sync::{
            Arc, Mutex,
            atomic::{AtomicBool, Ordering},
        },
    };
    use tempo_chainspec::{TempoChainSpec, TempoHardfork, spec::DEV};
    use tempo_contracts::{
        precompiles::{
            CURRENT_COMMITTEE_ADDRESS, ICurrentCommittee, PATH_USD_ADDRESS, ZONE_FACTORY_ADDRESS,
            ZONE_MESSENGER_ADDRESS, ZONE_PORTAL_IMPL_ADDRESS, ZONE_VERIFIER_ADDRESS,
        },
        zones::{
            T13_ZONE_MESSENGER_RUNTIME, T13_ZONE_PORTAL_RUNTIME, T13_ZONE_VERIFIER_RUNTIME,
            T14_ZONE_PORTAL_RUNTIME, T15_ZONE_PORTAL_RUNTIME, ZONE_MESSENGER_RUNTIME,
            ZONE_PORTAL_RUNTIME, ZONE_VERIFIER_RUNTIME,
        },
    };
    use tempo_dkg_onchain_artifacts::OnchainDkgOutcome;
    use tempo_precompiles::{
        storage::{StorageCtx, hashmap::HashMapStorageProvider},
        test_util::TIP20Setup,
        validator_config_v2::{IValidatorConfigV2, VALIDATOR_NS_ADD, ValidatorConfigV2},
    };
    use tempo_primitives::{
        SubBlockMetadata, TempoSignature, TempoTransaction, TempoTxType,
        subblock::{SubBlockVersion, TEMPO_SUBBLOCK_NONCE_KEY_PREFIX},
        transaction::{
            Call, TEMPO_EXPIRING_NONCE_KEY, calc_gas_balance_spending,
            envelope::TEMPO_SYSTEM_TX_SIGNATURE,
        },
    };
    use test_case::{test_case, test_matrix};

    /// The zone portal, verifier and messenger runtimes of the initial allocation.
    const INITIAL_ZONE_RUNTIMES: [Bytes; 3] = [
        ZONE_PORTAL_RUNTIME,
        ZONE_VERIFIER_RUNTIME,
        ZONE_MESSENGER_RUNTIME,
    ];
    const T13_ZONE_RUNTIMES: [Bytes; 3] = [
        T13_ZONE_PORTAL_RUNTIME,
        T13_ZONE_VERIFIER_RUNTIME,
        T13_ZONE_MESSENGER_RUNTIME,
    ];
    const T14_ZONE_RUNTIMES: [Bytes; 3] = [
        T14_ZONE_PORTAL_RUNTIME,
        T13_ZONE_VERIFIER_RUNTIME,
        T13_ZONE_MESSENGER_RUNTIME,
    ];
    const T15_ZONE_RUNTIMES: [Bytes; 3] = [
        T15_ZONE_PORTAL_RUNTIME,
        T13_ZONE_VERIFIER_RUNTIME,
        T13_ZONE_MESSENGER_RUNTIME,
    ];
    /// `t13Time`, `t14Time` and `t15Time`.
    const FORKS_IN_ORDER: [u64; 3] = [10, 15, 20];
    /// What `--t13-time 200` without `--hardfork` generates.
    const T15_BEFORE_T13: [u64; 3] = [200, 0, 0];

    fn system_calls_chainspec() -> Arc<TempoChainSpec> {
        let mut spec = TempoChainSpec::from_genesis(DEV.genesis().clone());
        spec.inner
            .hardforks
            .insert(EthereumHardfork::Amsterdam, ForkCondition::Timestamp(0));
        Arc::new(spec)
    }

    #[test]
    fn test_system_calls_activation_selects_history_only() {
        let chainspec = system_calls_chainspec();
        let excluded = [
            BEACON_ROOTS_ADDRESS,
            WITHDRAWAL_REQUEST_PREDEPLOY_ADDRESS,
            CONSOLIDATION_REQUEST_PREDEPLOY_ADDRESS,
            BUILDER_DEPOSIT_REQUEST_PREDEPLOY_ADDRESS,
            BUILDER_EXIT_REQUEST_PREDEPLOY_ADDRESS,
        ];
        for fork in [TempoHardfork::T12, TempoHardfork::T13] {
            let mut db = InMemoryDB::default();
            // Every excluded contract writes slot zero if called, then returns no requests.
            let marker = Bytecode::new_raw(alloy_primitives::bytes!("600160005500"));
            for address in excluded {
                db.insert_account_info(&address, AccountInfo::default().with_code(marker.clone()));
            }
            db.insert_account_info(
                &HISTORY_STORAGE_ADDRESS,
                AccountInfo::default().with_code(Bytecode::new_raw(HISTORY_STORAGE_CODE.clone())),
            );
            let mut executor = TestExecutorBuilder {
                parent_hash: B256::repeat_byte(0x42),
                ..Default::default()
            }
            .with_epoch_length(5)
            .with_spec(fork)
            .with_parent_beacon_block_root(B256::ZERO)
            .build(&mut db, &chainspec);

            let streamed = Arc::new(Mutex::new(Vec::new()));
            let hook_states = streamed.clone();
            executor.set_state_hook(move |state| hook_states.lock().unwrap().push(state));
            executor.apply_pre_execution_changes().unwrap();
            let output = executor.finish().unwrap();
            db.commit_source(&reth_execution_types::BundleSource(&output.state));
            let result = output.result;
            assert!(result.requests.is_empty());
            assert!(
                streamed
                    .lock()
                    .unwrap()
                    .iter()
                    .any(|state| state.account(&HISTORY_STORAGE_ADDRESS).is_some())
            );

            assert_eq!(
                db.get_storage(&HISTORY_STORAGE_ADDRESS, &U256::ZERO)
                    .unwrap(),
                U256::from_be_bytes([0x42; 32])
            );
            for address in excluded {
                assert_eq!(
                    db.get_storage(&address, &U256::ZERO).unwrap(),
                    U256::from(u64::from(!fork.is_t13())),
                    "{address} at {fork:?}"
                );
            }
        }
    }

    #[test_matrix([0, 1], [false, true])]
    fn test_system_calls_history_genesis_and_missing_code(block_number: u64, has_code: bool) {
        let chainspec = system_calls_chainspec();
        let mut db = InMemoryDB::default();
        if has_code {
            db.insert_account_info(
                &HISTORY_STORAGE_ADDRESS,
                AccountInfo::default().with_code(Bytecode::new_raw(HISTORY_STORAGE_CODE.clone())),
            );
        }
        let mut executor = TestExecutorBuilder {
            parent_hash: B256::repeat_byte(0x42),
            ..Default::default()
        }
        .with_block_number(block_number)
        .with_epoch_length(5)
        .with_spec(TempoHardfork::T13)
        .build(&mut db, &chainspec);

        // No beacon root or builder code is required, even with Amsterdam active.
        executor.apply_pre_execution_changes().unwrap();
        let output = executor.finish().unwrap();
        db.commit_source(&reth_execution_types::BundleSource(&output.state));
        let result = output.result;
        assert!(result.requests.is_empty());
        assert_eq!(
            db.get_storage(&HISTORY_STORAGE_ADDRESS, &U256::ZERO)
                .unwrap(),
            if has_code && block_number > 0 {
                U256::from_be_bytes([0x42; 32])
            } else {
                U256::ZERO
            }
        );
    }

    #[test]
    fn test_system_calls_history_respects_prague_gate() {
        let mut chainspec = (*system_calls_chainspec()).clone();
        chainspec
            .inner
            .hardforks
            .insert(EthereumHardfork::Prague, ForkCondition::Never);
        let chainspec = Arc::new(chainspec);
        let mut db = InMemoryDB::default();
        db.insert_account_info(
            &HISTORY_STORAGE_ADDRESS,
            AccountInfo::default().with_code(Bytecode::new_raw(HISTORY_STORAGE_CODE.clone())),
        );
        let mut executor = TestExecutorBuilder {
            parent_hash: B256::repeat_byte(0x42),
            ..Default::default()
        }
        .with_epoch_length(5)
        .with_spec(TempoHardfork::T13)
        .build(&mut db, &chainspec);

        executor.apply_pre_execution_changes().unwrap();
        let output = executor.finish().unwrap();
        db.commit_source(&reth_execution_types::BundleSource(&output.state));
        assert_eq!(
            db.get_storage(&HISTORY_STORAGE_ADDRESS, &U256::ZERO)
                .unwrap(),
            U256::ZERO
        );
    }

    // Write slot zero, then revert or halt with an invalid opcode.
    #[test_case(alloy_primitives::bytes!("600160005560006000fd"); "revert")]
    #[test_case(alloy_primitives::bytes!("6001600055fe"); "halt")]
    fn test_system_calls_history_revert_and_halt_are_not_block_errors(code: Bytes) {
        let chainspec = system_calls_chainspec();
        let mut db = InMemoryDB::default();
        db.insert_account_info(
            &HISTORY_STORAGE_ADDRESS,
            AccountInfo::default().with_code(Bytecode::new_raw(code)),
        );
        let mut executor = TestExecutorBuilder::default()
            .with_epoch_length(5)
            .with_spec(TempoHardfork::T13)
            .build(&mut db, &chainspec);

        executor.apply_pre_execution_changes().unwrap();
        let output = executor.finish().unwrap();
        db.commit_source(&reth_execution_types::BundleSource(&output.state));
        let result = output.result;
        assert!(result.receipts.is_empty());
        assert!(result.requests.is_empty());
        assert_eq!(result.gas_used, 0);
        assert_eq!(
            db.get_storage(&HISTORY_STORAGE_ADDRESS, &U256::ZERO)
                .unwrap(),
            U256::ZERO
        );
    }

    #[test]
    fn test_system_calls_finish_preserves_receipts_and_gas() {
        let chainspec = system_calls_chainspec();
        for enabled in [false, true] {
            let mut db = InMemoryDB::default();
            let mut executor = TestExecutorBuilder::default()
                .with_epoch_length(5)
                .with_spec(TempoHardfork::T13)
                .build(&mut db, &chainspec);

            // Exercise detached gas accounting without constructing the unsupported
            // combined TIP-1060/TIP-1016 execution gas schedule.
            let mut version = *executor.evm().version();
            version.features.set(evm2::EvmFeatures::EIP8037, enabled);
            executor.evm_mut().set_execution_config(
                evm2::ExecutionConfig::for_spec_and_version(TempoHardfork::T13, version),
                TempoHardfork::T13,
                crate::tempo_tx_registry(TempoHardfork::T13.into()),
                evm2::evm::precompile::NoPrecompiles::default(),
            );

            let receipt = TempoReceipt {
                tx_type: TempoTxType::Legacy,
                success: true,
                cumulative_gas_used: 30_000,
                logs: vec![Log::default()],
            };
            let detached = EthTransactionResultWithState::new(
                TxResultWithState {
                    result: TxResult::<TempoEvmTypes> {
                        status: true,
                        total_gas_spent: 30_000,
                        state_gas_spent: 10_000,
                        logs: receipt.logs.clone(),
                        ..Default::default()
                    },
                    ..Default::default()
                },
                TempoTxType::Legacy,
                123,
            );
            executor.inner.commit_transaction(detached).unwrap();
            executor.block_gas_used = 20_000;
            let output = executor.finish().unwrap();
            db.commit_source(&reth_execution_types::BundleSource(&output.state));
            let result = output.result;
            assert_eq!(result.receipts, vec![receipt]);
            assert_eq!(result.gas_used, if enabled { 20_000 } else { 30_000 });
            assert_eq!(result.blob_gas_used, 123);
            assert!(result.requests.is_empty());
        }
    }

    #[test]
    fn test_system_calls_finish_preserves_committee_update() {
        let chainspec = system_calls_chainspec();
        let mut db = InMemoryDB::default();
        let mut previous_keys = Vec::new();
        for epoch in [1, 2] {
            let outcome = OnchainDkgOutcome::dealt(epoch, 3);
            let expected_keys = outcome
                .players()
                .iter()
                .map(|key| B256::from_slice(key.as_ref()))
                .collect::<Vec<_>>();
            let mut executor = TestExecutorBuilder::default()
                .with_block_number(epoch * 5 - 1)
                .with_epoch_length(5)
                .with_extra_data(outcome.encode().into())
                .with_spec(TempoHardfork::T13)
                .build(&mut db, &chainspec);

            executor.apply_pre_execution_changes().unwrap();
            let committee = read_current_committee(&mut executor);
            assert_eq!(committee.epoch, epoch - 1);
            assert_eq!(committee.publicKeys, previous_keys);

            let output = executor.finish().unwrap();
            db.commit_source(&reth_execution_types::BundleSource(&output.state));
            let result = output.result;
            assert!(result.receipts.is_empty());
            assert!(result.requests.is_empty());
            assert_eq!(result.gas_used, 0);
            let mut reader = TestExecutorBuilder::default()
                .with_block_number(epoch * 5)
                .with_epoch_length(5)
                .with_spec(TempoHardfork::T13)
                .build(&mut db, &chainspec);
            reader.apply_pre_execution_changes().unwrap();
            let committee = read_current_committee(&mut reader);
            assert_eq!(committee.epoch, outcome.epoch);
            assert_eq!(committee.publicKeys, expected_keys);
            let output = reader.finish().unwrap();
            db.commit_source(&reth_execution_types::BundleSource(&output.state));
            previous_keys = expected_keys;
        }
    }

    #[test]
    fn test_system_calls_disables_rewards_and_dao_only_after_activation() {
        let mut chainspec = (*system_calls_chainspec()).clone();
        chainspec
            .inner
            .hardforks
            .insert(EthereumHardfork::Paris, ForkCondition::Never);
        chainspec
            .inner
            .hardforks
            .insert(EthereumHardfork::Amsterdam, ForkCondition::Never);
        chainspec
            .inner
            .hardforks
            .insert(EthereumHardfork::Dao, ForkCondition::Block(1));
        let chainspec = Arc::new(chainspec);
        let drained = address!("d4fe7bc31cedb7bfb8a345f31e668033056b2728");
        for fork in [TempoHardfork::T12, TempoHardfork::T13] {
            let mut db = InMemoryDB::default();
            db.insert_account_info(
                &drained,
                AccountInfo {
                    balance: U256::from(7),
                    ..Default::default()
                },
            );
            let mut executor = TestExecutorBuilder::default()
                .with_epoch_length(5)
                .with_parent_beacon_block_root(B256::ZERO)
                .with_spec(fork)
                .build(&mut db, &chainspec);

            executor.apply_pre_execution_changes().unwrap();
            let output = executor.finish().unwrap();
            db.commit_source(&reth_execution_types::BundleSource(&output.state));
            assert_eq!(
                db.get_account(&drained)
                    .unwrap()
                    .unwrap_or_default()
                    .balance,
                U256::from(if !fork.is_t13() { 0 } else { 7 })
            );
            assert_eq!(
                db.get_account(&Address::ZERO)
                    .unwrap()
                    .unwrap_or_default()
                    .balance
                    > U256::ZERO,
                !fork.is_t13()
            );
        }
    }

    #[test]
    fn test_system_calls_rejects_withdrawals_and_incentive_overflow() {
        let chainspec = system_calls_chainspec();
        let mut executor = TestExecutorBuilder::default()
            .with_block_number(4)
            .with_epoch_length(5)
            .with_spec(TempoHardfork::T13)
            .with_withdrawals(vec![alloy_eips::eip4895::Withdrawal::default()].into())
            .build(InMemoryDB::default(), &chainspec);
        assert_eq!(
            executor
                .apply_pre_execution_changes()
                .unwrap_err()
                .to_string(),
            "withdrawals are not permitted"
        );
    }

    type Accounts = HashMap<Address, HashMap<U256, U256>>;

    /// Returns the storage of a ValidatorConfigV2 initialized at height 0 with `validator` as its
    /// only active validator, and the next network identity rotation at `rotation_epoch`.
    fn validator_config_v2_accounts(
        validator: &PrivateKey,
        fee_recipient: Address,
        rotation_epoch: Option<u64>,
    ) -> Accounts {
        let mut storage = HashMapStorageProvider::new(1);
        StorageCtx::enter(&mut storage, || -> eyre::Result<()> {
            let owner = Address::repeat_byte(0xAA);
            let validator_address = Address::repeat_byte(0x11);
            let (ingress, egress) = ("192.168.1.1:8000", "192.168.1.1");
            let mut hasher = Keccak256::new();
            hasher.update(1u64.to_be_bytes());
            hasher.update(VALIDATOR_CONFIG_V2_ADDRESS.as_slice());
            hasher.update(validator_address.as_slice());
            hasher.update([ingress.len() as u8]);
            hasher.update(ingress.as_bytes());
            hasher.update([egress.len() as u8]);
            hasher.update(egress.as_bytes());
            hasher.update(fee_recipient.as_slice());
            let signature = validator.sign(VALIDATOR_NS_ADD, hasher.finalize().as_slice());

            let mut config = ValidatorConfigV2::new();
            config.initialize(owner)?;
            config.add_validator(
                owner,
                IValidatorConfigV2::addValidatorCall {
                    validatorAddress: validator_address,
                    publicKey: B256::from_slice(&validator.public_key()),
                    ingress: ingress.to_string(),
                    egress: egress.to_string(),
                    feeRecipient: fee_recipient,
                    signature: signature.encode().to_vec().into(),
                },
            )?;
            if let Some(epoch) = rotation_epoch {
                config.set_network_identity_rotation_epoch(
                    owner,
                    IValidatorConfigV2::setNetworkIdentityRotationEpochCall { epoch },
                )?;
            }
            Ok(())
        })
        .unwrap();
        let mut accounts = Accounts::new();
        for (address, slot, value) in storage.into_storage() {
            accounts.entry(address).or_default().insert(slot, value);
        }
        accounts
    }

    fn db_with_accounts(accounts: &Accounts) -> InMemoryDB {
        let mut db = InMemoryDB::default();
        for (address, storage) in accounts {
            db.insert_account_info(address, AccountInfo::default());
            for (slot, value) in storage {
                db.insert_account_storage(address, slot, value);
            }
        }
        db
    }

    #[test]
    fn test_t15_checks_boundary_dkg_outcome_against_parent_state() {
        let chainspec = system_calls_chainspec();
        let validator = PrivateKey::from_seed(1);
        let players = ordered::Set::from_iter_dedup([validator.public_key()]);
        // With an epoch length of 5, block 4 is the boundary before epoch 1.
        let correct = OnchainDkgOutcome {
            epoch: 1,
            next_players: players,
            is_next_full_dkg: false,
            ..OnchainDkgOutcome::dealt(1, 3)
        };
        let config = |rotation_epoch| {
            db_with_accounts(&validator_config_v2_accounts(
                &validator,
                Address::ZERO,
                rotation_epoch,
            ))
        };
        let proposer = B256::from_slice(&validator.public_key());
        let executor =
            |db: InMemoryDB, fork, block_number, extra_data: Bytes, proposer: Option<B256>| {
                let mut executor = TestExecutorBuilder::default()
                    .with_block_number(block_number)
                    .with_epoch_length(5)
                    .with_extra_data(extra_data)
                    .with_parent_beacon_block_root(B256::ZERO)
                    .with_spec(fork)
                    .build(db, &chainspec);
                let mut block = *executor.evm().block();
                block.ext.proposer_public_key = proposer.map(|key| key.try_into().unwrap());
                executor.evm_mut().set_block(block);
                executor
            };
        let execute =
            |db: InMemoryDB, fork, block_number, extra_data: Bytes, proposer: Option<B256>| {
                executor(db, fork, block_number, extra_data, proposer)
                    .apply_pre_execution_changes()
                    .map_err(|e| e.to_string())
            };
        let run = |db: InMemoryDB, fork, block_number, extra_data: Bytes| {
            execute(db, fork, block_number, extra_data, Some(proposer))
        };
        let full_dkg = OnchainDkgOutcome {
            is_next_full_dkg: true,
            ..correct.clone()
        };
        let wrong_players = OnchainDkgOutcome {
            next_players: OnchainDkgOutcome::dealt(1, 3).next_players,
            ..correct.clone()
        };

        // From T15, the outcome must match the parent state.
        assert_eq!(
            run(config(None), TempoHardfork::T15, 4, correct.encode().into()),
            Ok(())
        );
        assert_eq!(
            run(
                config(Some(1)),
                TempoHardfork::T15,
                4,
                full_dkg.encode().into()
            ),
            Ok(())
        );
        for (rotation_epoch, wrong) in [
            (Some(1), correct.clone()),
            (None, full_dkg),
            (
                None,
                OnchainDkgOutcome {
                    epoch: 2,
                    ..correct.clone()
                },
            ),
            (None, wrong_players.clone()),
        ] {
            let err = run(
                config(rotation_epoch),
                TempoHardfork::T15,
                4,
                wrong.encode().into(),
            )
            .unwrap_err();
            assert!(
                err.starts_with("boundary block DKG outcome does not match the parent state"),
                "{err}"
            );
        }

        // Before T15, consensus checks the outcome, and execution does not.
        assert_eq!(
            run(
                config(None),
                TempoHardfork::T14,
                4,
                wrong_players.encode().into()
            ),
            Ok(())
        );

        // From T15, the outcome must take up all of the extra data.
        let mut trailing = correct.encode().to_vec();
        trailing.push(0);
        assert_eq!(
            run(config(None), TempoHardfork::T15, 4, trailing.clone().into()),
            Err("failed decoding boundary block extra data as DKG outcome: \
                Extra Data: 1 bytes remained in buffer after decoding"
                .to_string())
        );
        assert_eq!(
            run(config(None), TempoHardfork::T14, 4, trailing.into()),
            Ok(())
        );

        // Before ValidatorConfigV2 is initialized, the players came from ValidatorConfig V1.
        // The proposer check rejects such a block first, so this calls the outcome check alone.
        assert!(
            executor(
                InMemoryDB::default(),
                TempoHardfork::T15,
                4,
                wrong_players.encode().into(),
                Some(proposer)
            )
            .check_boundary_outcome()
            .is_ok()
        );

        // Blocks other than the boundary carry no outcome.
        assert_eq!(
            run(config(None), TempoHardfork::T15, 3, Bytes::new()),
            Ok(())
        );

        // Blocks without a consensus context, such as RPC simulations, are not checked.
        assert_eq!(
            execute(config(None), TempoHardfork::T15, 4, Bytes::new(), None),
            Ok(())
        );
        assert_eq!(
            execute(
                config(None),
                TempoHardfork::T15,
                4,
                wrong_players.encode().into(),
                None
            ),
            Ok(())
        );
    }

    #[test]
    fn test_t14_rejects_beneficiary_not_matching_proposer_fee_recipient() {
        let chainspec = system_calls_chainspec();
        let registered = PrivateKey::from_seed(1);
        let registered_key = B256::from_slice(&registered.public_key());
        let unregistered_key = B256::from_slice(&PrivateKey::from_seed(2).public_key());
        let fee_recipient = Address::repeat_byte(0xFE);
        let attacker = Address::repeat_byte(0xBA);

        // Registers `registered` in ValidatorConfigV2 at height 0 with `fee_recipient`.
        let mut storage = HashMapStorageProvider::new(1);
        StorageCtx::enter(&mut storage, || -> eyre::Result<()> {
            let owner = Address::repeat_byte(0xAA);
            let validator_address = Address::repeat_byte(0x11);
            let (ingress, egress) = ("192.168.1.1:8000", "192.168.1.1");
            let mut hasher = Keccak256::new();
            hasher.update(1u64.to_be_bytes());
            hasher.update(VALIDATOR_CONFIG_V2_ADDRESS.as_slice());
            hasher.update(validator_address.as_slice());
            hasher.update([ingress.len() as u8]);
            hasher.update(ingress.as_bytes());
            hasher.update([egress.len() as u8]);
            hasher.update(egress.as_bytes());
            hasher.update(fee_recipient.as_slice());
            let signature = registered.sign(VALIDATOR_NS_ADD, hasher.finalize().as_slice());

            let mut config = ValidatorConfigV2::new();
            config.initialize(owner)?;
            config.add_validator(
                owner,
                IValidatorConfigV2::addValidatorCall {
                    validatorAddress: validator_address,
                    publicKey: registered_key,
                    ingress: ingress.to_string(),
                    egress: egress.to_string(),
                    feeRecipient: fee_recipient,
                    signature: signature.encode().to_vec().into(),
                },
            )?;
            Ok(())
        })
        .unwrap();
        let mut accounts = HashMap::<Address, HashMap<U256, U256>>::new();
        for (address, slot, value) in storage.into_storage() {
            accounts.entry(address).or_default().insert(slot, value);
        }

        let pre_execution = |fork, proposer: B256, beneficiary| {
            let mut db = InMemoryDB::default();
            for (address, storage) in &accounts {
                db.insert_account_info(address, AccountInfo::default());
                for (slot, value) in storage {
                    db.insert_account_storage(address, slot, value);
                }
            }
            let mut executor = TestExecutorBuilder::default()
                .with_block_number(2)
                .with_spec(fork)
                .build(db, &chainspec);
            let mut block = *executor.evm().block();
            block.beneficiary = beneficiary;
            block.ext.proposer_public_key = Some(proposer.try_into().unwrap());
            executor.evm_mut().set_block(block);
            executor
                .apply_pre_execution_changes()
                .map_err(|e| e.to_string())
        };

        assert_eq!(
            pre_execution(TempoHardfork::T14, registered_key, fee_recipient),
            Ok(())
        );
        assert_eq!(
            pre_execution(TempoHardfork::T14, registered_key, attacker),
            Err(format!(
                "block beneficiary {attacker} does not match proposer fee recipient {fee_recipient}"
            ))
        );
        // A proposer without a V2 record is rejected regardless of the beneficiary.
        assert_eq!(
            pre_execution(TempoHardfork::T14, unregistered_key, Address::ZERO),
            Err(format!(
                "proposer {unregistered_key} has no ValidatorConfigV2 entry"
            ))
        );
        assert_eq!(
            pre_execution(TempoHardfork::T13, registered_key, attacker),
            Ok(())
        );
    }

    #[test]
    fn test_system_calls_skips_ethereum_deposit_parsing() {
        let chainspec = system_calls_chainspec();
        for fork in [TempoHardfork::T12, TempoHardfork::T13] {
            let mut db = InMemoryDB::default();
            let mut executor = TestExecutorBuilder::default()
                .with_epoch_length(5)
                .with_spec(fork)
                .build(&mut db, &chainspec);

            let receipt = TempoReceipt {
                tx_type: TempoTxType::Legacy,
                success: true,
                cumulative_gas_used: 0,
                logs: vec![Log::new_unchecked(
                    chainspec.deposit_contract().unwrap().address,
                    vec![keccak256("DepositEvent(bytes,bytes,bytes,bytes,bytes)")],
                    Bytes::new(),
                )],
            };
            executor
                .inner
                .commit_transaction(EthTransactionResultWithState::new(
                    TxResultWithState {
                        result: TxResult::<TempoEvmTypes> {
                            status: true,
                            logs: receipt.logs.clone(),
                            ..Default::default()
                        },
                        ..Default::default()
                    },
                    TempoTxType::Legacy,
                    0,
                ))
                .unwrap();
            if !fork.is_t13() {
                assert!(matches!(
                    executor.finish(),
                    Err(BlockExecutionError::Validation(
                        BlockValidationError::DepositRequestDecode(_)
                    ))
                ));
            } else {
                let output = executor.finish().unwrap();
                db.commit_source(&reth_execution_types::BundleSource(&output.state));
                let result = output.result;
                assert!(result.requests.is_empty());
                assert_eq!(result.receipts, vec![receipt]);
            }
        }
    }

    fn create_legacy_tx() -> TempoTxEnvelope {
        let tx = TxLegacy {
            chain_id: Some(1),
            nonce: 0,
            gas_price: 1,
            gas_limit: 21000,
            to: TxKind::Call(Address::ZERO),
            value: U256::ZERO,
            input: Bytes::new(),
        };
        TempoTxEnvelope::Legacy(tx.into_signed(Signature::test_signature()))
    }

    /// Creates a non-payment transaction result as produced by a speculative executor.
    fn create_precomputed_result(is_system_tx: bool, block_gas_used: u64) -> TempoTxResult {
        TempoTxResult {
            worker_index: None,
            tx_type: TempoTxType::Legacy,
            tx_hash: B256::ZERO,
            inner: EthTransactionResultWithState::new(
                TxResultWithState {
                    result: TxResult::<TempoEvmTypes> {
                        status: true,
                        total_gas_spent: block_gas_used,
                        ..Default::default()
                    },
                    ..Default::default()
                },
                TempoTxType::Legacy,
                0,
            ),
            is_system_tx,
            is_payment: false,
            block_gas_used,
            expiring_nonce: None,
        }
    }

    fn create_tip20_empty_calldata_tx() -> TempoTxEnvelope {
        let tx = TxLegacy {
            chain_id: Some(1),
            nonce: 0,
            gas_price: 1,
            gas_limit: 21000,
            to: TxKind::Call(PATH_USD_ADDRESS),
            value: U256::ZERO,
            input: Bytes::new(),
        };
        TempoTxEnvelope::Legacy(tx.into_signed(Signature::test_signature()))
    }

    fn read_current_committee(
        executor: &mut TempoBlockExecutor<'_>,
    ) -> ICurrentCommittee::getCommitteeMembersReturn {
        let result = executor
            .evm_mut()
            .system_call(SystemTx::new(
                CURRENT_COMMITTEE_ADDRESS,
                ICurrentCommittee::getCommitteeMembersCall {}
                    .abi_encode()
                    .into(),
            ))
            .unwrap();
        assert!(
            result.result().status,
            "getCommitteeMembers failed: {result:?}"
        );
        ICurrentCommittee::getCommitteeMembersCall::abi_decode_returns(&result.result().output)
            .unwrap()
    }

    #[test]
    fn test_build_receipt() {
        let builder = TempoReceiptBuilder;
        let tx = create_legacy_tx();
        let logs = vec![Log::new_unchecked(
            Address::ZERO,
            vec![B256::ZERO],
            Bytes::new(),
        )];
        let result = TxResult::<TempoEvmTypes> {
            status: true,
            total_gas_spent: 21000,
            logs,
            ..Default::default()
        };

        let cumulative_gas_used = 21000;

        let receipt = builder.build_receipt::<TempoEvmTypes>(ReceiptBuilderCtx {
            tx_type: tx.tx_type(),
            result,
            cumulative_gas_used,
        });

        assert_eq!(receipt.tx_type, TempoTxType::Legacy);
        assert!(receipt.success);
        assert_eq!(receipt.cumulative_gas_used, 21000);
        assert_eq!(receipt.logs.len(), 1);
        assert_eq!(receipt.logs[0].address, Address::ZERO);
    }

    #[test]
    fn test_validate_system_tx() {
        let chainspec = test_chainspec();
        let mut db = InMemoryDB::default();
        let executor = TestExecutorBuilder::default().build(&mut db, &chainspec);

        let signer = PrivateKey::from_seed(0);
        let metadata = vec![create_subblock_metadata(&signer)];
        let input = create_system_tx_input(metadata, 1);
        let system_tx = create_system_tx(chainspec.chain_id(), input);

        let result = executor.validate_system_tx(&system_tx);
        assert!(
            result.is_ok(),
            "validate_system_tx failed: {:?}",
            result.err()
        );
    }

    fn create_system_tx_input(metadata: Vec<SubBlockMetadata>, block_number: u64) -> Bytes {
        let mut input = BytesMut::new();
        metadata.encode(&mut input);
        input.extend_from_slice(&U256::from(block_number).to_be_bytes::<32>());
        input.freeze().into()
    }

    fn create_system_tx(chain_id: u64, input: Bytes) -> TempoTxEnvelope {
        TempoTxEnvelope::Legacy(
            TxLegacy {
                chain_id: Some(chain_id),
                nonce: 0,
                gas_price: 0,
                gas_limit: 0,
                to: TxKind::Call(Address::ZERO),
                value: U256::ZERO,
                input,
            }
            .into_signed(TEMPO_SYSTEM_TX_SIGNATURE),
        )
    }

    fn create_subblock_metadata(signer: &PrivateKey) -> SubBlockMetadata {
        SubBlockMetadata {
            version: SubBlockVersion::V1,
            validator: B256::from_slice(&signer.public_key()),
            fee_recipient: Address::ZERO,
            // Historical replay decodes the signature but does not verify it.
            signature: Bytes::from(vec![0; 64]),
        }
    }

    #[test]
    fn test_validate_tx_duplicate_subblocks_system_tx() {
        let chainspec = test_chainspec();
        let mut db = InMemoryDB::default();
        let executor = TestExecutorBuilder::default()
            .with_section(BlockSection::System {
                seen_subblocks_signatures: true,
            })
            .build(&mut db, &chainspec);

        let signer = PrivateKey::from_seed(0);
        let metadata = vec![create_subblock_metadata(&signer)];
        let input = create_system_tx_input(metadata, 1);
        let system_tx = create_system_tx(chainspec.chain_id(), input);

        executor.validate_system_tx(&system_tx).unwrap();
        let result = executor.validate_tx(*system_tx.tx_hash(), true, false, 0);
        assert!(result.is_err());
        assert_eq!(
            result.unwrap_err().to_string(),
            "duplicate subblocks metadata system transaction"
        );
    }

    #[test]
    fn test_execute_transaction_rejects_section_before_commit() {
        let chainspec = test_chainspec();
        let mut db = InMemoryDB::default();
        let mut executor = TestExecutorBuilder::default()
            .with_section(BlockSection::NonShared)
            .build(&mut db, &chainspec);

        let signer = PrivateKey::from_seed(0);
        let input = create_system_tx_input(vec![create_subblock_metadata(&signer)], 1);
        let system_tx = create_system_tx(chainspec.chain_id(), input);

        executor
            .execute_transaction(Recovered::new_unchecked(system_tx.clone(), Address::ZERO))
            .unwrap();
        assert_eq!(executor.receipts().len(), 1);
        assert_eq!(
            executor.section,
            BlockSection::System {
                seen_subblocks_signatures: true
            }
        );

        let err = executor
            .execute_transaction(Recovered::new_unchecked(system_tx, Address::ZERO))
            .unwrap_err();
        assert_eq!(
            err.to_string(),
            "duplicate subblocks metadata system transaction"
        );
        assert_eq!(executor.receipts().len(), 1);
    }

    #[test]
    fn test_restored_executor_state_matches_in_block_execution() {
        let chainspec = test_chainspec();
        let signer = PrivateKey::from_seed(0);
        let input = create_system_tx_input(vec![create_subblock_metadata(&signer)], 1);
        let system_tx = create_system_tx(chainspec.chain_id(), input);

        let mut db = InMemoryDB::default();
        let mut in_block = TestExecutorBuilder::default()
            .with_section(BlockSection::NonShared)
            .build(&mut db, &chainspec);
        let start = in_block.executor_state();
        in_block
            .execute_transaction(Recovered::new_unchecked(system_tx.clone(), Address::ZERO))
            .unwrap();
        let end = in_block.executor_state();
        let receipts = in_block.receipts().to_vec();

        let mut db = InMemoryDB::default();
        let mut restored = TestExecutorBuilder::default().build(&mut db, &chainspec);
        for section in [
            BlockSection::StartOfBlock,
            BlockSection::NonShared,
            BlockSection::System {
                seen_subblocks_signatures: false,
            },
            BlockSection::System {
                seen_subblocks_signatures: true,
            },
        ] {
            let state = ExecutorState {
                section,
                non_shared_gas_left: 11,
                non_payment_gas_left: 12,
                reserved: ReservedZero,
                block_gas_used: 14,
                cumulative_gas_used: 15,
                blob_gas_used: 16,
            };
            restored.with_executor_state(state);
            assert_eq!(restored.executor_state(), state);
        }
        assert_ne!(restored.executor_state(), start);

        restored.with_executor_state(start);
        assert_eq!(restored.executor_state(), start);
        restored
            .execute_transaction(Recovered::new_unchecked(system_tx, Address::ZERO))
            .unwrap();
        assert_eq!(restored.executor_state(), end);
        assert_eq!(restored.receipts(), receipts.as_slice());
    }

    #[test]
    fn worker_commit_rebuilds_the_same_bal_across_a_serial_tail() {
        let spec = chainspec_with_general_gas_limit(&test_chainspec(), 5_000_000);
        let execute = |parallel: bool| {
            let mut db = InMemoryDB::default();
            let mut executor = TestExecutorBuilder::default()
                .with_spec(TempoHardfork::T16)
                .with_parent_beacon_block_root(B256::ZERO)
                .build(&mut db, &spec);
            executor.enable_block_access_list_builder();
            executor.apply_pre_execution_changes().unwrap();
            for i in 0..65u64 {
                let mut result = create_precomputed_result(false, 21000)
                    .try_rebase(|pending| {
                        pending.insert_account(
                            Address::ZERO,
                            Some(Default::default()),
                            Some(Default::default()),
                        );
                        pending.insert_storage(
                            Address::ZERO,
                            U256::ONE,
                            U256::from(i),
                            U256::from(i + 1),
                        );
                        pending.insert_storage(
                            Address::ZERO,
                            U256::from(i + 10),
                            U256::ZERO,
                            U256::ZERO,
                        );
                        Some(())
                    })
                    .unwrap();
                if parallel && i < 64 {
                    result.worker_index = Some(BlockAccessIndex::from_tx_index(i));
                }
                executor.commit_transaction(result).unwrap();
                assert_eq!(executor.recorder.is_some(), parallel && i < 64);
                assert_eq!(
                    executor.evm().overlay_db().cache.storage[&Address::ZERO].slots[&U256::ONE],
                    U256::from(i + 1)
                );
            }
            let bal = executor.take_block_access_list().unwrap();
            (
                executor.receipts().to_vec(),
                executor.executor_state(),
                bal,
                executor.into_state(),
            )
        };
        assert_eq!(execute(true), execute(false));
    }

    #[test]
    fn t16_expiring_nonce_prefix_matches_bal_execution() -> eyre::Result<()> {
        let spec = TempoHardfork::T16;
        let chainspec = chainspec_with_general_gas_limit(&test_chainspec(), 5_000_000);
        let signer = PrivateKeySigner::random();
        let gas_price = 1_000_000_000u128;
        let mut txs = Vec::new();
        // Cross the inline replay-set threshold before transferring the prefix.
        for nonce in 0..6 {
            let tx = TempoTransaction {
                chain_id: chainspec.chain_id(),
                fee_token: Some(PATH_USD_ADDRESS),
                max_fee_per_gas: gas_price,
                nonce_key: TEMPO_EXPIRING_NONCE_KEY,
                nonce,
                valid_before: std::num::NonZeroU64::new(30),
                calls: vec![Call::new(Address::with_last_byte(4), Bytes::new())],
                gas_limit: 500_000,
                ..Default::default()
            };
            let signature = signer.sign_hash_sync(&tx.signature_hash())?;
            let tx = TempoTxEnvelope::AA(tx.into_signed(TempoSignature::from(signature)));
            txs.push(tx.try_into_recovered().unwrap());
        }
        let sets = ExpiringNonceSets::default();
        sets.insert(B256::ZERO, 0, sets.empty().for_block(true));
        let make_executor = || {
            let mut db = InMemoryDB::default();
            db.insert_account_info(
                &STORAGE_CREDITS_ADDRESS,
                AccountInfo::default().with_nonce(1),
            );
            db.insert_account_info(&signer.address(), AccountInfo::default().with_nonce(1));
            let mut executor = TestExecutorBuilder::default()
                .with_spec(spec)
                .with_epoch_length(100)
                .with_expiring_nonce_sets(sets.clone())
                .build(db, &chainspec);
            let mut block = *executor.evm().block();
            block.beneficiary = Address::repeat_byte(3);
            block.basefee = U256::from(gas_price);
            let evm = executor.evm_mut();
            evm.set_block(block);
            StorageCtx::enter_evm_without_tip1060_accounting(evm, || {
                TIP20Setup::path_usd(signer.address())
                    .with_mint(signer.address(), U256::from(1_000_000))
                    .apply()
            })
            .unwrap();
            evm.state_mut().commit_transaction();
            evm.state_mut().clear_transaction_state();
            executor
        };

        let mut serial = make_executor();
        serial.enable_block_access_list_builder();
        let timestamp = serial.evm().block().timestamp.to::<u64>();
        let hashes = txs
            .iter()
            .map(|tx| *tx.inner().tx_hash())
            .collect::<Vec<_>>();
        let key = staged_key(B256::ZERO, timestamp, &hashes);
        for tx in &txs {
            serial.execute_transaction(tx.clone())?;
        }
        let entries = serial.expiring_nonces.entries().to_vec();
        assert_eq!(entries.len(), txs.len());
        let expected = serial.finish_with_block_access_list()?;
        assert!(expected.0.receipts.iter().all(|receipt| receipt.success));
        let root = sets.staged_root(key).unwrap();
        assert!(sets.promote(key, || B256::repeat_byte(1)));

        let mut scratch = make_executor();
        scratch.enable_block_access_list_builder();
        let mut prefix = scratch.prepare_execution();
        for tx in &txs[..5] {
            scratch.swap_execution(&mut prefix);
            let result = scratch.execute_transaction_without_commit(tx.clone())?;
            assert_eq!(
                result.validator_fee(),
                calc_gas_balance_spending(result.result().tx_gas_used(), gas_price)
            );
            scratch.commit_transaction(result)?;
            scratch.swap_execution(&mut prefix);
            assert!(scratch.expiring_nonces.entries().is_empty());
        }
        let mut proposer = make_executor();
        proposer.swap_execution(&mut prefix);
        let before = proposer.executor_state();
        let duplicate = scratch.execute_transaction_without_commit(txs[0].clone())?;
        let err = proposer.commit_transaction(duplicate).unwrap_err();
        let BlockExecutionError::Validation(BlockValidationError::InvalidTx { hash, error }) = err
        else {
            panic!("expected an invalid transaction, got {err:?}");
        };
        assert_eq!(hash, hashes[0]);
        assert_eq!(
            TempoInvalidTransaction::from_invalid_tx_error(error.as_ref()),
            Some(&TempoInvalidTransaction::ExpiringNonceReplay)
        );
        assert_eq!(proposer.executor_state(), before);
        assert_eq!(proposer.receipts().len(), 5);
        proposer.execute_transaction(txs[5].clone())?;
        assert_eq!(proposer.expiring_nonces.entries(), entries);
        let actual = std::thread::scope(|scope| {
            let (output, worker) = proposer
                .finish_with_bal_task(|list| scope.spawn(move || BlockAccessList::from(list)))?;
            Ok::<_, BlockExecutionError>((output, worker.map(|task| task.join().unwrap())))
        })?;
        assert_eq!(actual, expected);
        assert_eq!(sets.staged_root(key), Some(root));

        // The engine can construct a worker before the canonical executor. Only the latter
        // should consume recovery's prepared trie, even if the parent is pruned meanwhile.
        let hash = B256::repeat_byte(2);
        let ctx = TempoBlockExecutionCtx {
            inner: scratch.inner.context().clone(),
            general_gas_limit: 5_000_000,
            shared_gas_limit: 10_000_000,
            consensus_context: None,
            block_hash: Some(hash),
            expiring_nonce_root: Some(root),
        };
        let job = sets
            .prepare_speculative(hash, B256::ZERO, timestamp, spec, txs.len(), &[Some(30); 6])
            .unwrap();
        for (i, tx) in txs.iter().enumerate().rev() {
            job.recovered(i, tx.inner(), tx.signer());
        }
        let sealed =
            || BlockExpiringNonces::new(Some(sets.clone()), &ctx, 1, timestamp, spec, false);
        let mut worker = make_executor();
        worker.expiring_nonces = sealed();
        worker.set_block_access_list(Arc::new(TempoBlockExecutor::convert_block_access_list(
            expected.1.as_ref().unwrap(),
        )?));
        let mut validator = make_executor();
        validator.expiring_nonces = sealed();
        validator.enable_block_access_list_builder();
        sets.prune_finalized(1, hash);
        assert!(!sets.contains(B256::ZERO));
        for (i, tx) in txs.iter().enumerate() {
            worker.set_block_access_index(BlockAccessIndex::from_tx_index(i as u64));
            let result = worker.execute_transaction_without_commit(tx.clone())?;
            validator.validate_transaction_gas_limit(tx.gas_limit())?;
            validator.commit_transaction(result)?;
        }
        assert!(worker.expiring_nonces.entries().is_empty());
        assert!(validator.recorder.is_some());
        assert_eq!(validator.finish_with_block_access_list()?, expected);
        assert_eq!(sets.authoritative(hash).unwrap().root(), root);
        Ok(())
    }

    #[test]
    fn moving_a_prepared_prefix_preserves_receipts_lane_limits_and_bal() {
        let spec = chainspec_with_general_gas_limit(&test_chainspec(), 50_000);
        let mut db = InMemoryDB::default();
        let mut scratch = TestExecutorBuilder::default()
            .with_parent_beacon_block_root(B256::ZERO)
            .build(&mut db, &spec);
        scratch.enable_block_access_list_builder();
        scratch.apply_pre_execution_changes().unwrap();
        let start = scratch.executor_state();
        let mut prefix = scratch.prepare_execution();
        for i in 0..2 {
            let result = create_precomputed_result(false, 21_000)
                .try_rebase(|pending| {
                    pending.insert_account(
                        Address::ZERO,
                        Some(Default::default()),
                        Some(Default::default()),
                    );
                    pending.insert_storage(
                        Address::ZERO,
                        U256::ONE,
                        U256::from(i),
                        U256::from(i + 1),
                    );
                    Some(())
                })
                .unwrap();
            scratch.swap_execution(&mut prefix);
            scratch.commit_transaction(result).unwrap();
            scratch.swap_execution(&mut prefix);
            assert!(scratch.receipts().is_empty());
            assert_eq!(scratch.executor_state(), start);
        }
        let mut db = InMemoryDB::default();
        let mut proposer = TestExecutorBuilder::default()
            .with_parent_beacon_block_root(B256::ZERO)
            .build(&mut db, &spec);
        proposer.enable_block_access_list_builder();
        proposer.apply_pre_execution_changes().unwrap();
        proposer.swap_execution(&mut prefix);
        assert_eq!(proposer.receipts().len(), 2);
        assert_eq!(proposer.receipts()[1].cumulative_gas_used, 42_000);
        assert_eq!(proposer.non_payment_gas_left, 8_000);
        assert_eq!(
            proposer.evm().overlay_db().cache.storage[&Address::ZERO].slots[&U256::ONE],
            U256::from(2)
        );
        let bal = proposer.evm().state().bal_builder().unwrap();
        assert_eq!(
            bal.accounts[&Address::ZERO].storage.storage[&U256::ONE]
                .changes
                .len(),
            2
        );
        assert_eq!(
            proposer
                .commit_transaction(create_precomputed_result(false, 21_000))
                .unwrap_err()
                .to_string(),
            "transaction exceeds its gas lane"
        );
        assert_eq!(proposer.receipts().len(), 2);
    }

    #[test]
    fn test_executor_state_serde_rejects_unknown_section() {
        let state = ExecutorState {
            section: BlockSection::System {
                seen_subblocks_signatures: true,
            },
            non_shared_gas_left: 1,
            non_payment_gas_left: 2,
            reserved: ReservedZero,
            block_gas_used: 4,
            cumulative_gas_used: 5,
            blob_gas_used: 6,
        };
        let mut json = serde_json::to_value(state).unwrap();
        assert_eq!(json["section"], 4);
        assert_eq!(
            serde_json::from_value::<ExecutorState>(json.clone()).unwrap(),
            state
        );

        assert_eq!(json["reserved"], 0);

        // 2 was the removed gas incentive section.
        for id in [2, 5] {
            let mut unknown = json.clone();
            unknown["section"] = id.into();
            let err = serde_json::from_value::<ExecutorState>(unknown).unwrap_err();
            assert!(
                err.to_string()
                    .contains("expected a block section id of 0, 1, 3 or 4"),
                "{err}"
            );
        }

        json["reserved"] = 1.into();
        let err = serde_json::from_value::<ExecutorState>(json).unwrap_err();
        assert!(
            err.to_string()
                .contains("expected zero in the removed gas incentive counter"),
            "{err}"
        );
    }

    #[test]
    fn test_validate_system_tx_invalid_sublocks_metadata() {
        let chainspec = test_chainspec();
        let mut db = InMemoryDB::default();
        let executor = TestExecutorBuilder::default().build(&mut db, &chainspec);

        let mut input = BytesMut::new();
        input.extend_from_slice(&[0xff, 0xff, 0xff]); // Invalid RLP
        input.extend_from_slice(B256::with_last_byte(1).as_slice());
        let system_tx = create_system_tx(chainspec.chain_id(), input.freeze().into());

        let result = executor.validate_system_tx(&system_tx);
        assert!(result.is_err());
        assert_eq!(
            result.unwrap_err().to_string(),
            "invalid subblocks metadata system transaction"
        );
    }

    #[test]
    fn test_validate_system_tx_invalid_system_tx() {
        let chainspec = test_chainspec();
        let mut db = InMemoryDB::default();
        let executor = TestExecutorBuilder::default().build(&mut db, &chainspec);

        // Create system tx with non-zero `to` address
        let system_tx = TempoTxEnvelope::Legacy(
            TxLegacy {
                chain_id: Some(chainspec.chain_id()),
                nonce: 0,
                gas_price: 0,
                gas_limit: 0,
                to: TxKind::Call(Address::repeat_byte(0x01)), // Non-zero address
                value: U256::ZERO,
                input: Bytes::new(),
            }
            .into_signed(TEMPO_SYSTEM_TX_SIGNATURE),
        );

        let result = executor.validate_system_tx(&system_tx);
        assert!(result.is_err());
        assert_eq!(
            result.unwrap_err().to_string(),
            "invalid system transaction"
        );
    }

    #[test]
    fn test_validate_system_tx_rejects_metadata_tx_in_t4() {
        let chainspec = DEV.clone();
        let mut db = InMemoryDB::default();
        let executor = TestExecutorBuilder::default()
            .with_spec(TempoHardfork::T4)
            .build(&mut db, &chainspec);

        let signer = PrivateKey::from_seed(0);
        let metadata = vec![create_subblock_metadata(&signer)];
        let input = create_system_tx_input(metadata, 1);
        let system_tx = create_system_tx(chainspec.chain_id(), input);

        let result = executor.validate_system_tx(&system_tx);
        assert!(result.is_err());
        assert_eq!(
            result.unwrap_err().to_string(),
            "subblocks are disabled in T4+"
        );
    }

    #[test]
    fn test_is_payment_uses_v2_from_t5() {
        let tx = create_tip20_empty_calldata_tx();
        assert!(
            tx.is_payment_v1(),
            "pre-T5 prefix check accepts TIP-20 target"
        );
        assert!(
            !tx.is_payment_v2(),
            "T5 classifier rejects empty calldata per TIP-1045"
        );

        let chainspec = test_chainspec();
        let mut db = InMemoryDB::default();
        let pre_t5_executor = TestExecutorBuilder::default().build(&mut db, &chainspec);
        assert!(pre_t5_executor.is_payment(&tx));

        let chainspec = DEV.clone();
        let mut db = InMemoryDB::default();
        let t5_executor = TestExecutorBuilder::default()
            .with_spec(TempoHardfork::T5)
            .build(&mut db, &chainspec);
        assert!(!t5_executor.is_payment(&tx));
    }

    #[test]
    fn test_validate_tx() {
        let chainspec = test_chainspec();
        let mut db = InMemoryDB::default();
        let executor = TestExecutorBuilder::default().build(&mut db, &chainspec);

        // Test regular transaction in StartOfBlock section goes to NonShared
        let tx = create_legacy_tx();
        let result = executor.validate_tx(*tx.tx_hash(), false, executor.is_payment(&tx), 21_000);
        assert!(result.is_ok());
        assert_eq!(result.unwrap(), BlockSection::NonShared);
    }

    fn create_subblock_tx() -> TempoTxEnvelope {
        let mut nonce_bytes = [0u8; 32];
        nonce_bytes[0] = TEMPO_SUBBLOCK_NONCE_KEY_PREFIX;
        nonce_bytes[1..16].fill(0xff);

        let tx = TempoTransaction {
            chain_id: 1,
            calls: vec![Call::new(Address::ZERO, Bytes::new())],
            gas_limit: 21000,
            nonce_key: U256::from_be_bytes(nonce_bytes),
            max_fee_per_gas: 1,
            max_priority_fee_per_gas: 1,
            ..Default::default()
        };

        let signature = TempoSignature::from(Signature::test_signature());
        TempoTxEnvelope::AA(tx.into_signed(signature))
    }

    #[test]
    fn test_subblock_nonce_rejected_before_execution_and_commit() {
        let chainspec = DEV.clone();
        for spec in [TempoHardfork::T3, TempoHardfork::T4, TempoHardfork::T15] {
            let mut db = InMemoryDB::default();
            let mut executor = TestExecutorBuilder::default()
                .with_spec(spec)
                .build(&mut db, &chainspec);
            let tx = create_subblock_tx();
            // Precomputed execution results must pass the same pre-execution validation.
            assert_eq!(
                executor
                    .validate_tx_pre_execution(&tx)
                    .unwrap_err()
                    .to_string(),
                "subblock transactions are not supported"
            );
            let recovered = Recovered::new_unchecked(tx, Address::ZERO);
            let err = executor.execute_transaction(recovered).unwrap_err();
            assert!(
                matches!(&err, BlockExecutionError::Validation(_)),
                "{err:?}"
            );
            assert_eq!(err.to_string(), "subblock transactions are not supported");
        }
    }

    #[test]
    fn test_subblock_nonce_allowed_from_t16() {
        let chainspec = DEV.clone();
        let mut db = InMemoryDB::default();
        let executor = TestExecutorBuilder::default()
            .with_spec(TempoHardfork::T16)
            .build(&mut db, &chainspec);
        let tx = create_subblock_tx();
        assert!(!executor.validate_tx_pre_execution(&tx).unwrap());
    }

    #[test]
    fn test_validate_tx_regular_tx_follow_system_tx() {
        let chainspec = test_chainspec();
        let mut db = InMemoryDB::default();

        // Set section to System
        let executor = TestExecutorBuilder::default()
            .with_section(BlockSection::System {
                seen_subblocks_signatures: false,
            })
            .build(&mut db, &chainspec);

        // Try to validate a regular tx
        let tx = create_legacy_tx();
        let result = executor.validate_tx(*tx.tx_hash(), false, executor.is_payment(&tx), 21_000);
        assert!(result.is_err());
        assert_eq!(
            result.unwrap_err().to_string(),
            "regular transaction can't follow system transaction"
        );
    }

    #[test]
    fn test_commit_transaction() {
        let chainspec = test_chainspec();
        let mut db = InMemoryDB::default();
        let mut executor = TestExecutorBuilder::default()
            .with_parent_beacon_block_root(B256::ZERO)
            .build(&mut db, &chainspec);

        // Apply pre-execution changes first
        executor.apply_pre_execution_changes().unwrap();

        let tx = create_legacy_tx();
        let output = TempoTxResult {
            worker_index: None,
            tx_type: TempoTxType::Legacy,
            tx_hash: B256::ZERO,
            inner: EthTransactionResultWithState::new(
                TxResultWithState {
                    result: TxResult::<TempoEvmTypes> {
                        status: true,
                        total_gas_spent: 21000,
                        ..Default::default()
                    },
                    ..Default::default()
                },
                tx.tx_type(),
                0,
            ),
            is_system_tx: false,
            is_payment: false,
            block_gas_used: 21000,
            expiring_nonce: None,
        };

        let gas_output = executor.commit_transaction(output).unwrap();

        assert_eq!(gas_output.tx_gas_used(), 21000);
        assert_eq!(executor.section(), BlockSection::NonShared);
    }

    /// A result computed against a stale executor must not bypass lane gas limits.
    #[test]
    fn test_commit_transaction_revalidates_stale_lane_section() {
        let chainspec = chainspec_with_general_gas_limit(&test_chainspec(), 30_000);
        let mut db = InMemoryDB::default();
        let mut executor = TestExecutorBuilder::default()
            .with_parent_beacon_block_root(B256::ZERO)
            .build(&mut db, &chainspec);
        executor.apply_pre_execution_changes().unwrap();

        executor
            .commit_transaction(create_precomputed_result(false, 21_000))
            .unwrap();
        assert_eq!(executor.section(), BlockSection::NonShared);
        assert_eq!(executor.non_payment_gas_left, 9_000);

        // A speculative executor with untouched lane budgets would accept this transaction,
        // but the remaining non-payment budget can no longer fit it.
        assert_eq!(
            executor
                .commit_transaction(create_precomputed_result(false, 21_000))
                .unwrap_err()
                .to_string(),
            "transaction exceeds its gas lane"
        );
        assert_eq!(executor.section(), BlockSection::NonShared);
        assert_eq!(executor.non_payment_gas_left, 9_000);
    }

    #[test]
    fn test_commit_transaction_rejects_stale_regular_section_after_system_tx() {
        let chainspec = test_chainspec();
        let mut db = InMemoryDB::default();
        let mut executor = TestExecutorBuilder::default()
            .with_parent_beacon_block_root(B256::ZERO)
            .with_section(BlockSection::System {
                seen_subblocks_signatures: false,
            })
            .build(&mut db, &chainspec);

        let err = executor
            .commit_transaction(create_precomputed_result(false, 21_000))
            .unwrap_err();
        assert_eq!(
            err.to_string(),
            "regular transaction can't follow system transaction"
        );
        assert!(executor.receipts().is_empty());
    }

    #[test]
    fn test_commit_transaction_rejects_stale_duplicate_subblocks_metadata() {
        let chainspec = test_chainspec();
        let mut db = InMemoryDB::default();
        let mut executor = TestExecutorBuilder::default()
            .with_parent_beacon_block_root(B256::ZERO)
            .with_section(BlockSection::System {
                seen_subblocks_signatures: true,
            })
            .build(&mut db, &chainspec);

        let err = executor
            .commit_transaction(create_precomputed_result(true, 0))
            .unwrap_err();
        assert_eq!(
            err.to_string(),
            "duplicate subblocks metadata system transaction"
        );
        assert!(executor.receipts().is_empty());
    }

    #[test]
    fn test_current_committee_system_call_writes_boundary_outcome() {
        let chainspec = test_chainspec();
        let mut db = InMemoryDB::default();
        let outcome = OnchainDkgOutcome::dealt(42, 3);
        let expected_public_keys = outcome
            .players()
            .iter()
            .map(|key| B256::from_slice(key.as_ref()))
            .collect::<Vec<_>>();

        let mut executor = TestExecutorBuilder::default()
            .with_block_number(4)
            .with_epoch_length(5)
            .with_extra_data(outcome.encode().into())
            .with_spec(TempoHardfork::T8)
            .build(&mut db, &chainspec);
        executor
            .deploy_precompile_at_boundary(CURRENT_COMMITTEE_ADDRESS, &[])
            .unwrap();

        executor.apply_current_committee_system_call().unwrap();

        let committee = read_current_committee(&mut executor);
        assert_eq!(committee.epoch, outcome.epoch);
        assert_eq!(committee.publicKeys, expected_public_keys);
    }

    #[test]
    fn bal_task_requires_native_finalization() {
        let chainspec = test_chainspec();
        let mut executor = TestExecutorBuilder::default()
            .with_spec(TempoHardfork::T12)
            .with_epoch_length(100)
            .build(InMemoryDB::default(), &chainspec);
        executor.enable_block_access_list_builder();
        let err = executor
            .finish_with_bal_task(|_| panic!("unexpected BAL"))
            .unwrap_err();
        assert_eq!(
            err.to_string(),
            BlockExecutionError::msg("native BAL finalization requires T13").to_string()
        );
    }

    #[test]
    fn disabled_bal_skips_the_task() {
        let chainspec = test_chainspec();
        let executor = TestExecutorBuilder::default()
            .with_spec(TempoHardfork::T15)
            .with_epoch_length(100)
            .build(InMemoryDB::default(), &chainspec);
        let (_, task) = executor
            .finish_with_bal_task(|_| panic!("unexpected BAL"))
            .unwrap();
        assert!(task.is_none());
    }

    #[test_case(TempoHardfork::T8)]
    #[test_case(TempoHardfork::T16)]
    fn test_current_committee_bal_writes_use_post_execution_index(fork: TempoHardfork) {
        let chainspec = test_chainspec();
        let mut db = InMemoryDB::default();
        let outcome = OnchainDkgOutcome::dealt(42, 3);
        let sets = ExpiringNonceSets::default();
        sets.insert(B256::ZERO, 3, sets.empty().for_block(fork.is_t16()));
        let mut executor = TestExecutorBuilder::default()
            .with_block_number(4)
            .with_epoch_length(5)
            .with_extra_data(outcome.encode().into())
            .with_spec(fork)
            .with_expiring_nonce_sets(sets)
            .build(&mut db, &chainspec);
        executor
            .deploy_precompile_at_boundary(CURRENT_COMMITTEE_ADDRESS, &[])
            .unwrap();
        executor.enable_block_access_list_builder();

        executor
            .commit_transaction(TempoTxResult {
                worker_index: None,
                inner: EthTransactionResultWithState::new(
                    TxResultWithState {
                        result: TxResult::<TempoEvmTypes> {
                            status: true,
                            total_gas_spent: 21_000,
                            ..Default::default()
                        },
                        ..Default::default()
                    },
                    TempoTxType::Legacy,
                    0,
                ),
                tx_type: TempoTxType::Legacy,
                tx_hash: B256::ZERO,
                is_system_tx: false,
                is_payment: false,
                block_gas_used: 21_000,
                expiring_nonce: None,
            })
            .unwrap();

        // A candidate was executed at the next index but did not make it into the block.
        executor.set_block_access_index(BlockAccessIndex::from_tx_index(1));
        let (_, block_access_list) = executor.finish_with_block_access_list().unwrap();
        let committee_changes = block_access_list
            .unwrap()
            .into_iter()
            .find(|account| account.address == CURRENT_COMMITTEE_ADDRESS)
            .expect("committee account must be present in the block access list");
        let storage_changes = committee_changes
            .storage_changes
            .iter()
            .flat_map(|slot| &slot.changes)
            .collect::<Vec<_>>();

        assert!(!storage_changes.is_empty());
        assert!(
            storage_changes
                .iter()
                .all(|change| { change.block_access_index == BlockAccessIndex::new(2) })
        );
    }

    #[test]
    fn test_current_committee_system_call_skips_non_boundary_block() {
        let chainspec = test_chainspec();
        let mut db = InMemoryDB::default();
        let mut executor = TestExecutorBuilder::default()
            .with_block_number(3)
            .with_epoch_length(5)
            .with_extra_data(Bytes::from_static(&[0xff]))
            .with_spec(TempoHardfork::T8)
            .build(&mut db, &chainspec);
        executor
            .deploy_precompile_at_boundary(CURRENT_COMMITTEE_ADDRESS, &[])
            .unwrap();

        executor.apply_current_committee_system_call().unwrap();

        let committee = read_current_committee(&mut executor);
        assert_eq!(committee.epoch, 0);
        assert!(committee.publicKeys.is_empty());
    }

    #[test]
    fn test_current_committee_system_call_rejects_invalid_boundary_extra_data() {
        let chainspec = test_chainspec();
        for fork in [TempoHardfork::T8, TempoHardfork::T13] {
            let mut db = InMemoryDB::default();
            let executor = TestExecutorBuilder::default()
                .with_block_number(4)
                .with_epoch_length(5)
                .with_extra_data(Bytes::from_static(&[0xff]))
                .with_spec(fork)
                .build(&mut db, &chainspec);

            let err = executor.finish().err().unwrap();
            insta::allow_duplicates! {
                insta::assert_snapshot!(err.to_string(), @"failed decoding boundary block extra data as DKG outcome: Unexpected End-of-Buffer: Not enough bytes remaining to read data");
            }
        }
    }

    #[test]
    fn test_finish() {
        let chainspec = test_chainspec();
        let mut db = InMemoryDB::default();
        let executor = TestExecutorBuilder::default().build(&mut db, &chainspec);

        let result = executor.finish();
        assert!(result.is_ok());
    }

    #[test]
    fn test_finish_t4_without_metadata_passes_when_incentive_gas_is_zero() {
        let chainspec = DEV.clone();
        let mut db = InMemoryDB::default();
        let mut executor = TestExecutorBuilder::default()
            .with_parent_beacon_block_root(B256::ZERO)
            .with_spec(TempoHardfork::T4)
            .build(&mut db, &chainspec);
        executor.apply_pre_execution_changes().unwrap();

        assert!(executor.finish().is_ok());
    }

    /// A signed transaction that overflows a gas lane is rejected when it executes, on every
    /// fork, not after the rest of the block ran.
    #[test_matrix([TempoHardfork::T3, TempoHardfork::T4])]
    fn test_rejects_general_lane_overflow_on_every_fork(hardfork: TempoHardfork) {
        let chainspec = chainspec_with_general_gas_limit(&test_chainspec(), 30_000);
        let tx = create_legacy_tx();
        let hash = *tx.tx_hash();

        let mut db = InMemoryDB::default();
        let executor = TestExecutorBuilder::default()
            .with_spec(hardfork)
            .build(&mut db, &chainspec);
        assert_eq!(
            executor
                .validate_tx(hash, false, false, 30_001)
                .unwrap_err()
                .to_string(),
            "transaction exceeds its gas lane"
        );
        // Payments use the non-shared budget, not the general lane.
        assert_eq!(
            executor.validate_tx(hash, false, true, 30_001).unwrap(),
            BlockSection::NonShared
        );
    }

    /// Committing a result that overflows the general lane fails, even when it was produced by
    /// an executor that does not check the lanes before commit.
    #[test]
    fn test_commit_rejects_general_lane_overflow() {
        let chainspec = chainspec_with_general_gas_limit(&test_chainspec(), 30_000);
        let mut db = InMemoryDB::default();
        let mut executor = TestExecutorBuilder::default()
            .with_parent_beacon_block_root(B256::ZERO)
            .with_spec(TempoHardfork::T4)
            .build(&mut db, &chainspec);
        executor.apply_pre_execution_changes().unwrap();
        assert_eq!(
            executor
                .commit_transaction(create_precomputed_result(false, 30_001))
                .unwrap_err()
                .to_string(),
            "transaction exceeds its gas lane"
        );
    }

    /// The general lane budget comes from the chain spec, not the execution context.
    #[test]
    fn test_general_lane_limit_from_chain_spec() {
        let chainspec = chainspec_with_general_gas_limit(&test_chainspec(), 1_000);
        let mut db = InMemoryDB::default();
        let executor = TestExecutorBuilder::default().build(&mut db, &chainspec);
        assert_eq!(executor.non_payment_gas_left, 1_000);
    }

    #[test]
    fn test_commit_transaction_tracks_total_cumulative_gas() {
        let chainspec = test_chainspec();
        let mut db = InMemoryDB::default();
        let mut executor = TestExecutorBuilder::default()
            .with_parent_beacon_block_root(B256::ZERO)
            .build(&mut db, &chainspec);

        executor.apply_pre_execution_changes().unwrap();

        let tx = create_legacy_tx();
        let output = TempoTxResult {
            worker_index: None,
            tx_type: TempoTxType::Legacy,
            tx_hash: B256::ZERO,
            inner: EthTransactionResultWithState::new(
                TxResultWithState {
                    result: TxResult::<TempoEvmTypes> {
                        status: true,
                        total_gas_spent: 21000,
                        ..Default::default()
                    },
                    ..Default::default()
                },
                tx.tx_type(),
                0,
            ),
            is_system_tx: false,
            is_payment: false,
            block_gas_used: 21000,
            expiring_nonce: None,
        };

        let gas_output = executor.commit_transaction(output).unwrap();

        // With zero storage creation gas, execution gas equals total gas
        assert_eq!(gas_output.tx_gas_used(), 21000);
    }

    #[test]
    fn test_cumulative_gas_accumulates_across_transactions() {
        let chainspec = test_chainspec();
        let mut db = InMemoryDB::default();
        let mut executor = TestExecutorBuilder::default()
            .with_parent_beacon_block_root(B256::ZERO)
            .build(&mut db, &chainspec);

        executor.apply_pre_execution_changes().unwrap();

        // Commit first transaction (21000 gas)
        let tx1 = create_legacy_tx();
        let output1 = TempoTxResult {
            worker_index: None,
            tx_type: TempoTxType::Legacy,
            tx_hash: B256::ZERO,
            inner: EthTransactionResultWithState::new(
                TxResultWithState {
                    result: TxResult::<TempoEvmTypes> {
                        status: true,
                        total_gas_spent: 21000,
                        ..Default::default()
                    },
                    ..Default::default()
                },
                tx1.tx_type(),
                0,
            ),
            is_system_tx: false,
            is_payment: false,
            block_gas_used: 21000,
            expiring_nonce: None,
        };
        executor.commit_transaction(output1).unwrap();

        // Commit second transaction (50000 gas)
        let tx2 = create_legacy_tx();
        let output2 = TempoTxResult {
            worker_index: None,
            tx_type: TempoTxType::Legacy,
            tx_hash: B256::ZERO,
            inner: EthTransactionResultWithState::new(
                TxResultWithState {
                    result: TxResult::<TempoEvmTypes> {
                        status: true,
                        total_gas_spent: 50000,
                        ..Default::default()
                    },
                    ..Default::default()
                },
                tx2.tx_type(),
                0,
            ),
            is_system_tx: false,
            is_payment: false,
            block_gas_used: 50000,
            expiring_nonce: None,
        };
        executor.commit_transaction(output2).unwrap();

        // Receipts should have cumulative total gas (tracked by inner executor)
        let receipts = executor.receipts();
        assert_eq!(receipts[0].cumulative_gas_used, 21000);
        assert_eq!(receipts[1].cumulative_gas_used, 71000);
    }

    #[test]
    fn test_finish_returns_execution_gas_for_block_header() {
        let chainspec = test_chainspec();
        let mut db = InMemoryDB::default();
        let mut executor = TestExecutorBuilder::default()
            .with_parent_beacon_block_root(B256::ZERO)
            .with_section(BlockSection::NonShared)
            .build(&mut db, &chainspec);

        executor.apply_pre_execution_changes().unwrap();

        // Manually set state to simulate a committed transaction (no state gas)
        executor
            .commit_transaction(TempoTxResult {
                worker_index: None,
                tx_type: TempoTxType::Legacy,
                tx_hash: B256::ZERO,
                inner: EthTransactionResultWithState::new(
                    TxResultWithState {
                        result: TxResult::<TempoEvmTypes> {
                            status: true,
                            total_gas_spent: 21000,
                            ..Default::default()
                        },
                        ..Default::default()
                    },
                    TempoTxType::Legacy,
                    0,
                ),
                is_system_tx: false,
                is_payment: false,
                block_gas_used: 21000,
                expiring_nonce: None,
            })
            .unwrap();

        let result = executor.finish().unwrap();
        // Block header gas_used = block_regular_gas_used
        assert_eq!(result.gas_used, 21000);
    }

    #[test]
    fn test_non_shared_gas_uses_execution_gas_only() {
        let chainspec = test_chainspec();
        let mut db = InMemoryDB::default();
        let mut executor = TestExecutorBuilder::default()
            .with_parent_beacon_block_root(B256::ZERO)
            .build(&mut db, &chainspec);

        executor.apply_pre_execution_changes().unwrap();

        let initial_non_shared = executor.non_shared_gas_left;

        let tx = create_legacy_tx();
        let output = TempoTxResult {
            worker_index: None,
            tx_type: TempoTxType::Legacy,
            tx_hash: B256::ZERO,
            inner: EthTransactionResultWithState::new(
                TxResultWithState {
                    result: TxResult::<TempoEvmTypes> {
                        status: true,
                        total_gas_spent: 50_000,
                        ..Default::default()
                    },
                    ..Default::default()
                },
                tx.tx_type(),
                0,
            ),
            is_system_tx: false,
            is_payment: false,
            block_gas_used: 50_000,
            expiring_nonce: None,
        };
        executor.commit_transaction(output).unwrap();

        assert_eq!(executor.non_shared_gas_left, initial_non_shared - 50_000);
    }

    /// T4: payment lane gas accounting must exclude state gas and use
    /// block_regular_gas_used semantics (no refunds, no state gas).
    #[test]
    fn test_t4_non_shared_gas_excludes_state_gas() {
        let chainspec = Arc::new(TempoChainSpec::from_genesis(DEV.genesis().clone()));
        let mut db = InMemoryDB::default();
        let mut executor = TestExecutorBuilder::default()
            .with_parent_beacon_block_root(B256::ZERO)
            .with_amsterdam_eip8037_enabled(true)
            .build(&mut db, &chainspec);

        executor.apply_pre_execution_changes().unwrap();

        let initial_non_shared = executor.non_shared_gas_left;
        let initial_non_payment = executor.non_payment_gas_left;

        // tx with total_gas_spent=300k, state_gas=100k
        // block_regular_gas_used = max(300k - 100k, 0) = 200k
        // tx_gas_used = max(300k - 0_refund, 0) = 300k
        let tx = create_legacy_tx();
        let output = TempoTxResult {
            worker_index: None,
            tx_type: TempoTxType::Legacy,
            tx_hash: B256::ZERO,
            inner: EthTransactionResultWithState::new(
                TxResultWithState {
                    result: TxResult::<TempoEvmTypes> {
                        status: true,
                        total_gas_spent: 300_000,
                        state_gas_spent: 100_000,
                        ..Default::default()
                    },
                    ..Default::default()
                },
                tx.tx_type(),
                0,
            ),
            is_system_tx: false,
            is_payment: false,
            block_gas_used: 200_000,
            expiring_nonce: None,
        };
        executor.commit_transaction(output).unwrap();

        // non_shared_gas_left should decrease by regular gas (200k), not total (300k)
        assert_eq!(
            executor.non_shared_gas_left,
            initial_non_shared - 200_000,
            "T4: non_shared_gas_left should exclude state gas"
        );
        assert_eq!(
            executor.non_payment_gas_left,
            initial_non_payment - 200_000,
            "T4: non_payment_gas_left should exclude state gas"
        );
    }

    #[test]
    fn test_apply_pre_execution_deploys_validator_v2_code() {
        // Dev chainspec has t2Time: 0, so T2 is active at any timestamp.
        let chainspec = Arc::new(TempoChainSpec::from_genesis(DEV.genesis().clone()));
        let mut db = InMemoryDB::default();
        let mut executor = TestExecutorBuilder::default()
            .with_parent_beacon_block_root(B256::ZERO)
            .with_spec(TempoHardfork::T2)
            .build(&mut db, &chainspec);

        executor.apply_pre_execution_changes().unwrap();
        let info = executor
            .evm()
            .state()
            .overlay_db()
            .account_info(&VALIDATOR_CONFIG_V2_ADDRESS)
            .unwrap();
        assert!(!info.is_empty_code_hash());
    }

    #[test]
    fn test_apply_pre_execution_deploys_signature_verifier_code() {
        // Dev chainspec has t3Time: 0, so T3 is active at any timestamp.
        let chainspec = Arc::new(TempoChainSpec::from_genesis(DEV.genesis().clone()));
        let mut db = InMemoryDB::default();
        let mut executor = TestExecutorBuilder::default()
            .with_parent_beacon_block_root(B256::ZERO)
            .with_spec(TempoHardfork::T3)
            .build(&mut db, &chainspec);

        executor.apply_pre_execution_changes().unwrap();
        let info = executor
            .evm()
            .state()
            .overlay_db()
            .account_info(&SIGNATURE_VERIFIER_ADDRESS)
            .unwrap();
        assert!(!info.is_empty_code_hash());
    }

    #[test]
    fn test_apply_pre_execution_deploys_guard_code() {
        // Dev chainspec has t6Time: 0, so T6 is active at any timestamp.
        let chainspec = Arc::new(TempoChainSpec::from_genesis(DEV.genesis().clone()));
        let mut db = InMemoryDB::default();
        let mut executor = TestExecutorBuilder::default()
            .with_parent_beacon_block_root(B256::ZERO)
            .with_spec(TempoHardfork::T6)
            .build(&mut db, &chainspec);

        executor.apply_pre_execution_changes().unwrap();
        let info = executor
            .evm()
            .state()
            .overlay_db()
            .account_info(&RECEIVE_POLICY_GUARD_ADDRESS)
            .unwrap();
        assert!(!info.is_empty_code_hash());
    }

    #[test]
    fn test_pre_t3_does_not_deploy_signature_verifier_code() {
        // Moderato does not have T4 active (no t3Time set), so the code should NOT be deployed.
        let chainspec = test_chainspec();
        let mut db = InMemoryDB::default();
        let mut executor = TestExecutorBuilder::default()
            .with_parent_beacon_block_root(B256::ZERO)
            .build(&mut db, &chainspec);

        executor.apply_pre_execution_changes().unwrap();
        let info = executor
            .evm()
            .state()
            .overlay_db()
            .account_info(&SIGNATURE_VERIFIER_ADDRESS);
        assert!(
            info.is_none_or(|info| info.is_empty_code_hash()),
            "SignatureVerifier code should not be deployed before T3"
        );
    }

    #[test]
    fn test_deploy_precompile_at_boundary_dispatches_state_hook() {
        let chainspec = test_chainspec();
        let mut db = InMemoryDB::default();
        let mut executor = TestExecutorBuilder::default()
            .with_parent_beacon_block_root(B256::ZERO)
            .build(&mut db, &chainspec);

        let hook_calls = Arc::new(Mutex::new(Vec::new()));
        let hook_calls_clone = hook_calls.clone();
        executor.set_state_hook(move |state| hook_calls_clone.lock().unwrap().push(state));

        let addr = Address::with_last_byte(0xff);
        executor.deploy_precompile_at_boundary(addr, &[]).unwrap();

        // Verify code was deployed.
        let info = executor
            .evm()
            .state()
            .overlay_db()
            .account_info(&addr)
            .unwrap();
        assert!(!info.is_empty_code_hash());

        // Verify the state hook was called exactly once with the correct address.
        let calls = hook_calls.lock().unwrap();
        assert_eq!(calls.len(), 1, "state hook should be called exactly once");
        assert!(
            calls[0].account(&addr).is_some(),
            "state hook should contain the deployed address"
        );
        assert_eq!(
            calls[0].account(&addr).unwrap().original.clone(),
            Default::default(),
            "state hook account should preserve original_info"
        );
    }

    #[test]
    fn test_deploy_precompile_at_boundary_preserves_existing_original_info() {
        let chainspec = test_chainspec();
        let mut db = InMemoryDB::default();
        let addr = Address::with_last_byte(0xfe);
        let original_info = AccountInfo {
            balance: U256::from(42),
            nonce: 7,
            ..Default::default()
        };
        db.insert_account_info(&addr, original_info.clone());

        let mut executor = TestExecutorBuilder::default()
            .with_parent_beacon_block_root(B256::ZERO)
            .build(&mut db, &chainspec);

        let hook_calls = Arc::new(Mutex::new(Vec::new()));
        let hook_calls_clone = hook_calls.clone();
        executor.set_state_hook(move |state| hook_calls_clone.lock().unwrap().push(state));

        executor.deploy_precompile_at_boundary(addr, &[]).unwrap();

        let calls = hook_calls.lock().unwrap();
        assert_eq!(calls.len(), 1, "state hook should be called exactly once");
        assert_eq!(
            calls[0].account(&addr).unwrap().original.clone(),
            Some(original_info),
            "state hook account should preserve existing original_info"
        );
    }

    #[test]
    fn t13_at_genesis_preserves_zone_runtimes() {
        // Use the actual genesis timestamp, not just t13Time == 0.
        for (genesis_timestamp, activation) in [(0, 0), (100, 50), (100, 100)] {
            let mut genesis = DEV.genesis().clone();
            genesis.timestamp = genesis_timestamp;
            genesis
                .config
                .extra_fields
                .insert_value("t13Time".into(), activation)
                .unwrap();
            for fork in ["t14Time", "t15Time", "t16Time"] {
                genesis
                    .config
                    .extra_fields
                    .insert(fork.into(), serde_json::Value::Null);
            }
            let chainspec = Arc::new(TempoChainSpec::from_genesis(genesis));
            let mut db = InMemoryDB::default();
            let mut expected = Vec::new();
            for (index, address) in [
                ZONE_FACTORY_ADDRESS,
                ZONE_PORTAL_IMPL_ADDRESS,
                ZONE_VERIFIER_ADDRESS,
                ZONE_MESSENGER_ADDRESS,
            ]
            .into_iter()
            .enumerate()
            {
                let code = Bytecode::new_raw(Bytes::from(vec![0x00, index as u8]));
                let info = AccountInfo {
                    balance: U256::from(42),
                    nonce: 7,
                    code_hash: code.hash_slow(),
                    code: Some(code),
                    ..Default::default()
                };
                db.insert_account_info(&address, info.clone());
                db.insert_account_storage(&address, &U256::from(9), &U256::from(123));
                expected.push((address, info));
            }
            for block_number in [1, 2] {
                let mut executor = TestExecutorBuilder::default()
                    .with_spec(TempoHardfork::T13)
                    .with_block_number(block_number)
                    .with_parent_beacon_block_root(B256::ZERO)
                    .build(&mut db, &chainspec);
                let mut block = *executor.evm().block();
                block.timestamp = U256::from(genesis_timestamp + block_number);
                executor.evm_mut().set_block(block);
                executor.apply_pre_execution_changes().unwrap();
                for (address, info) in &expected {
                    assert_eq!(
                        &executor
                            .evm_mut()
                            .state_mut()
                            .account_info_untracked(address)
                            .unwrap()
                            .unwrap(),
                        info
                    );
                    assert_eq!(
                        executor
                            .evm_mut()
                            .sload(address, &U256::from(9), false)
                            .unwrap()
                            .value,
                        U256::from(123)
                    );
                }
            }
        }
    }

    #[test_case(u64::MAX, u64::MAX, 10, INITIAL_ZONE_RUNTIMES)]
    #[test_case(10, u64::MAX, 9, INITIAL_ZONE_RUNTIMES)]
    #[test_case(10, u64::MAX, 10, T13_ZONE_RUNTIMES)]
    #[test_case(10, u64::MAX, 11, T13_ZONE_RUNTIMES)]
    #[test_case(10, 10, 10, T14_ZONE_RUNTIMES)]
    #[test_case(5, 10, 10, T14_ZONE_RUNTIMES)]
    #[test_case(5, 10, 9, T13_ZONE_RUNTIMES)]
    fn zone_runtime_upgrade_activates_at_boundaries(
        t13_activation: u64,
        t14_activation: u64,
        timestamp: u64,
        expected_runtimes: [Bytes; 3],
    ) {
        let mut genesis = DEV.genesis().clone();
        for fork in ["t15Time", "t16Time"] {
            genesis
                .config
                .extra_fields
                .insert(fork.into(), serde_json::Value::Null);
        }
        for (key, activation) in [("t13Time", t13_activation), ("t14Time", t14_activation)] {
            genesis
                .config
                .extra_fields
                .insert_value(key.into(), activation)
                .unwrap();
        }
        let chainspec = Arc::new(TempoChainSpec::from_genesis(genesis));
        let mut db = InMemoryDB::default();
        let mut executor = TestExecutorBuilder::default()
            .with_spec(if timestamp >= t14_activation {
                TempoHardfork::T14
            } else if timestamp >= t13_activation {
                TempoHardfork::T13
            } else {
                TempoHardfork::T12
            })
            .with_parent_beacon_block_root(B256::ZERO)
            .build(&mut db, &chainspec);
        let mut block = *executor.evm().block();
        block.timestamp = U256::from(timestamp);
        executor.evm_mut().set_block(block);
        executor.apply_pre_execution_changes().unwrap();
        for (address, expected) in [
            ZONE_PORTAL_IMPL_ADDRESS,
            ZONE_VERIFIER_ADDRESS,
            ZONE_MESSENGER_ADDRESS,
        ]
        .into_iter()
        .zip(expected_runtimes)
        {
            let overlay = executor.evm().state().overlay_db();
            let info = overlay.account_info(&address).unwrap();
            let installed = &overlay.cache.contracts[&info.code_hash];
            assert_eq!(installed.original_bytes(), expected);
        }
    }

    #[test_case(FORKS_IN_ORDER, 14, TempoHardfork::T13, T13_ZONE_RUNTIMES)]
    #[test_case(FORKS_IN_ORDER, 15, TempoHardfork::T14, T14_ZONE_RUNTIMES)]
    #[test_case(FORKS_IN_ORDER, 19, TempoHardfork::T14, T14_ZONE_RUNTIMES)]
    #[test_case(FORKS_IN_ORDER, 20, TempoHardfork::T15, T15_ZONE_RUNTIMES)]
    #[test_case(FORKS_IN_ORDER, 21, TempoHardfork::T15, T15_ZONE_RUNTIMES)]
    // The spec is T15 from genesis, whose allocations supply the T15 runtimes, so the
    // executor never upgrades the runtimes it finds, even once T13's own time passes.
    #[test_case(T15_BEFORE_T13, 199, TempoHardfork::T15, INITIAL_ZONE_RUNTIMES)]
    #[test_case(T15_BEFORE_T13, 200, TempoHardfork::T15, INITIAL_ZONE_RUNTIMES)]
    fn zone_runtime_upgrade_activates_at_t15(
        schedule: [u64; 3],
        timestamp: u64,
        spec: TempoHardfork,
        expected_runtimes: [Bytes; 3],
    ) {
        let mut genesis = DEV.genesis().clone();
        for (fork, activation) in ["t13Time", "t14Time", "t15Time"].into_iter().zip(schedule) {
            genesis
                .config
                .extra_fields
                .insert_value(fork.into(), activation)
                .unwrap();
        }
        genesis
            .config
            .extra_fields
            .insert("t16Time".into(), serde_json::Value::Null);
        let chainspec = Arc::new(TempoChainSpec::from_genesis(genesis));
        let mut db = InMemoryDB::default();
        let mut executor = TestExecutorBuilder::default()
            .with_spec(spec)
            .with_parent_beacon_block_root(B256::ZERO)
            .build(&mut db, &chainspec);
        let mut block = *executor.evm().block();
        block.timestamp = U256::from(timestamp);
        executor.evm_mut().set_block(block);
        executor.apply_pre_execution_changes().unwrap();
        for (address, expected) in [
            ZONE_PORTAL_IMPL_ADDRESS,
            ZONE_VERIFIER_ADDRESS,
            ZONE_MESSENGER_ADDRESS,
        ]
        .into_iter()
        .zip(expected_runtimes)
        {
            let overlay = executor.evm().state().overlay_db();
            let info = overlay.account_info(&address).unwrap();
            let installed = &overlay.cache.contracts[&info.code_hash];
            assert_eq!(installed.original_bytes(), expected);
        }
    }

    #[test]
    fn zone_runtime_upgrade_is_idempotent_after_t14() {
        let mut genesis = DEV.genesis().clone();
        for key in ["t13Time", "t14Time"] {
            genesis
                .config
                .extra_fields
                .insert_value(key.into(), 10)
                .unwrap();
        }
        let chainspec = Arc::new(TempoChainSpec::from_genesis(genesis));
        let mut db = InMemoryDB::default();
        let mut executor = TestExecutorBuilder::default()
            .with_spec(TempoHardfork::T14)
            .with_parent_beacon_block_root(B256::ZERO)
            .build(&mut db, &chainspec);
        let mut block = *executor.evm().block();
        block.timestamp = U256::from(11);
        executor.evm_mut().set_block(block);
        executor.apply_pre_execution_changes().unwrap();

        let hook_calls = Arc::new(Mutex::new(Vec::new()));
        let hook_calls_clone = hook_calls.clone();
        executor.set_state_hook(move |state| hook_calls_clone.lock().unwrap().push(state));
        executor.apply_pre_execution_changes().unwrap();
        assert!(
            hook_calls.lock().unwrap().iter().all(|state| {
                [
                    ZONE_PORTAL_IMPL_ADDRESS,
                    ZONE_VERIFIER_ADDRESS,
                    ZONE_MESSENGER_ADDRESS,
                ]
                .iter()
                .all(|address| state.account(address).is_none())
            }),
            "installed T14 runtimes must not be rewritten on later blocks"
        );
    }

    #[test]
    fn test_zone_runtime_hardfork_installation() {
        assert_eq!(
            INITIAL_FACTORY_OWNER,
            address!("0xaF571FD4B3AD43a5807A5E58bFb25ea1aB327A14")
        );
        let chainspec = Arc::new(TempoChainSpec::from_genesis(DEV.genesis().clone()));
        let mut db = InMemoryDB::default();
        let mut executor = TestExecutorBuilder::default()
            .with_parent_beacon_block_root(B256::ZERO)
            .build(&mut db, &chainspec);

        let hook_calls = Arc::new(Mutex::new(Vec::new()));
        let hook_calls_clone = hook_calls.clone();
        executor.set_state_hook(move |state| hook_calls_clone.lock().unwrap().push(state));

        executor.deploy_zone_factory_at_boundary().unwrap();
        executor.deploy_zone_factory_at_boundary().unwrap();
        executor.upgrade_zone_runtimes(TempoHardfork::T13).unwrap();
        executor.upgrade_zone_runtimes(TempoHardfork::T13).unwrap();

        let factory = executor
            .evm()
            .state()
            .overlay_db()
            .account_info(&ZONE_FACTORY_ADDRESS)
            .unwrap();
        assert_eq!(
            executor.evm().state().overlay_db().cache.contracts[&factory.code_hash]
                .original_bytes(),
            Bytes::from_static(&[0xef])
        );
        let expected_factory_config =
            U256::ONE | (U256::from_be_slice(INITIAL_FACTORY_OWNER.as_slice()) << u32::BITS);
        assert_eq!(
            executor.evm().state().overlay_db().cache.storage[&ZONE_FACTORY_ADDRESS].slots
                [&U256::ZERO],
            expected_factory_config
        );
        for (destination, expected) in [
            (ZONE_PORTAL_IMPL_ADDRESS, T13_ZONE_PORTAL_RUNTIME),
            (ZONE_VERIFIER_ADDRESS, T13_ZONE_VERIFIER_RUNTIME),
            (ZONE_MESSENGER_ADDRESS, T13_ZONE_MESSENGER_RUNTIME),
        ] {
            let info = executor
                .evm()
                .state()
                .overlay_db()
                .account_info(&destination)
                .unwrap();
            assert_eq!(
                executor.evm().state().overlay_db().cache.contracts[&info.code_hash]
                    .original_bytes(),
                expected
            );
        }

        let calls = hook_calls.lock().unwrap();
        assert_eq!(
            calls.len(),
            3,
            "T10 installation and T13 replacement must each dispatch an update"
        );
        assert!(calls[0].account(&ZONE_FACTORY_ADDRESS).is_some());
        for address in [
            ZONE_PORTAL_IMPL_ADDRESS,
            ZONE_VERIFIER_ADDRESS,
            ZONE_MESSENGER_ADDRESS,
        ] {
            assert!(
                calls[1].account(&address).is_some(),
                "shared runtime must be installed in the runtime state hook"
            );
            assert!(
                calls[2].account(&address).is_some(),
                "T13 runtime must be installed in the runtime state hook"
            );
        }
    }

    /// TIP-1016 (T4+): block header `gas_used` = `block_regular_gas_used`.
    /// Receipts track `tx_gas_used` (what the user pays, including state gas).
    /// The difference between receipts total and header gas_used is the state gas
    /// exempted from block capacity.
    #[test]
    fn test_t4_finish_exempts_state_gas_from_header() {
        // DEV chainspec has T4 active at timestamp 0.
        let chainspec = Arc::new(TempoChainSpec::from_genesis(DEV.genesis().clone()));
        let mut db = InMemoryDB::default();
        let mut executor = TestExecutorBuilder::default()
            .with_parent_beacon_block_root(B256::ZERO)
            .with_amsterdam_eip8037_enabled(true)
            .build(&mut db, &chainspec);

        executor.apply_pre_execution_changes().unwrap();

        // Simulate: tx with total=300k, refund=30k, state=40k
        // tx_gas_used = max(300k - 30k, floor) = 270k  (receipt gas)
        // block_regular_gas_used = max(300k - 40k, floor) = 260k  (capacity gas)
        // block_state_gas_used = 40k
        let tx_gas_used = 270_000u64;
        let regular_gas = 260_000u64;
        let state_gas = 40_000u64;

        executor
            .commit_transaction(TempoTxResult {
                worker_index: None,
                tx_type: TempoTxType::Legacy,
                tx_hash: B256::ZERO,
                inner: EthTransactionResultWithState::new(
                    TxResultWithState {
                        result: TxResult::<TempoEvmTypes> {
                            status: true,
                            total_gas_spent: 300_000,
                            state_gas_spent: state_gas,
                            refunded: 30_000,
                            ..Default::default()
                        },
                        ..Default::default()
                    },
                    TempoTxType::Legacy,
                    0,
                ),
                is_system_tx: false,
                is_payment: false,
                block_gas_used: regular_gas,
                expiring_nonce: None,
            })
            .unwrap();

        let result = executor.finish().expect("finish should succeed");

        // T4: Block header gas_used must equal block_regular_gas_used
        assert_eq!(
            result.gas_used, regular_gas,
            "T4 header gas_used ({}) must equal block_regular_gas_used ({})",
            result.gas_used, regular_gas
        );

        // Receipt tracks total gas (what user pays, including state gas)
        let last_cumulative = result.receipts.last().unwrap().cumulative_gas_used;
        assert_eq!(last_cumulative, tx_gas_used);
    }

    #[test]
    fn test_t4_finish_uses_regular_gas_when_state_gas_is_higher() {
        let chainspec = Arc::new(TempoChainSpec::from_genesis(DEV.genesis().clone()));
        let mut db = InMemoryDB::default();
        let mut executor = TestExecutorBuilder::default()
            .with_parent_beacon_block_root(B256::ZERO)
            .with_amsterdam_eip8037_enabled(true)
            .build(&mut db, &chainspec);

        executor.apply_pre_execution_changes().unwrap();
        executor
            .commit_transaction(TempoTxResult {
                worker_index: None,
                tx_type: TempoTxType::Legacy,
                tx_hash: B256::ZERO,
                inner: EthTransactionResultWithState::new(
                    TxResultWithState {
                        result: TxResult::<TempoEvmTypes> {
                            status: true,
                            total_gas_spent: 300_000,
                            state_gas_spent: 200_000,
                            ..Default::default()
                        },
                        ..Default::default()
                    },
                    TempoTxType::Legacy,
                    0,
                ),
                is_system_tx: false,
                is_payment: false,
                block_gas_used: 100_000,
                expiring_nonce: None,
            })
            .unwrap();

        let result = executor.finish().expect("finish should succeed");
        assert_eq!(result.gas_used, 100_000);
    }

    /// Pre-T4: block header `gas_used` must use cumulative_tx_gas_used (post-refund),
    /// not block_regular_gas_used (pre-refund). This is a regression test for a bug
    /// where `finish()` unconditionally used block_regular_gas_used, causing re-execution
    /// of historical blocks to produce a gas mismatch when transactions had SSTORE refunds.
    #[test]
    fn test_pre_t4_finish_uses_cumulative_gas_with_refunds() {
        let chainspec = test_chainspec(); // MODERATO, T4 not active at timestamp 0

        let mut db = InMemoryDB::default();
        let mut executor = TestExecutorBuilder::default()
            .with_parent_beacon_block_root(B256::ZERO)
            .build(&mut db, &chainspec);

        executor.apply_pre_execution_changes().unwrap();

        // Simulate: tx with total_spent=276078, refund=2800, state_gas=0 (pre-T4)
        // tx_gas_used = 276078 - 2800 = 273278 (post-refund, what goes in receipts)
        // block_regular_gas_used = 276078 (pre-refund, no state gas to subtract)
        let cumulative = 273_278u64; // post-refund
        let regular = 276_078u64; // pre-refund (no state gas subtraction pre-T4)

        executor
            .commit_transaction(TempoTxResult {
                worker_index: None,
                tx_type: TempoTxType::Legacy,
                tx_hash: B256::ZERO,
                inner: EthTransactionResultWithState::new(
                    TxResultWithState {
                        result: TxResult::<TempoEvmTypes> {
                            status: true,
                            total_gas_spent: regular,
                            refunded: regular - cumulative,
                            ..Default::default()
                        },
                        ..Default::default()
                    },
                    TempoTxType::Legacy,
                    0,
                ),
                is_system_tx: false,
                is_payment: false,
                block_gas_used: cumulative,
                expiring_nonce: None,
            })
            .unwrap();

        let result = executor.finish().expect("finish should succeed");

        // Pre-T4: header gas_used must equal cumulative_tx_gas_used (post-refund),
        // NOT block_regular_gas_used (pre-refund).
        assert_eq!(
            result.gas_used, cumulative,
            "pre-T4 header gas_used ({}) must equal cumulative_tx_gas_used ({}), \
             not block_regular_gas_used ({})",
            result.gas_used, cumulative, regular
        );
    }

    #[test]
    fn test_sealed_block_drops_state_hook_before_into_output() {
        struct DropFlag(Arc<AtomicBool>);
        impl Drop for DropFlag {
            fn drop(&mut self) {
                self.0.store(true, Ordering::SeqCst);
            }
        }

        let chainspec = test_chainspec();
        let mut db = InMemoryDB::default();
        let mut executor = TestExecutorBuilder::default()
            .with_spec(TempoHardfork::T15)
            .with_parent_beacon_block_root(B256::ZERO)
            .build(&mut db, &chainspec);

        let hook_dropped = Arc::new(AtomicBool::new(false));
        let guard = DropFlag(hook_dropped.clone());
        let updates = Arc::new(Mutex::new(Vec::new()));
        let updates_clone = updates.clone();
        executor.set_state_hook(move |state| {
            let _ = &guard;
            updates_clone.lock().unwrap().push(state);
        });

        let addr = Address::with_last_byte(0xab);
        executor.deploy_precompile_at_boundary(addr, &[]).unwrap();
        assert!(!hook_dropped.load(Ordering::SeqCst));

        let sealed = SealedBlock::seal(executor, BlockAccessList::from);
        assert!(
            hook_dropped.load(Ordering::SeqCst),
            "state hook must drop during seal()"
        );

        let (output, _bal) = sealed.into_output();
        assert!(output.state.state().contains_key(&addr));
        assert_eq!(updates.lock().unwrap().len(), 1);
    }
}
