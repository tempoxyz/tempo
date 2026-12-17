//! Speculative parallel block execution for Tempo using `evm2::parallel` (Block-STM + MVCC),
//! `AccessPredictor` (static + cross-block runtime stats), 2-phase deterministic expiring-nonce
//! ring-pointer reservation, deferred fee-collector settlement, and commutative `sinc`/`sdec`
//! TIP-20 balance delta tracking — with 100% bit-exact sequential verification and fallback.

use crate::{
    ProtocolFeeContext, ProtocolFeeManager, TempoEvmConfig, TempoEvmEnv, TempoEvmExt,
    TempoReceiptBuilder, TempoTx, TempoTxEnv, tempo_tx_registry,
};
use alloy_consensus::transaction::{Recovered, TxHashRef};
use alloy_eips::{
    eip2935::{HISTORY_STORAGE_ADDRESS, HISTORY_STORAGE_CODE},
    eip4788::{BEACON_ROOTS_ADDRESS, BEACON_ROOTS_CODE},
};
use alloy_primitives::{
    Address, B256, IntoLogData, TxKind, U256, keccak256,
    map::{AddressMap, B256Map, HashMap, HashSet},
};
use alloy_sol_types::SolCall;
use evm2::{
    AccountInfo, Evm, EvmFeatures, StorageKey,
    bytecode::Bytecode,
    evm::{DatabaseRef, PendingState},
    interpreter::Word,
    parallel::{
        AccessPredictor, BlockAccessFeedback, BlockExecutionPlan, CallSignature, CalldataSample,
        CompiledPredictor, MemoryLocation, ParallelError, ParallelRawBlockOutput, ParallelStats,
        ParallelWorkerPool, PostExecResult, PredictorConfig, PrefetchPlan, ReadSet, ReadVersion,
        StaticAccessInferrer, StorageDelta, TxAccessHint, TxParallelOutcome, WriteSet,
    },
};
use reth_chainspec::{EthChainSpec as _, EthereumHardfork, EthereumHardforks as _};
use reth_evm::{
    BlockExecutionError, BlockExecutionOutput, BlockExecutor, ConfigureEvm, ReceiptBuilder,
    ReceiptBuilderCtx,
};
use reth_execution_types::{BlockExecutionResult, BlockState};
use reth_primitives_traits::SealedBlock;
use std::{
    cell::Cell,
    sync::{Arc, OnceLock},
    time::Instant,
};
use tempo_chainspec::hardfork::{TempoHardfork, TempoHardforks as _};
use tempo_contracts::precompiles::{
    ADDRESS_REGISTRY_ADDRESS, CONFIGURABLE_ACCOUNT_ADDRESS, CURRENT_COMMITTEE_ADDRESS, ITIP20,
    RECEIVE_POLICY_GUARD_ADDRESS, SIGNATURE_VERIFIER_ADDRESS, TIP20Event,
    VALIDATOR_CONFIG_V2_ADDRESS, ZONE_FACTORY_ADDRESS,
};
use tempo_precompiles::{
    ACCOUNT_KEYCHAIN_ADDRESS, NONCE_PRECOMPILE_ADDRESS, PATH_USD_ADDRESS, STABLECOIN_DEX_ADDRESS,
    STORAGE_CREDITS_ADDRESS, TIP_FEE_MANAGER_ADDRESS, TIP20_CHANNEL_RESERVE_ADDRESS,
    TIP403_REGISTRY_ADDRESS,
    account_keychain::AccountKeychain,
    error::{Result as TempoResult, TempoPrecompileError},
    nonce::NonceManager,
    storage::{ContractStorage, StorageAction, StorageCtx, StorageKey as _},
    tip_fee_manager::{TipFeeManager, slots as fee_manager_slots},
    tip20::{TIP20Token, slots as tip20_slots},
    tip403_registry::{AuthRole, slots as tip403_registry_slots},
};
use tempo_primitives::{
    Block as TempoBlock, TempoAddressExt, TempoReceipt, TempoTxEnvelope,
    transaction::TEMPO_EXPIRING_NONCE_KEY,
};

/// Deferred Tempo protocol fee captured on a worker thread during speculative parallel execution.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DeferredTempoFee {
    /// Fee token address (equals validator token on the fast path).
    pub fee_token: Address,
    /// Block beneficiary address.
    pub beneficiary: Address,
    /// Actual fee amount spent by this transaction.
    pub actual_spending: U256,
}

thread_local! {
    static DEFERRED_PRE_FEE: Cell<Option<(Address, U256)>> = const { Cell::new(None) };
    static DEFERRED_POST_FEE: Cell<Option<DeferredTempoFee>> = const { Cell::new(None) };
}

/// [`ProtocolFeeManager`] used during parallel speculative execution that defers writes to the
/// global fee collector balance (`fee_token.balances[TIP_FEE_MANAGER_ADDRESS]`) and
/// `TipFeeManager.collected_fees[beneficiary][fee_token]` when `user_token == validator_token`,
/// eliminating block-wide fee-collector write conflicts while preserving 100% bit-exact results.
///
/// Falls back to standard [`crate::TempoFeeManager`] whenever fee-AMM swaps are required or when
/// `fee_payer == TIP_FEE_MANAGER_ADDRESS`.
#[derive(Debug, Clone, Copy, Default)]
pub struct DeferredTempoFeeManager;

impl ProtocolFeeManager for DeferredTempoFeeManager {
    fn collect_fee_pre_tx(
        &self,
        ctx: ProtocolFeeContext<'_, '_>,
        fee_payer: Address,
        user_token: Address,
        max_amount: U256,
        beneficiary: Address,
        skip_liquidity_check: bool,
    ) -> TempoResult<Address> {
        DEFERRED_PRE_FEE.set(None);
        DEFERRED_POST_FEE.set(None);

        ctx.enter(|| {
            let mut fee_mgr = TipFeeManager::new();
            let validator_token = fee_mgr.get_validator_token(beneficiary)?;
            if user_token == validator_token && fee_payer != TIP_FEE_MANAGER_ADDRESS {
                let mut tip20_token = TIP20Token::from_address(user_token)?;
                if StorageCtx.spec().is_t8() {
                    tip20_token.ensure_authorized_as(&[(fee_payer, AuthRole::sender())])?;
                } else {
                    tip20_token.ensure_transfer_authorized(fee_payer, TIP_FEE_MANAGER_ADDRESS)?;
                }
                tip20_token.check_not_paused()?;
                tip20_token.check_and_update_spending_limit(fee_payer, max_amount)?;

                let from_reward_recipient = tip20_token.update_rewards(fee_payer)?;
                if !from_reward_recipient.is_zero() {
                    let opted_in_supply = U256::from(tip20_token.get_opted_in_supply()?)
                        .checked_sub(max_amount)
                        .ok_or(TempoPrecompileError::under_overflow())?;
                    tip20_token.set_opted_in_supply(
                        opted_in_supply
                            .try_into()
                            .map_err(|_| TempoPrecompileError::under_overflow())?,
                    )?;
                }

                tip20_token.decrement_balance(fee_payer, max_amount)?;
                DEFERRED_PRE_FEE.set(Some((user_token, max_amount)));
                Ok(user_token)
            } else {
                fee_mgr.collect_fee_pre_tx(
                    fee_payer,
                    user_token,
                    max_amount,
                    beneficiary,
                    skip_liquidity_check,
                )
            }
        })
    }

    fn collect_fee_post_tx(
        &self,
        ctx: ProtocolFeeContext<'_, '_>,
        fee_payer: Address,
        actual_spending: U256,
        refund_amount: U256,
        fee_token: Address,
        beneficiary: Address,
    ) -> TempoResult<U256> {
        let deferred_pre = DEFERRED_PRE_FEE.take();
        ctx.enter(|| {
            if let Some((pre_token, _)) = deferred_pre
                && pre_token == fee_token
            {
                let mut tip20_token = TIP20Token::from_address(fee_token)?;
                StorageCtx.emit_event(
                    tip20_token.address(),
                    TIP20Event::transfer(fee_payer, TIP_FEE_MANAGER_ADDRESS, actual_spending)
                        .into_log_data(),
                )?;

                if !refund_amount.is_zero() {
                    if StorageCtx.spec().is_t1c() {
                        AccountKeychain::new().refund_spending_limit(
                            fee_payer,
                            fee_token,
                            refund_amount,
                        )?;
                    }
                    let to_reward_recipient = tip20_token.update_rewards(fee_payer)?;
                    if !to_reward_recipient.is_zero() {
                        let opted_in_supply = U256::from(tip20_token.get_opted_in_supply()?)
                            .checked_add(refund_amount)
                            .ok_or(TempoPrecompileError::under_overflow())?;
                        tip20_token.set_opted_in_supply(
                            opted_in_supply
                                .try_into()
                                .map_err(|_| TempoPrecompileError::under_overflow())?,
                        )?;
                    }
                    tip20_token.increment_balance(fee_payer, refund_amount)?;
                }

                DEFERRED_POST_FEE.set(Some(DeferredTempoFee {
                    fee_token,
                    beneficiary,
                    actual_spending,
                }));
                Ok(actual_spending)
            } else {
                TipFeeManager::new().collect_fee_post_tx(
                    fee_payer,
                    actual_spending,
                    refund_amount,
                    fee_token,
                    beneficiary,
                )
            }
        })
    }
}

/// Static access inferrer for Tempo transactions (TIP-20 transfers/mints, expiring nonces, fee
/// tokens, EIP-2930 access lists, and per-pair DEX signatures).
#[derive(Clone, Copy, Debug)]
pub struct TempoStaticInferrer {
    /// Block beneficiary address.
    pub beneficiary: Address,
    /// Active Tempo hardfork.
    pub spec: TempoHardfork,
    /// Pre-block `NonceManager.expiring_nonce_ring_ptr` value.
    pub base_ring_ptr: u32,
    /// Active expiring-nonce circular buffer capacity.
    pub expiring_capacity: u32,
}

impl TempoStaticInferrer {
    /// Returns whether `tx` invokes any non-TIP-20 contract (meaning cooperative async/speculative
    /// discovery may uncover additional dynamic contract slots not statically inferrable).
    #[inline]
    pub fn has_dynamic_contract_call(tx: &TempoTxEnv) -> bool {
        tx.calls().any(|(kind, _)| match kind {
            TxKind::Create => true,
            TxKind::Call(to) => !to.is_tip20(),
        })
    }
}

impl StaticAccessInferrer<TempoTxEnv> for TempoStaticInferrer {
    fn infer(&self, tx: &Recovered<TempoTxEnv>) -> TxAccessHint {
        let mut hint = TxAccessHint::default();
        let caller = tx.signer();
        let fee_payer = tx.fee_payer().unwrap_or(caller);
        let fee_token = tx.fee_token().unwrap_or(PATH_USD_ADDRESS);

        hint.read_accounts.push(caller);
        if fee_payer != caller {
            hint.read_accounts.push(fee_payer);
        }
        if fee_token != PATH_USD_ADDRESS {
            hint.read_accounts.push(fee_token);
            hint.read_storage
                .push(StorageKey::new(fee_token, tip20_slots::PAUSED));
            hint.read_storage
                .push(StorageKey::new(fee_token, tip20_slots::TRANSFER_POLICY_ID));
            hint.read_storage
                .push(StorageKey::new(fee_token, tip20_slots::CURRENCY));
            hint.read_storage.push(StorageKey::new(
                fee_token,
                TIP_FEE_MANAGER_ADDRESS.mapping_slot(tip20_slots::BALANCES),
            ));
            hint.read_storage.push(StorageKey::new(
                TIP_FEE_MANAGER_ADDRESS,
                fee_token.mapping_slot(
                    self.beneficiary
                        .mapping_slot(fee_manager_slots::COLLECTED_FEES),
                ),
            ));
        }

        hint.read_storage.push(StorageKey::new(
            fee_token,
            fee_payer.mapping_slot(tip20_slots::BALANCES),
        ));
        hint.read_storage.push(StorageKey::new(
            fee_token,
            fee_payer.mapping_slot(tip20_slots::USER_REWARD_INFO),
        ));
        hint.read_storage.push(StorageKey::new(
            TIP_FEE_MANAGER_ADDRESS,
            fee_payer.mapping_slot(fee_manager_slots::USER_TOKENS),
        ));

        if let Some(aa) = tx.evm_tx().as_aa() {
            let nonce_key = aa.inner().tx().nonce_key;
            if nonce_key == TEMPO_EXPIRING_NONCE_KEY && self.spec.is_t1() {
                let nonces = NonceManager::new();
                let replay_hash = if self.spec.is_t1b() {
                    tx.unique_tx_identifier()
                } else {
                    tx.tx_hash()
                };
                hint.read_storage.push(StorageKey::new(
                    NONCE_PRECOMPILE_ADDRESS,
                    nonces.expiring_nonce_seen[replay_hash].slot(),
                ));
                if let Some(rank) = aa.expiring_nonce_idx()
                    && self.expiring_capacity > 0
                {
                    let idx = (self.base_ring_ptr + rank as u32) % self.expiring_capacity;
                    hint.read_storage.push(StorageKey::new(
                        NONCE_PRECOMPILE_ADDRESS,
                        nonces.expiring_nonce_ring[idx].slot(),
                    ));
                }
            } else if !nonce_key.is_zero() {
                let nonces = NonceManager::new();
                hint.write_storage.push(StorageKey::new(
                    NONCE_PRECOMPILE_ADDRESS,
                    nonces.nonces[caller][nonce_key].slot(),
                ));
            }
        }

        let mut primary_non_tip20_sig: Option<(CallSignature, CalldataSample)> = None;
        let mut first_sig: Option<(CallSignature, CalldataSample)> = None;

        for (kind, input) in tx.calls() {
            let TxKind::Call(to) = kind else {
                continue;
            };
            hint.read_accounts.push(to);

            if to.is_tip20() {
                if to != PATH_USD_ADDRESS {
                    hint.read_storage
                        .push(StorageKey::new(to, tip20_slots::PAUSED));
                    hint.read_storage
                        .push(StorageKey::new(to, tip20_slots::TRANSFER_POLICY_ID));
                    hint.read_storage
                        .push(StorageKey::new(to, tip20_slots::GLOBAL_REWARD_PER_TOKEN));
                    hint.read_storage.push(StorageKey::new(
                        STORAGE_CREDITS_ADDRESS,
                        tempo_precompiles::storage_credits::StorageCredits::slot(to),
                    ));
                }

                if input.len() >= 4 {
                    let sel: [u8; 4] = [input[0], input[1], input[2], input[3]];
                    if (sel == ITIP20::transferCall::SELECTOR
                        || sel == ITIP20::transferWithMemoCall::SELECTOR)
                        && input.len() >= 36
                    {
                        let recip = Address::from_slice(&input[16..36]);
                        hint.read_storage.push(StorageKey::new(
                            to,
                            caller.mapping_slot(tip20_slots::BALANCES),
                        ));
                        hint.read_storage.push(StorageKey::new(
                            to,
                            recip.mapping_slot(tip20_slots::BALANCES),
                        ));
                        hint.read_storage.push(StorageKey::new(
                            to,
                            caller.mapping_slot(tip20_slots::USER_REWARD_INFO),
                        ));
                        hint.read_storage.push(StorageKey::new(
                            to,
                            recip.mapping_slot(tip20_slots::USER_REWARD_INFO),
                        ));
                        hint.read_storage.push(StorageKey::new(
                            TIP403_REGISTRY_ADDRESS,
                            recip.mapping_slot(tip403_registry_slots::RECEIVE_POLICIES),
                        ));
                    } else if sel == ITIP20::mintCall::SELECTOR && input.len() >= 36 {
                        let recip = Address::from_slice(&input[16..36]);
                        hint.read_storage.push(StorageKey::new(
                            to,
                            recip.mapping_slot(tip20_slots::BALANCES),
                        ));
                        hint.read_storage.push(StorageKey::new(
                            to,
                            recip.mapping_slot(tip20_slots::USER_REWARD_INFO),
                        ));
                        hint.write_storage
                            .push(StorageKey::new(to, tip20_slots::TOTAL_SUPPLY));
                        hint.read_storage
                            .push(StorageKey::new(to, tip20_slots::SUPPLY_CAP));
                    }
                }
                if first_sig.is_none() {
                    first_sig = Some((
                        CallSignature::from_calldata(to, input),
                        CalldataSample::from_slice(input),
                    ));
                }
            } else {
                let sig = if to == STABLECOIN_DEX_ADDRESS && input.len() >= 68 {
                    let sel = &input[0..4];
                    let t1 = Address::from_slice(&input[16..36]);
                    let t2 = Address::from_slice(&input[48..68]);
                    let (lo, hi) = if t1 <= t2 { (t1, t2) } else { (t2, t1) };
                    hint.read_accounts.push(lo);
                    hint.read_accounts.push(hi);
                    for tok in [lo, hi] {
                        hint.read_storage.push(StorageKey::new(
                            tok,
                            caller.mapping_slot(tip20_slots::BALANCES),
                        ));
                        hint.read_storage.push(StorageKey::new(
                            tok,
                            caller.mapping_slot(tip20_slots::USER_REWARD_INFO),
                        ));
                        hint.read_storage.push(StorageKey::new(
                            tok,
                            STABLECOIN_DEX_ADDRESS.mapping_slot(tip20_slots::BALANCES),
                        ));
                        hint.read_storage.push(StorageKey::new(
                            tok,
                            STABLECOIN_DEX_ADDRESS.mapping_slot(tip20_slots::USER_REWARD_INFO),
                        ));
                        if tok != PATH_USD_ADDRESS {
                            hint.read_storage
                                .push(StorageKey::new(tok, tip20_slots::PAUSED));
                            hint.read_storage
                                .push(StorageKey::new(tok, tip20_slots::TRANSFER_POLICY_ID));
                            hint.read_storage
                                .push(StorageKey::new(tok, tip20_slots::GLOBAL_REWARD_PER_TOKEN));
                            hint.read_storage.push(StorageKey::new(
                                STORAGE_CREDITS_ADDRESS,
                                tempo_precompiles::storage_credits::StorageCredits::slot(tok),
                            ));
                        }
                    }
                    let mut buf = [0u8; 44];
                    buf[..4].copy_from_slice(sel);
                    buf[4..24].copy_from_slice(lo.as_slice());
                    buf[24..44].copy_from_slice(hi.as_slice());
                    let h = keccak256(buf);
                    CallSignature {
                        target: to,
                        selector: [h[0], h[1], h[2], h[3]],
                    }
                } else {
                    if to == TIP20_CHANNEL_RESERVE_ADDRESS && input.len() >= 100 {
                        let tok = Address::from_slice(&input[80..100]);
                        hint.read_accounts.push(tok);
                        hint.read_storage.push(StorageKey::new(
                            tok,
                            caller.mapping_slot(tip20_slots::BALANCES),
                        ));
                        hint.read_storage.push(StorageKey::new(
                            tok,
                            caller.mapping_slot(tip20_slots::USER_REWARD_INFO),
                        ));
                        hint.read_storage.push(StorageKey::new(
                            tok,
                            TIP20_CHANNEL_RESERVE_ADDRESS.mapping_slot(tip20_slots::BALANCES),
                        ));
                        hint.read_storage.push(StorageKey::new(
                            tok,
                            TIP20_CHANNEL_RESERVE_ADDRESS
                                .mapping_slot(tip20_slots::USER_REWARD_INFO),
                        ));
                        if tok != PATH_USD_ADDRESS {
                            hint.read_storage
                                .push(StorageKey::new(tok, tip20_slots::PAUSED));
                            hint.read_storage
                                .push(StorageKey::new(tok, tip20_slots::TRANSFER_POLICY_ID));
                            hint.read_storage
                                .push(StorageKey::new(tok, tip20_slots::GLOBAL_REWARD_PER_TOKEN));
                            hint.read_storage.push(StorageKey::new(
                                STORAGE_CREDITS_ADDRESS,
                                tempo_precompiles::storage_credits::StorageCredits::slot(tok),
                            ));
                        }
                    }
                    CallSignature::from_calldata(to, input)
                };
                if primary_non_tip20_sig.is_none() {
                    primary_non_tip20_sig = Some((sig, CalldataSample::from_slice(input)));
                }
                if first_sig.is_none() {
                    first_sig = Some((sig, CalldataSample::from_slice(input)));
                }
            }
        }

        if let Some((sig, sample)) = primary_non_tip20_sig.or(first_sig) {
            hint.call_signature = Some(sig);
            hint.calldata = sample;
        }

        if let Some(access_list) = match tx.evm_tx() {
            crate::TempoEvmTx::Eip2930(t) => Some(&t.access_list),
            crate::TempoEvmTx::Eip1559(t) => Some(&t.access_list),
            crate::TempoEvmTx::Eip7702(t) => Some(&t.access_list),
            crate::TempoEvmTx::AA(aa) => Some(&aa.inner().tx().access_list),
            crate::TempoEvmTx::Legacy { .. } => None,
        } {
            for item in access_list.iter() {
                hint.read_accounts.push(item.address);
                for slot in &item.storage_keys {
                    hint.read_storage.push(StorageKey::new(
                        item.address,
                        Word::from_be_bytes(slot.0),
                    ));
                }
            }
        }

        hint
    }
}

/// Cross-block static + runtime statistics predictor for Tempo blocks (wrapping
/// [`evm2::parallel::AccessPredictor`] with [`TempoStaticInferrer`]).
#[derive(Clone, Debug)]
pub struct TempoPublicMixPredictor {
    inner: AccessPredictor,
}

impl Default for TempoPublicMixPredictor {
    fn default() -> Self {
        Self::new(PredictorConfig::default())
    }
}

impl TempoPublicMixPredictor {
    /// Creates a new predictor with `config`.
    pub fn new(config: PredictorConfig) -> Self {
        Self {
            inner: AccessPredictor::new(config),
        }
    }

    /// Plans unified block prefetch keys and conflict dependency lanes for `tx_envs`.
    pub fn plan_block(
        &self,
        tx_envs: &[Recovered<TempoTxEnv>],
        inferrer: &TempoStaticInferrer,
    ) -> BlockExecutionPlan {
        self.inner.plan_block(tx_envs, inferrer)
    }

    /// Plans unified block prefetch keys and conflict dependency lanes from pre-computed hints.
    pub fn plan_block_from_hints(&self, hints: Vec<TxAccessHint>) -> BlockExecutionPlan {
        self.inner.plan_block_from_hints(hints)
    }

    /// Returns whether `sig` has enough observations for learned stats to guide planning.
    #[inline]
    pub fn is_signature_learned(&self, sig: &CallSignature) -> bool {
        self.inner
            .signature_stats(sig)
            .is_some_and(|s| s.executions >= self.inner.config().min_observations)
    }

    /// Compiles learned per-signature hot keys and mapping rules into a `Send + Sync`
    /// [`CompiledPredictor`] for parallel per-transaction hint augmentation.
    pub fn compile(&self) -> CompiledPredictor {
        self.inner.compile()
    }

    /// Builds conflict dependency lanes and call metadata from pre-augmented hints with an empty
    /// [`PrefetchPlan`] (zero global deduplication or sorting).
    pub fn plan_execution_from_augmented_hints(
        &self,
        hints: &[TxAccessHint],
    ) -> BlockExecutionPlan {
        self.inner.plan_execution_from_augmented_hints(hints)
    }

    /// Feeds observed non-delta runtime accesses and conflicts from a completed block back into
    /// cross-block statistics. Skips empty feedback (e.g. once converged).
    pub fn record_block_feedback(&mut self, feedback: &BlockAccessFeedback) {
        if feedback.txs.is_empty() {
            return;
        }
        self.inner.record_block_feedback(feedback);
    }

    /// Returns whether all tracked call signatures have converged so per-block feedback collection
    /// can be skipped without affecting prediction quality.
    #[inline]
    pub fn is_converged(&self) -> bool {
        self.inner.is_converged()
    }

    /// Returns the number of learned `(target, selector)` call signatures.
    #[inline]
    pub fn tracked_signatures(&self) -> usize {
        self.inner.tracked_signatures()
    }
}

/// Configuration for [`TempoParallelExecutor`].
#[derive(Clone, Copy, Debug)]
pub struct TempoParallelConfig {
    /// Number of parallel worker threads.
    pub threads: usize,
    /// Use predicted conflict lanes from [`TempoPublicMixPredictor`].
    pub use_predicted_lanes: bool,
    /// Enable commutative `sinc`/`sdec` TIP-20 delta tracking.
    pub enable_commutative_deltas: bool,
    /// Skip allocating and building per-block `AccountRevert` maps in `BundleState.reverts`.
    /// Defaults to `false` for 100% Reth backward compatibility; set `true` when the caller
    /// only consumes `BundleState.state` and `BundleState.contracts` (e.g. direct radix commit).
    pub skip_reverts: bool,
}

impl Default for TempoParallelConfig {
    fn default() -> Self {
        Self {
            threads: 16,
            use_predicted_lanes: true,
            enable_commutative_deltas: true,
            skip_reverts: false,
        }
    }
}

impl TempoParallelConfig {
    /// Sets the number of worker threads.
    pub const fn with_threads(mut self, threads: usize) -> Self {
        self.threads = threads;
        self
    }

    /// Enables or disables predicted dependency lanes.
    pub const fn with_predicted_lanes(mut self, enabled: bool) -> Self {
        self.use_predicted_lanes = enabled;
        self
    }

    /// Enables or disables commutative TIP-20 delta tracking.
    pub const fn with_commutative_deltas(mut self, enabled: bool) -> Self {
        self.enable_commutative_deltas = enabled;
        self
    }

    /// Enables or disables skipping `BundleState.reverts` construction.
    pub const fn with_skip_reverts(mut self, skip: bool) -> Self {
        self.skip_reverts = skip;
        self
    }
}

/// Result of executing a Tempo block in parallel with [`TempoParallelExecutor`].
#[derive(Debug)]
pub struct TempoParallelBlockOutput {
    /// Standard Reth/Tempo block execution output (100% bit-exact with sequential execution).
    pub output: BlockExecutionOutput<TempoReceipt>,
    /// Block-STM parallel execution statistics.
    pub stats: ParallelStats,
    /// Unified prefetch plan emitted for this block.
    pub prefetch_plan: PrefetchPlan,
    /// Observed non-delta access feedback for [`TempoPublicMixPredictor::record_block_feedback`].
    pub feedback: BlockAccessFeedback,
    /// Number of transactions that fell back to sequential re-execution during commit verification.
    pub sequential_fallbacks: usize,
    /// Optional diagnostic reason if sequential fallback occurred.
    pub fallback_reason: Option<String>,
    /// Time spent inside parallel Block-STM worker execution & validation (milliseconds).
    pub par_stm_ms: f64,
    /// Time spent in sequential commit verification & `BlockState` merge (milliseconds).
    pub par_merge_ms: f64,
}

/// Number of lock-free storage shards in [`DirectBlockStateDiff::storage_shards`], matching
/// `EvmdbRadixStateView::PLAIN_STORAGE_SHARDS`.
pub const DIRECT_STORAGE_SHARDS: usize = 256;

/// Fast uniform shard index (`0..DIRECT_STORAGE_SHARDS`) for `(Address, B256)` storage keys.
///
/// Matches `EvmdbRadixStateView`'s plain-storage sharding so Pass 2 output feeds directly into the
/// 256-shard radix/trie commit path with zero re-bucketing.
#[inline]
pub fn direct_storage_shard(addr: &Address, slot: &B256) -> usize {
    let a = addr.0.0;
    let s = slot.0;
    usize::from(a[19] ^ a[18].rotate_left(3) ^ s[31] ^ s[30].rotate_left(5) ^ s[0])
}

/// Compact 256-shard post-block state diff produced directly from parallel Block-STM outcomes with
/// zero Reth `BundleState`, `BundleAccount`, `StorageSlot`, or `AccountRevert` allocations.
#[derive(Clone, Debug)]
pub struct DirectBlockStateDiff {
    /// Final post-block account state per touched address (`None` = destroyed or EIP-161 empty),
    /// plus `was_destroyed` flag.
    pub accounts: Vec<(Address, Option<evm2::evm::AccountInfo>, bool)>,
    /// Newly deployed contract bytecodes (`code_hash`, `raw_bytes`).
    pub new_bytecodes: Vec<(B256, alloy_primitives::Bytes)>,
    /// 256 lock-free shards of final modified `(Address, B256 /* slot */, U256 /* present_value */)`,
    /// deduplicated in exact chronological tx order and matching `EvmdbRadixStateView::PLAIN_STORAGE_SHARDS`.
    pub storage_shards: Vec<Vec<(Address, B256, U256)>>,
}

impl DirectBlockStateDiff {
    /// O(1) patch for a single storage slot (used for EIP-2935 `parent_hash` patching in the
    /// 3-stage pipeline).
    pub fn patch_storage_slot(&mut self, addr: Address, slot: B256, new_val: U256) {
        if self.storage_shards.len() < DIRECT_STORAGE_SHARDS {
            self.storage_shards
                .resize_with(DIRECT_STORAGE_SHARDS, Vec::new);
        }
        let shard = &mut self.storage_shards[direct_storage_shard(&addr, &slot)];
        for entry in shard.iter_mut() {
            if entry.0 == addr && entry.1 == slot {
                entry.2 = new_val;
                return;
            }
        }
        shard.push((addr, slot, new_val));
    }

    /// Converts a Reth/evm2 `BundleState` into a [`DirectBlockStateDiff`] (used on rare
    /// sequential fallback blocks so edge cases remain 100% bit-exact).
    pub fn from_bundle_state(bundle: &reth_evm::BundleState) -> Self {
        let mut seen_code: HashSet<B256> = HashSet::default();
        let mut new_bytecodes = Vec::with_capacity(bundle.contracts.len());
        for (&hash, code) in &bundle.contracts {
            let raw = code.original_bytes();
            if !raw.is_empty() && seen_code.insert(hash) {
                new_bytecodes.push((hash, raw));
            }
        }

        let mut accounts = Vec::with_capacity(bundle.state.len());
        let mut storage_shards: Vec<Vec<(Address, B256, U256)>> =
            (0..DIRECT_STORAGE_SHARDS).map(|_| Vec::new()).collect();

        for (&addr, acc) in &bundle.state {
            if let Some(ref info) = acc.info
                && let Some(ref code) = info.code
            {
                let unchanged = acc
                    .original_info
                    .as_ref()
                    .is_some_and(|orig| orig.code_hash == info.code_hash);
                if !unchanged {
                    let raw = code.original_bytes();
                    if !raw.is_empty() && seen_code.insert(info.code_hash) {
                        new_bytecodes.push((info.code_hash, raw));
                    }
                }
            }
            let was_destroyed = acc.was_destroyed();
            let final_info = acc.info.as_ref().map(clone_info_no_code);
            accounts.push((addr, final_info, was_destroyed));

            for (&slot_u256, sval) in &acc.storage {
                let slot = B256::from(slot_u256.to_be_bytes::<32>());
                let shard = direct_storage_shard(&addr, &slot);
                storage_shards[shard].push((addr, slot, sval.present_value));
            }
        }

        Self {
            accounts,
            new_bytecodes,
            storage_shards,
        }
    }
}

/// Result of executing a Tempo block in parallel with [`TempoParallelExecutor::execute_prepared_block_direct`],
/// bypassing Reth `BundleState` completely on the fast path.
#[derive(Debug)]
pub struct TempoDirectParallelBlockOutput {
    /// Transaction receipts in canonical block order.
    pub receipts: Vec<TempoReceipt>,
    /// Total block gas used.
    pub gas_used: u64,
    /// Direct 256-shard post-block state diff.
    pub diff: DirectBlockStateDiff,
    /// Block-STM parallel execution statistics.
    pub stats: ParallelStats,
    /// Observed non-delta access feedback for [`TempoPublicMixPredictor::record_block_feedback`].
    pub feedback: BlockAccessFeedback,
    /// Number of transactions that fell back to sequential re-execution.
    pub sequential_fallbacks: usize,
    /// Optional diagnostic reason if sequential fallback occurred.
    pub fallback_reason: Option<String>,
    /// Time spent inside parallel Block-STM worker execution & validation (milliseconds).
    pub par_stm_ms: f64,
    /// Time spent in Pass 1 verification & direct Pass 2 diff construction (milliseconds).
    pub par_merge_ms: f64,
}

/// Pre-execution state overlay database combining a read-only `base_db` with the mutations
/// produced by `TempoBlockExecutor::apply_pre_execution_changes`.
struct PreExecOverlayDb<'a, DB: DatabaseRef + Sync> {
    base: &'a DB,
    accounts: AddressMap<Option<AccountInfo>>,
    storage: HashMap<(Address, Word), Word>,
    code: HashMap<B256, Bytecode>,
}

impl<'a, DB: DatabaseRef + Sync> PreExecOverlayDb<'a, DB> {
    fn from_bundle(base: &'a DB, bundle: &reth_evm::BundleState) -> Self {
        let mut accounts = AddressMap::default();
        let mut storage = HashMap::default();
        let mut code = HashMap::default();

        for (&hash, bc) in &bundle.contracts {
            code.insert(hash, bc.clone());
        }
        for (&addr, acc) in &bundle.state {
            if let Some(ref info) = acc.info {
                if let Some(ref c) = info.code {
                    code.insert(info.code_hash, c.clone());
                }
                accounts.insert(addr, Some(info.clone()));
            } else {
                accounts.insert(addr, None);
            }
            for (&slot, sval) in &acc.storage {
                storage.insert((addr, slot), sval.present_value);
            }
        }
        Self {
            base,
            accounts,
            storage,
            code,
        }
    }
}

impl<DB: DatabaseRef + Sync> DatabaseRef for PreExecOverlayDb<'_, DB> {
    type Error = DB::Error;

    #[inline]
    fn get_account(&self, address: &Address) -> Result<Option<AccountInfo>, Self::Error> {
        if let Some(acc) = self.accounts.get(address) {
            return Ok(acc.clone());
        }
        self.base.get_account(address)
    }

    #[inline]
    fn get_code_by_hash(&self, code_hash: &B256) -> Result<Bytecode, Self::Error> {
        if let Some(c) = self.code.get(code_hash) {
            return Ok(c.clone());
        }
        self.base.get_code_by_hash(code_hash)
    }

    #[inline]
    fn get_storage(&self, address: &Address, key: &Word) -> Result<Word, Self::Error> {
        if let Some(&val) = self.storage.get(&(*address, *key)) {
            return Ok(val);
        }
        self.base.get_storage(address, key)
    }

    #[inline]
    fn get_block_hash(&self, number: &Word) -> Result<B256, Self::Error> {
        self.base.get_block_hash(number)
    }
}

/// Prepared block inputs shared between the prefetch phase and parallel execution phase.
#[derive(Debug)]
pub struct PreparedTempoParallelBlock {
    /// Block EVM environment.
    pub evm_env: TempoEvmEnv,
    /// Prepared transaction environments with deterministic 2-phase expiring-nonce ranks assigned.
    pub tx_envs: Vec<Recovered<TempoTxEnv>>,
    /// Number of expiring-nonce transactions in this block.
    pub expiring_count: usize,
    /// Pre-block `NonceManager.expiring_nonce_ring_ptr` value.
    pub base_ring_ptr: u32,
    /// Active expiring-nonce ring buffer capacity.
    pub expiring_capacity: u32,
    /// Whether 2-phase expiring-nonce reservation is active for this block.
    pub use_expiring_reservation: bool,
    /// Static inferrer configured for this block.
    pub inferrer: TempoStaticInferrer,
    /// Execution plan (conflict lanes + call signatures) computed by [`TempoPublicMixPredictor`].
    pub plan: BlockExecutionPlan,
    /// Per-transaction static + predictor-augmented access hints for zero-sort parallel prefetching.
    pub hints: Vec<TxAccessHint>,
    /// Block-constant protocol & system accounts to include in parallel prefetching.
    pub extra_accounts: Vec<Address>,
    /// Block-constant protocol & system storage keys to include in parallel prefetching.
    pub extra_storage: Vec<StorageKey>,
    /// Whether the cross-block predictor had already converged when this block was prepared.
    pub predictor_converged: bool,
}

impl PreparedTempoParallelBlock {
    /// Returns the expected post-block `NonceManager.expiring_nonce_ring_ptr` value after this
    /// block commits, enabling lookahead preparation of Block `N+1` without reading `base_db`.
    #[inline]
    pub const fn next_ring_ptr(&self) -> u32 {
        if self.use_expiring_reservation && self.expiring_capacity > 0 {
            (self.base_ring_ptr + self.expiring_count as u32) % self.expiring_capacity
        } else {
            self.base_ring_ptr
        }
    }
}

/// Offloads large per-block scratch allocations (`tx_envs`, `hints`, etc.) to a persistent
/// background thread so synchronous `free()` does not stall `execute_prepared_block`.
fn async_drop<T: Send + 'static>(val: T) {
    use std::sync::mpsc::{self, SyncSender};
    static DROP_TX: OnceLock<SyncSender<Box<dyn std::any::Any + Send>>> = OnceLock::new();
    let tx = DROP_TX.get_or_init(|| {
        let (tx, rx) = mpsc::sync_channel::<Box<dyn std::any::Any + Send>>(64);
        let _ = std::thread::Builder::new()
            .name("tempo-par-drop".to_owned())
            .spawn(move || {
                while let Ok(item) = rx.recv() {
                    drop(item);
                }
            });
        tx
    });
    if let Err(mpsc::TrySendError::Full(item) | mpsc::TrySendError::Disconnected(item)) =
        tx.try_send(Box::new(val))
    {
        drop(item);
    }
}

#[derive(Clone, Copy, Debug)]
struct TempoTxMeta {
    deferred_fee: Option<DeferredTempoFee>,
    expiring_rank: Option<usize>,
}

struct ParallelPass1Ready<'a, DB: DatabaseRef + Sync> {
    raw: ParallelRawBlockOutput<crate::TempoEvmTypes, TempoTxMeta>,
    pre_exec_bundle: reth_evm::BundleState,
    overlay_db: PreExecOverlayDb<'a, DB>,
    delta_balances: HashMap<StorageKey, (U256, U256, usize)>,
    fee_and_ptr_slots: Vec<(Address, U256, U256, U256)>,
    cumulative_gas_per_tx: Vec<u64>,
    gas_used: u64,
    num_threads: usize,
    par_stm_ms: f64,
    t_merge: Instant,
}

enum ParallelPass1Result<'a, DB: DatabaseRef + Sync> {
    Fallback {
        stats: ParallelStats,
        prefetch_plan: PrefetchPlan,
        feedback: BlockAccessFeedback,
        reason: String,
        par_stm_ms: f64,
        t_merge: Option<Instant>,
    },
    Ready(Box<ParallelPass1Ready<'a, DB>>),
}

/// Speculative parallel Tempo block executor combining:
/// 1. `TempoPublicMixPredictor` (static + cross-block stats prefetch & lane planning),
/// 2. 2-phase deterministic expiring-nonce `ring_ptr` reservation,
/// 3. `DeferredTempoFeeManager` (zero-contention fee collector settlement),
/// 4. Commutative `sinc`/`sdec` TIP-20 balance delta tracking,
/// 5. `evm2::parallel::ParallelExecutor` (Block-STM + MVCC + reusable per-thread EVMs),
/// 6. Deterministic sequential commit verification with 100% sequential fallback!
#[derive(Clone, Debug)]
pub struct TempoParallelExecutor {
    config: TempoParallelConfig,
    pool: Arc<OnceLock<ParallelWorkerPool<crate::TempoEvmTypes>>>,
}

impl TempoParallelExecutor {
    /// Creates a new [`TempoParallelExecutor`] with `config`.
    pub fn new(config: TempoParallelConfig) -> Self {
        Self {
            config,
            pool: Arc::new(OnceLock::new()),
        }
    }

    /// Prepares a Tempo block for prefetched parallel execution: assigns deterministic
    /// `expiring_nonce_idx` ranks and computes the unified [`BlockExecutionPlan`] (including
    /// [`PrefetchPlan`] and dependency lanes).
    pub fn prepare_block<DB: DatabaseRef + Sync>(
        &self,
        evm_config: &TempoEvmConfig,
        block: &SealedBlock<TempoBlock>,
        txs: &[Recovered<TempoTxEnvelope>],
        base_db: &DB,
        predictor: &TempoPublicMixPredictor,
    ) -> Result<PreparedTempoParallelBlock, BlockExecutionError> {
        let ptr_slot = NonceManager::new().expiring_nonce_ring_ptr.slot();
        let base_ring_ptr = base_db
            .get_storage(&NONCE_PRECOMPILE_ADDRESS, &ptr_slot)
            .map_err(|e| BlockExecutionError::msg(format!("read ring_ptr failed: {e}")))?
            .saturating_to::<u32>();
        self.prepare_block_with_ring_ptr(evm_config, block, txs, base_ring_ptr, predictor)
    }

    /// Prepares a Tempo block for prefetched parallel execution using an explicit `base_ring_ptr`
    /// without reading `base_db`, enabling Stage-0 lookahead preparation of Block `N+1` while
    /// Block `N` is still executing.
    pub fn prepare_block_with_ring_ptr(
        &self,
        evm_config: &TempoEvmConfig,
        block: &SealedBlock<TempoBlock>,
        txs: &[Recovered<TempoTxEnvelope>],
        base_ring_ptr: u32,
        predictor: &TempoPublicMixPredictor,
    ) -> Result<PreparedTempoParallelBlock, BlockExecutionError> {
        let evm_env = evm_config
            .evm_env(block.header())
            .map_err(BlockExecutionError::other)?;
        let spec = evm_env.spec;
        let capacity = spec.expiring_nonce_set_capacity();
        let ptr_slot = NonceManager::new().expiring_nonce_ring_ptr.slot();

        // Assign deterministic expiring-nonce ranks in O(N) without hashing or cloning yet.
        let mut ranks: Vec<Option<usize>> = Vec::with_capacity(txs.len());
        let mut expiring_count = 0usize;
        let mut has_system_tx = false;
        for tx in txs {
            if tx.inner().is_system_tx() {
                has_system_tx = true;
            }
            if spec.is_t1() && tx.inner().is_expiring_nonce() {
                ranks.push(Some(expiring_count));
                expiring_count += 1;
            } else {
                ranks.push(None);
            }
        }

        let use_expiring_reservation = spec.is_t1()
            && expiring_count > 0
            && (expiring_count as u32) < capacity
            && !has_system_tx;

        let inferrer = TempoStaticInferrer {
            beneficiary: evm_env.block.beneficiary,
            spec,
            base_ring_ptr,
            expiring_capacity: capacity,
        };

        // Compile learned predictor stats once before parallel per-tx hint augmentation.
        let compiled = predictor.compile();

        // Build TempoTxEnvs and compute + augment access hints in parallel across cores!
        #[cfg(feature = "engine")]
        let (tx_envs, hints): (Vec<Recovered<TempoTxEnv>>, Vec<TxAccessHint>) = {
            use rayon::prelude::*;
            txs.par_iter()
                .zip(ranks.par_iter())
                .map(|(tx, &rank)| {
                    let _ = tx.inner().tx_hash();
                    let mut env = TempoTxEnv::from(tx.clone());
                    if use_expiring_reservation {
                        env.set_expiring_nonce_idx(rank);
                    }
                    let rec = Recovered::new_unchecked(env, tx.signer());
                    let mut hint = inferrer.infer(&rec);
                    compiled.augment_hint(&mut hint);
                    (rec, hint)
                })
                .unzip()
        };
        #[cfg(not(feature = "engine"))]
        let (tx_envs, hints): (Vec<Recovered<TempoTxEnv>>, Vec<TxAccessHint>) = txs
            .iter()
            .zip(ranks.iter())
            .map(|(tx, &rank)| {
                let _ = tx.inner().tx_hash();
                let mut env = TempoTxEnv::from(tx.clone());
                if use_expiring_reservation {
                    env.set_expiring_nonce_idx(rank);
                }
                let rec = Recovered::new_unchecked(env, tx.signer());
                let mut hint = inferrer.infer(&rec);
                compiled.augment_hint(&mut hint);
                (rec, hint)
            })
            .unzip();

        // Build conflict dependency lanes & call metadata with ZERO global HashSet / sort!
        let plan = predictor.plan_execution_from_augmented_hints(&hints);

        // Block-constant Tempo protocol & EIP-2935 / EIP-4788 system contract keys passed directly
        // to parallel prefetchers (avoiding global prefetch sorting altogether).
        let mut extra_accounts = vec![
            PATH_USD_ADDRESS,
            TIP_FEE_MANAGER_ADDRESS,
            NONCE_PRECOMPILE_ADDRESS,
            TIP403_REGISTRY_ADDRESS,
            STORAGE_CREDITS_ADDRESS,
            ACCOUNT_KEYCHAIN_ADDRESS,
            evm_env.block.beneficiary,
        ];
        let mut extra_storage = vec![
            StorageKey::new(NONCE_PRECOMPILE_ADDRESS, ptr_slot),
            StorageKey::new(PATH_USD_ADDRESS, tip20_slots::PAUSED),
            StorageKey::new(PATH_USD_ADDRESS, tip20_slots::TRANSFER_POLICY_ID),
            StorageKey::new(PATH_USD_ADDRESS, tip20_slots::CURRENCY),
            StorageKey::new(PATH_USD_ADDRESS, tip20_slots::GLOBAL_REWARD_PER_TOKEN),
            StorageKey::new(
                STORAGE_CREDITS_ADDRESS,
                tempo_precompiles::storage_credits::StorageCredits::slot(PATH_USD_ADDRESS),
            ),
            StorageKey::new(
                TIP_FEE_MANAGER_ADDRESS,
                evm_env
                    .block
                    .beneficiary
                    .mapping_slot(fee_manager_slots::VALIDATOR_TOKENS),
            ),
            StorageKey::new(
                PATH_USD_ADDRESS,
                TIP_FEE_MANAGER_ADDRESS.mapping_slot(tip20_slots::BALANCES),
            ),
            StorageKey::new(
                TIP_FEE_MANAGER_ADDRESS,
                PATH_USD_ADDRESS.mapping_slot(
                    evm_env
                        .block
                        .beneficiary
                        .mapping_slot(fee_manager_slots::COLLECTED_FEES),
                ),
            ),
        ];

        let block_num = block.header().inner.number;
        if block_num > 0 {
            extra_accounts.push(HISTORY_STORAGE_ADDRESS);
            extra_storage.push(StorageKey::new(
                HISTORY_STORAGE_ADDRESS,
                Word::from((block_num - 1) % 8191),
            ));
        }
        if block.header().inner.parent_beacon_block_root.is_some() {
            let ts = block.header().inner.timestamp;
            let ring_idx = ts % 8191;
            extra_accounts.push(BEACON_ROOTS_ADDRESS);
            extra_storage.push(StorageKey::new(BEACON_ROOTS_ADDRESS, Word::from(ring_idx)));
            extra_storage.push(StorageKey::new(
                BEACON_ROOTS_ADDRESS,
                Word::from(ring_idx + 8191),
            ));
        }
        extra_accounts.sort_unstable();
        extra_accounts.dedup();
        extra_storage.sort_unstable();
        extra_storage.dedup();

        let predictor_converged = predictor.is_converged();

        Ok(PreparedTempoParallelBlock {
            evm_env,
            tx_envs,
            expiring_count,
            base_ring_ptr,
            expiring_capacity: capacity,
            use_expiring_reservation,
            inferrer,
            plan,
            hints,
            extra_accounts,
            extra_storage,
            predictor_converged,
        })
    }

    fn run_parallel_pass1<'a, DB: DatabaseRef + Sync>(
        &self,
        evm_config: &TempoEvmConfig,
        block: &SealedBlock<TempoBlock>,
        txs: &[Recovered<TempoTxEnvelope>],
        base_db: &'a DB,
        prepared: PreparedTempoParallelBlock,
    ) -> Result<ParallelPass1Result<'a, DB>, BlockExecutionError> {
        let PreparedTempoParallelBlock {
            evm_env,
            tx_envs,
            expiring_count,
            base_ring_ptr,
            expiring_capacity,
            use_expiring_reservation,
            inferrer: _,
            plan,
            hints,
            extra_accounts,
            extra_storage,
            predictor_converged,
        } = prepared;

        let pre_exec_bundle = compute_pre_execution_bundle(evm_config, &evm_env, block, base_db)?;
        let overlay_db = PreExecOverlayDb::from_bundle(base_db, &pre_exec_bundle);

        if txs.is_empty() || txs.iter().any(|t| t.inner().is_system_tx()) {
            async_drop((tx_envs, hints, extra_accounts, extra_storage));
            return Ok(ParallelPass1Result::Fallback {
                stats: ParallelStats {
                    tx_count: txs.len(),
                    total_executions: txs.len(),
                    ..Default::default()
                },
                prefetch_plan: plan.prefetch,
                feedback: BlockAccessFeedback::default(),
                reason: "empty_or_system_tx".to_owned(),
                par_stm_ms: 0.0,
                t_merge: None,
            });
        }

        let execution_config = evm_config.execution_config(&evm_env);
        let spec = evm_env.spec;
        let zone_verifier_pcrs = evm_config.chain_spec().zone_verifier_pcrs.clone();
        let enable_deltas = self.config.enable_commutative_deltas;
        let num_threads = self.config.threads.max(1);
        let pool = self
            .pool
            .get_or_init(|| ParallelWorkerPool::new(num_threads));

        let t_stm = Instant::now();
        let collect_feedback = !predictor_converged;
        let raw = pool.execute_block_with_hooks_with_feedback(
            &overlay_db,
            &tx_envs,
            plan,
            self.config.use_predicted_lanes,
            collect_feedback,
            |view| {
                let mut ext = TempoEvmExt::new(
                    tempo_primitives::TempoEvmKind::L1,
                    DeferredTempoFeeManager,
                );
                ext.zone_verifier_pcrs = Arc::clone(&zone_verifier_pcrs);
                if enable_deltas {
                    ext.actions.enable();
                }
                let precompiles = tempo_precompiles::TempoPrecompiles::new(
                    spec,
                    ext.actions.clone(),
                    ext.non_creditable_slots.clone(),
                );
                Evm::new_with_execution_config_and_ext(
                    execution_config.clone(),
                    spec,
                    evm_env.block,
                    tempo_tx_registry(spec.into()),
                    view,
                    precompiles,
                    ext,
                )
            },
            |evm| {
                if evm.spec_id() == spec.into() {
                    evm.set_block_and_execution_config_within_spec(
                        evm_env.block,
                        execution_config.clone(),
                    );
                } else {
                    let precompiles = tempo_precompiles::TempoPrecompiles::new(
                        spec,
                        evm.ext().actions.clone(),
                        evm.ext().non_creditable_slots.clone(),
                    );
                    evm.set_block_and_execution_config(
                        evm_env.block,
                        execution_config.clone(),
                        spec,
                        tempo_tx_registry(spec.into()),
                        precompiles,
                    );
                }
            },
            |evm| {
                DEFERRED_PRE_FEE.set(None);
                DEFERRED_POST_FEE.set(None);
                evm.ext().actions.clear();
            },
            |_tx_idx, tx_env, result, pending, evm, read_set| {
                let deferred_fee = DEFERRED_POST_FEE.take();
                DEFERRED_PRE_FEE.set(None);
                let actions = evm.ext().actions.take();
                evm.ext().actions.clear();

                let storage_deltas = if enable_deltas && result.status {
                    if let Some(actions) = actions {
                        extract_commutative_deltas(&actions, pending, read_set)
                    } else {
                        Vec::new()
                    }
                } else {
                    Vec::new()
                };

                let expiring_rank = tx_env
                    .evm_tx()
                    .as_aa()
                    .and_then(|aa| aa.expiring_nonce_idx());

                PostExecResult {
                    storage_deltas,
                    meta: TempoTxMeta {
                        deferred_fee,
                        expiring_rank,
                    },
                }
            },
        );
        let par_stm_ms = t_stm.elapsed().as_secs_f64() * 1000.0;
        // Offload tx_envs + prefetch hints deallocation off the critical path so synchronous
        // free() does not stall exec_dur.
        async_drop((tx_envs, hints, extra_accounts, extra_storage));

        let raw = match raw {
            Ok(raw) => raw,
            Err(ParallelError::Database(e)) => {
                return Err(BlockExecutionError::msg(format!(
                    "parallel database error: {e}"
                )));
            }
            Err(ParallelError::Transaction { tx_idx, error }) => {
                return Ok(ParallelPass1Result::Fallback {
                    stats: ParallelStats {
                        tx_count: txs.len(),
                        total_executions: txs.len(),
                        ..Default::default()
                    },
                    prefetch_plan: PrefetchPlan::default(),
                    feedback: BlockAccessFeedback::default(),
                    reason: format!("parallel_tx_err tx={tx_idx}: {error}"),
                    par_stm_ms,
                    t_merge: None,
                });
            }
        };

        let t_merge = Instant::now();
        let beneficiary = evm_env.block.beneficiary;
        let ring_ptr_slot = NonceManager::new().expiring_nonce_ring_ptr.slot();
        let validator_token_slot = beneficiary.mapping_slot(fee_manager_slots::VALIDATOR_TOKENS);

        // Pass 1A: Fast tiny sequential scan over ONLY storage_deltas, deferred_fee, expiring_rank,
        // and gas-lane budgets (NO read_set / write_set scans here!). Stores (base, running, first_tx)
        // inline in delta_balances and first_tx in dirty_fee_slots / dirty_*_addrs so Pass 1B
        // checks every read_set/write_set entry in parallel with 100% mathematical equivalence!
        let mut delta_balances: HashMap<StorageKey, (U256, U256, usize)> =
            HashMap::with_capacity_and_hasher(
                (raw.outcomes.len() * 4).min(65_536),
                Default::default(),
            );
        let mut dirty_delta_addrs = SmallAddrFirstTx::default();
        let mut deferred_fee_totals: HashMap<(Address, Address), U256> = HashMap::default();
        let mut dirty_fee_slots = SmallSlotFirstTx::default();
        let mut dirty_fee_addrs = SmallAddrFirstTx::default();

        let use_regular_gas = evm_env.version.feature(EvmFeatures::EIP8037);
        let mut cumulative_gas_used = 0u64;
        let mut block_gas_used = 0u64;
        let block_gas_limit = evm_env.block.gas_limit.saturating_to::<u64>();
        let ts_u64 = evm_env.block.timestamp.saturating_to::<u64>();
        let shared_limit = evm_config.chain_spec().shared_gas_limit_at(ts_u64, block_gas_limit);
        let mut non_shared_gas_left = block_gas_limit.saturating_sub(block.header().shared_gas_limit);
        let mut non_payment_gas_left =
            evm_config.chain_spec().general_gas_limit_at(ts_u64, block_gas_limit, shared_limit);
        let mut cumulative_gas_per_tx: Vec<u64> = Vec::with_capacity(raw.outcomes.len());
        let mut fallback_reason: Option<String> = None;
        let mut actual_expiring_committed = 0usize;

        for (tx_idx, outcome) in raw.outcomes.iter().enumerate() {
            for &(sk, delta) in &outcome.storage_deltas {
                let entry = match delta_balances.entry(sk) {
                    alloy_primitives::map::Entry::Occupied(e) => e.into_mut(),
                    alloy_primitives::map::Entry::Vacant(e) => {
                        let base_val = overlay_db
                            .get_storage(&sk.address(), &sk.key())
                            .map_err(|err| {
                                BlockExecutionError::msg(format!(
                                    "commit read base storage failed: {err}"
                                ))
                            })?;
                        e.insert((base_val, base_val, tx_idx))
                    }
                };
                let running = entry.1;
                if running.is_zero() || running <= delta.max_debit {
                    fallback_reason = Some(format!("delta_underflow tx={tx_idx}"));
                    break;
                }
                if running.checked_add(delta.max_credit).is_none() {
                    fallback_reason = Some(format!("delta_overflow tx={tx_idx}"));
                    break;
                }
                let next = match running
                    .checked_add(delta.add)
                    .and_then(|v| v.checked_sub(delta.sub))
                {
                    Some(v) if !v.is_zero() => v,
                    _ => {
                        fallback_reason = Some(format!("delta_zero_or_overflow tx={tx_idx}"));
                        break;
                    }
                };
                entry.1 = next;
                dirty_delta_addrs.insert(sk.address(), tx_idx);
            }
            if fallback_reason.is_some() {
                break;
            }

            if let Some(df) = outcome.meta.deferred_fee {
                let key = (df.fee_token, df.beneficiary);
                let total = deferred_fee_totals.entry(key).or_insert(U256::ZERO);
                let was_zero = total.is_zero();
                match total.checked_add(df.actual_spending) {
                    Some(sum) => *total = sum,
                    None => {
                        fallback_reason = Some(format!("fee_overflow tx={tx_idx}"));
                        break;
                    }
                }
                if was_zero && !df.actual_spending.is_zero() {
                    dirty_fee_slots.insert(
                        StorageKey::new(
                            df.fee_token,
                            TIP_FEE_MANAGER_ADDRESS.mapping_slot(tip20_slots::BALANCES),
                        ),
                        tx_idx,
                    );
                    dirty_fee_slots.insert(
                        StorageKey::new(
                            TIP_FEE_MANAGER_ADDRESS,
                            df.fee_token.mapping_slot(
                                df.beneficiary
                                    .mapping_slot(fee_manager_slots::COLLECTED_FEES),
                            ),
                        ),
                        tx_idx,
                    );
                    dirty_fee_addrs.insert(df.fee_token, tx_idx);
                    dirty_fee_addrs.insert(TIP_FEE_MANAGER_ADDRESS, tx_idx);
                }
            }

            if let Some(rank) = outcome.meta.expiring_rank {
                if rank != actual_expiring_committed {
                    fallback_reason = Some(format!("expiring_rank_mismatch tx={tx_idx}"));
                    break;
                }
                actual_expiring_committed += 1;
            }

            let tx_gas = outcome.result.tx_gas_used();
            let tx_block_gas = if use_regular_gas {
                outcome.result.execution_gas_spent()
            } else {
                tx_gas
            };
            let orig_tx = txs[tx_idx].inner();
            let is_payment = if spec.is_t15() {
                orig_tx.is_payment_v3()
            } else if spec.is_t5() {
                orig_tx.is_payment_v2()
            } else {
                orig_tx.is_payment_v1()
            };
            if tx_block_gas > non_shared_gas_left
                || (!is_payment && tx_block_gas > non_payment_gas_left)
            {
                fallback_reason = Some(format!("gas_lane tx={tx_idx}"));
                break;
            }
            non_shared_gas_left = non_shared_gas_left.saturating_sub(tx_block_gas);
            if !is_payment {
                non_payment_gas_left = non_payment_gas_left.saturating_sub(tx_block_gas);
            }
            block_gas_used = block_gas_used.saturating_add(tx_block_gas);
            cumulative_gas_used = cumulative_gas_used.saturating_add(tx_gas);
            cumulative_gas_per_tx.push(cumulative_gas_used);
        }

        if fallback_reason.is_none()
            && use_expiring_reservation
            && actual_expiring_committed != expiring_count
        {
            fallback_reason = Some("expiring_count_mismatch".to_owned());
        }

        // Pass 1B: Parallel read_set & write_set conflict verification across all transactions!
        // Deterministically reports the lowest tx_idx conflict if any exists.
        if fallback_reason.is_none() {
            #[cfg(feature = "engine")]
            if raw.outcomes.len() >= 128 && num_threads > 1 {
                use rayon::prelude::*;
                fallback_reason = raw
                    .outcomes
                    .par_iter()
                    .enumerate()
                    .filter_map(|(tx_idx, outcome)| {
                        check_tx_rw_conflicts(
                            tx_idx,
                            outcome,
                            &delta_balances,
                            &dirty_delta_addrs,
                            &dirty_fee_slots,
                            &dirty_fee_addrs,
                            use_expiring_reservation,
                            ring_ptr_slot,
                            validator_token_slot,
                        )
                        .map(|reason| (tx_idx, reason))
                    })
                    .reduce_with(|a, b| if a.0 <= b.0 { a } else { b })
                    .map(|(_, reason)| reason);
            } else {
                for (tx_idx, outcome) in raw.outcomes.iter().enumerate() {
                    if let Some(reason) = check_tx_rw_conflicts(
                        tx_idx,
                        outcome,
                        &delta_balances,
                        &dirty_delta_addrs,
                        &dirty_fee_slots,
                        &dirty_fee_addrs,
                        use_expiring_reservation,
                        ring_ptr_slot,
                        validator_token_slot,
                    ) {
                        fallback_reason = Some(reason);
                        break;
                    }
                }
            }

            #[cfg(not(feature = "engine"))]
            for (tx_idx, outcome) in raw.outcomes.iter().enumerate() {
                if let Some(reason) = check_tx_rw_conflicts(
                    tx_idx,
                    outcome,
                    &delta_balances,
                    &dirty_delta_addrs,
                    &dirty_fee_slots,
                    &dirty_fee_addrs,
                    use_expiring_reservation,
                    ring_ptr_slot,
                    validator_token_slot,
                ) {
                    fallback_reason = Some(reason);
                    break;
                }
            }
        }

        // Precompute deferred fee-collector & expiring ring_ptr slots (and check fee overflow)
        // before launching Pass 2 so Pass 2 never aborts mid-merge.
        let mut fee_and_ptr_slots: Vec<(Address, U256, U256, U256)> = Vec::new();
        if fallback_reason.is_none() {
            for ((fee_token, ben), total_fee) in deferred_fee_totals {
                if total_fee.is_zero() {
                    continue;
                }
                let fm_bal_slot = TIP_FEE_MANAGER_ADDRESS.mapping_slot(tip20_slots::BALANCES);
                let orig_fm_bal = overlay_db
                    .get_storage(&fee_token, &fm_bal_slot)
                    .map_err(|e| BlockExecutionError::msg(format!("read fm balance: {e}")))?;
                let Some(new_fm_bal) = orig_fm_bal.checked_add(total_fee) else {
                    fallback_reason = Some("fee_commit_overflow".to_owned());
                    break;
                };
                fee_and_ptr_slots.push((fee_token, fm_bal_slot, orig_fm_bal, new_fm_bal));

                let cf_slot = fee_token
                    .mapping_slot(ben.mapping_slot(fee_manager_slots::COLLECTED_FEES));
                let orig_cf = overlay_db
                    .get_storage(&TIP_FEE_MANAGER_ADDRESS, &cf_slot)
                    .map_err(|e| BlockExecutionError::msg(format!("read collected_fees: {e}")))?;
                let Some(new_cf) = orig_cf.checked_add(total_fee) else {
                    fallback_reason = Some("fee_commit_overflow".to_owned());
                    break;
                };
                fee_and_ptr_slots.push((TIP_FEE_MANAGER_ADDRESS, cf_slot, orig_cf, new_cf));
            }
        }
        if fallback_reason.is_none() && use_expiring_reservation && expiring_count > 0 {
            let final_ptr = (base_ring_ptr + expiring_count as u32) % expiring_capacity;
            if final_ptr != base_ring_ptr {
                fee_and_ptr_slots.push((
                    NONCE_PRECOMPILE_ADDRESS,
                    ring_ptr_slot,
                    U256::from(base_ring_ptr),
                    U256::from(final_ptr),
                ));
            }
        }

        if let Some(reason) = fallback_reason {
            async_drop(raw.outcomes);
            return Ok(ParallelPass1Result::Fallback {
                stats: raw.stats,
                prefetch_plan: raw.prefetch_plan,
                feedback: raw.feedback,
                reason,
                par_stm_ms,
                t_merge: Some(t_merge),
            });
        }

        let gas_used = if use_regular_gas {
            block_gas_used
        } else {
            cumulative_gas_used
        };

        Ok(ParallelPass1Result::Ready(Box::new(ParallelPass1Ready {
            raw,
            pre_exec_bundle,
            overlay_db,
            delta_balances,
            fee_and_ptr_slots,
            cumulative_gas_per_tx,
            gas_used,
            num_threads,
            par_stm_ms,
            t_merge,
        })))
    }

    /// Executes a prepared Tempo block in parallel over `base_db`, producing a 100% bit-exact
    /// [`BlockExecutionOutput<TempoReceipt>`] (automatically falling back to sequential execution
    /// on any commit-time edge case).
    pub fn execute_prepared_block<DB: DatabaseRef + Sync>(
        &self,
        evm_config: &TempoEvmConfig,
        block: &SealedBlock<TempoBlock>,
        txs: &[Recovered<TempoTxEnvelope>],
        base_db: &DB,
        prepared: PreparedTempoParallelBlock,
    ) -> Result<TempoParallelBlockOutput, BlockExecutionError> {
        let ready = match self.run_parallel_pass1(evm_config, block, txs, base_db, prepared)? {
            ParallelPass1Result::Fallback {
                stats,
                prefetch_plan,
                feedback,
                reason,
                par_stm_ms,
                t_merge,
            } => {
                let out = self.execute_sequential_full(evm_config, block, txs, base_db)?;
                return Ok(TempoParallelBlockOutput {
                    output: out,
                    stats,
                    prefetch_plan,
                    feedback,
                    sequential_fallbacks: txs.len(),
                    fallback_reason: Some(reason),
                    par_stm_ms,
                    par_merge_ms: t_merge.map_or(0.0, |t| t.elapsed().as_secs_f64() * 1000.0),
                });
            }
            ParallelPass1Result::Ready(ready) => *ready,
        };

        let ParallelPass1Ready {
            raw,
            pre_exec_bundle,
            overlay_db,
            delta_balances,
            fee_and_ptr_slots,
            cumulative_gas_per_tx,
            gas_used,
            num_threads,
            par_stm_ms,
            t_merge,
        } = ready;

        // Pass 2: Sharded parallel reduction directly into BundleState (eliminating both the
        // single-threaded PATH_USD BlockState::merge tree root AND single-threaded into_bundle()
        // revert map construction while remaining 100% bit-exact!).
        let skip_reverts = self.config.skip_reverts;
        #[cfg(feature = "engine")]
        let (bundle, receipts): (reth_evm::BundleState, Vec<TempoReceipt>) =
            if raw.outcomes.len() >= 128 && num_threads > 1 {
                parallel_pass2_sharded_bundle(
                    raw.outcomes,
                    txs,
                    &cumulative_gas_per_tx,
                    pre_exec_bundle,
                    delta_balances,
                    fee_and_ptr_slots,
                    &overlay_db,
                    num_threads,
                    skip_reverts,
                )?
            } else {
                sequential_pass2_bundle(
                    raw.outcomes,
                    txs,
                    &cumulative_gas_per_tx,
                    &pre_exec_bundle,
                    delta_balances,
                    fee_and_ptr_slots,
                    &overlay_db,
                    skip_reverts,
                )?
            };

        #[cfg(not(feature = "engine"))]
        let (bundle, receipts): (reth_evm::BundleState, Vec<TempoReceipt>) =
            sequential_pass2_bundle(
                raw.outcomes,
                txs,
                &cumulative_gas_per_tx,
                &pre_exec_bundle,
                delta_balances,
                fee_and_ptr_slots,
                &overlay_db,
                skip_reverts,
            )?;

        let par_merge_ms = t_merge.elapsed().as_secs_f64() * 1000.0;
        let result = BlockExecutionResult {
            receipts,
            requests: Default::default(),
            gas_used,
            blob_gas_used: 0,
        };

        Ok(TempoParallelBlockOutput {
            output: BlockExecutionOutput::new(result, bundle),
            stats: raw.stats,
            prefetch_plan: raw.prefetch_plan,
            feedback: raw.feedback,
            sequential_fallbacks: 0,
            fallback_reason: None,
            par_stm_ms,
            par_merge_ms,
        })
    }

    /// Executes a prepared Tempo block in parallel over `base_db`, emitting a 256-shard
    /// [`DirectBlockStateDiff`] directly from Block-STM outcomes with zero Reth `BundleState`,
    /// `BundleAccount`, `StorageSlot`, or `AccountRevert` allocations on the fast path
    /// (automatically falling back to 100% bit-exact sequential execution on any edge case).
    pub fn execute_prepared_block_direct<DB: DatabaseRef + Sync>(
        &self,
        evm_config: &TempoEvmConfig,
        block: &SealedBlock<TempoBlock>,
        txs: &[Recovered<TempoTxEnvelope>],
        base_db: &DB,
        prepared: PreparedTempoParallelBlock,
    ) -> Result<TempoDirectParallelBlockOutput, BlockExecutionError> {
        let ready = match self.run_parallel_pass1(evm_config, block, txs, base_db, prepared)? {
            ParallelPass1Result::Fallback {
                stats,
                prefetch_plan: _,
                feedback,
                reason,
                par_stm_ms,
                t_merge,
            } => {
                let out = self.execute_sequential_full(evm_config, block, txs, base_db)?;
                let diff = DirectBlockStateDiff::from_bundle_state(&out.state);
                let par_merge_ms = t_merge.map_or(0.0, |t| t.elapsed().as_secs_f64() * 1000.0);
                return Ok(TempoDirectParallelBlockOutput {
                    receipts: out.result.receipts,
                    gas_used: out.result.gas_used,
                    diff,
                    stats,
                    feedback,
                    sequential_fallbacks: txs.len(),
                    fallback_reason: Some(reason),
                    par_stm_ms,
                    par_merge_ms,
                });
            }
            ParallelPass1Result::Ready(ready) => *ready,
        };

        let ParallelPass1Ready {
            raw,
            pre_exec_bundle,
            overlay_db,
            delta_balances,
            fee_and_ptr_slots,
            cumulative_gas_per_tx,
            gas_used,
            num_threads,
            par_stm_ms,
            t_merge,
        } = ready;

        let (diff, receipts) = pass2_direct_diff(
            raw.outcomes,
            txs,
            &cumulative_gas_per_tx,
            pre_exec_bundle,
            delta_balances,
            fee_and_ptr_slots,
            &overlay_db,
            num_threads,
        )?;

        let par_merge_ms = t_merge.elapsed().as_secs_f64() * 1000.0;
        Ok(TempoDirectParallelBlockOutput {
            receipts,
            gas_used,
            diff,
            stats: raw.stats,
            feedback: raw.feedback,
            sequential_fallbacks: 0,
            fallback_reason: None,
            par_stm_ms,
            par_merge_ms,
        })
    }

    fn execute_sequential_full<DB: DatabaseRef + Sync>(
        &self,
        evm_config: &TempoEvmConfig,
        block: &SealedBlock<TempoBlock>,
        txs: &[Recovered<TempoTxEnvelope>],
        base_db: &DB,
    ) -> Result<BlockExecutionOutput<TempoReceipt>, BlockExecutionError> {
        let mut exec = evm_config
            .executor_for_block(RefDbAdapter(base_db), block)
            .map_err(BlockExecutionError::other)?;
        exec.apply_pre_execution_changes()?;
        for tx in txs {
            exec.execute_transaction(tx.as_recovered_ref())?;
        }
        exec.finish()
    }
}

/// Extracts storage slots that were modified EXCLUSIVELY via commutative `Sinc`/`Sdec`
/// (nonzero -> nonzero, never observed via `Sload`/`Sstore`/`FeeTokenBalanceCheck`/`FeeAmmSwap`)
/// on TIP-20 or `TIP_FEE_MANAGER_ADDRESS` precompiles.
fn extract_commutative_deltas(
    actions: &[StorageAction],
    pending: &PendingState,
    read_set: &ReadSet,
) -> Vec<(StorageKey, StorageDelta)> {
    #[derive(Default)]
    struct SlotAcc {
        disqualified: bool,
        has_delta: bool,
        net_pos: U256,
        net_neg: U256,
        max_debit: U256,
        max_credit: U256,
        add: U256,
        sub: U256,
    }

    let mut per_slot: HashMap<StorageKey, SlotAcc> = HashMap::default();

    for action in actions {
        match *action {
            StorageAction::Sinc(addr, key, _sload, delta) => {
                if !addr.is_tip20() && addr != TIP_FEE_MANAGER_ADDRESS {
                    continue;
                }
                let acc = per_slot.entry(StorageKey::new(addr, key)).or_default();
                if acc.disqualified {
                    continue;
                }
                acc.has_delta = true;
                let Some(new_add) = acc.add.checked_add(delta) else {
                    acc.disqualified = true;
                    continue;
                };
                acc.add = new_add;
                if delta >= acc.net_neg {
                    let rem = delta - acc.net_neg;
                    acc.net_neg = U256::ZERO;
                    let Some(np) = acc.net_pos.checked_add(rem) else {
                        acc.disqualified = true;
                        continue;
                    };
                    acc.net_pos = np;
                    if acc.net_pos > acc.max_credit {
                        acc.max_credit = acc.net_pos;
                    }
                } else {
                    acc.net_neg -= delta;
                }
            }
            StorageAction::Sdec(addr, key, _sload, delta) => {
                if !addr.is_tip20() && addr != TIP_FEE_MANAGER_ADDRESS {
                    continue;
                }
                let acc = per_slot.entry(StorageKey::new(addr, key)).or_default();
                if acc.disqualified {
                    continue;
                }
                acc.has_delta = true;
                let Some(new_sub) = acc.sub.checked_add(delta) else {
                    acc.disqualified = true;
                    continue;
                };
                acc.sub = new_sub;
                if delta >= acc.net_pos {
                    let rem = delta - acc.net_pos;
                    acc.net_pos = U256::ZERO;
                    let Some(nn) = acc.net_neg.checked_add(rem) else {
                        acc.disqualified = true;
                        continue;
                    };
                    acc.net_neg = nn;
                    if acc.net_neg > acc.max_debit {
                        acc.max_debit = acc.net_neg;
                    }
                } else {
                    acc.net_pos -= delta;
                }
            }
            StorageAction::Sload(addr, key, _)
            | StorageAction::Sstore(addr, key, _, _)
            | StorageAction::FeeTokenBalanceCheck(addr, key, _, _, _) => {
                if addr.is_tip20() || addr == TIP_FEE_MANAGER_ADDRESS {
                    per_slot
                        .entry(StorageKey::new(addr, key))
                        .or_default()
                        .disqualified = true;
                }
            }
            StorageAction::FeeAmmSwap(key, _, _)
            | StorageAction::FeeAmmLiquidityCheck(key, _, _, _) => {
                per_slot
                    .entry(StorageKey::new(TIP_FEE_MANAGER_ADDRESS, key))
                    .or_default()
                    .disqualified = true;
            }
            StorageAction::Marker(_) | StorageAction::ConfigCommitment(_, _, _) => {}
        }
    }

    let mut out = Vec::new();
    for (sk, acc) in per_slot {
        if acc.disqualified || !acc.has_delta {
            continue;
        }
        if read_set.read_version_of(&MemoryLocation::Storage(sk.address(), sk.key()))
            != Some(ReadVersion::Base)
        {
            continue;
        }
        let Some((orig, cur)) = pending.get_storage(&sk.address(), &sk.key()) else {
            continue;
        };
        if orig.is_zero() || cur.is_zero() {
            continue;
        }
        let expected = orig
            .checked_add(acc.add)
            .and_then(|v| v.checked_sub(acc.sub));
        if expected != Some(cur) {
            continue;
        }
        out.push((
            sk,
            StorageDelta {
                max_debit: acc.max_debit,
                max_credit: acc.max_credit,
                add: acc.add,
                sub: acc.sub,
            },
        ));
    }
    out
}

#[inline]
fn clone_info_no_code(info: &AccountInfo) -> AccountInfo {
    AccountInfo {
        code: None,
        ..info.clone()
    }
}

#[inline]
fn zone_runtime_fork_for_pre_exec(spec: TempoHardfork) -> Option<TempoHardfork> {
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

/// Computes the pre-execution `BundleState` via a zero-EVM-allocation fast path when the block is
/// on the standard non-boundary path (empty withdrawals, no consensus proposer check, all active
/// boundary precompiles already deployed, and standard EIP-2935 / EIP-4788 system contracts),
/// automatically falling back to `TempoBlockExecutor::apply_pre_execution_changes` for any
/// boundary, fork transition, genesis, or custom system-contract block.
fn compute_pre_execution_bundle<DB: DatabaseRef + Sync>(
    evm_config: &TempoEvmConfig,
    evm_env: &TempoEvmEnv,
    block: &SealedBlock<TempoBlock>,
    base_db: &DB,
) -> Result<reth_evm::BundleState, BlockExecutionError> {
    if let Some(bundle) = try_fast_pre_execution_bundle(evm_config, evm_env, block, base_db)? {
        return Ok(bundle);
    }
    let mut pre_exec = evm_config
        .executor_for_block(RefDbAdapter(base_db), block)
        .map_err(BlockExecutionError::other)?;
    pre_exec.apply_pre_execution_changes()?;
    Ok(pre_exec.into_state())
}

fn try_fast_pre_execution_bundle<DB: DatabaseRef + Sync>(
    evm_config: &TempoEvmConfig,
    evm_env: &TempoEvmEnv,
    block: &SealedBlock<TempoBlock>,
    base_db: &DB,
) -> Result<Option<reth_evm::BundleState>, BlockExecutionError> {
    if block
        .body()
        .withdrawals
        .as_ref()
        .is_some_and(|w| !w.is_empty())
    {
        return Ok(None);
    }

    let spec = evm_env.spec;
    if spec.is_t14() && evm_env.block.ext.proposer_public_key.is_some() {
        return Ok(None);
    }

    let header = &block.header().inner;
    let block_number = header.number;
    let ts = header.timestamp;
    if block_number == 0 || ts == 0 {
        return Ok(None);
    }

    let chain_spec = evm_config.chain_spec();
    if chain_spec
        .ethereum_fork_activation(EthereumHardfork::Dao)
        .transitions_at_block(block_number)
    {
        return Ok(None);
    }

    let runtime_fork = zone_runtime_fork_for_pre_exec(spec);
    let genesis_spec = chain_spec.tempo_hardfork_at(chain_spec.genesis().timestamp);
    if runtime_fork.is_some() && runtime_fork != zone_runtime_fork_for_pre_exec(genesis_spec) {
        return Ok(None);
    }

    let has_code = |addr: Address| -> Result<bool, BlockExecutionError> {
        Ok(base_db
            .get_account(&addr)
            .map_err(|e| BlockExecutionError::msg(format!("pre-exec read account {addr}: {e}")))?
            .is_some_and(|info| !info.is_empty_code_hash()))
    };

    if spec.is_t2() && !has_code(VALIDATOR_CONFIG_V2_ADDRESS)? {
        return Ok(None);
    }
    if spec.is_t3()
        && (!has_code(SIGNATURE_VERIFIER_ADDRESS)? || !has_code(ADDRESS_REGISTRY_ADDRESS)?)
    {
        return Ok(None);
    }
    if spec.is_t5() && !has_code(TIP20_CHANNEL_RESERVE_ADDRESS)? {
        return Ok(None);
    }
    if spec.is_t6() && !has_code(RECEIVE_POLICY_GUARD_ADDRESS)? {
        return Ok(None);
    }
    if spec.is_t7() && !has_code(STORAGE_CREDITS_ADDRESS)? {
        return Ok(None);
    }
    if spec.is_t8() && !has_code(CURRENT_COMMITTEE_ADDRESS)? {
        return Ok(None);
    }
    if spec.is_t10() && !has_code(ZONE_FACTORY_ADDRESS)? {
        return Ok(None);
    }
    if spec.is_t14() && !has_code(CONFIGURABLE_ACCOUNT_ADDRESS)? {
        return Ok(None);
    }

    static HISTORY_CODE_HASH: OnceLock<B256> = OnceLock::new();
    static BEACON_CODE_HASH: OnceLock<B256> = OnceLock::new();
    let history_code_hash =
        *HISTORY_CODE_HASH.get_or_init(|| keccak256(HISTORY_STORAGE_CODE.as_ref()));
    let beacon_code_hash = *BEACON_CODE_HASH.get_or_init(|| keccak256(BEACON_ROOTS_CODE.as_ref()));

    let mut pending = PendingState::default();

    // EIP-4788 beacon roots (disabled in T13+, active pre-T13 when Cancun is active).
    if !spec.is_t13() && chain_spec.is_cancun_active_at_timestamp(ts) {
        let Some(parent_beacon_root) = header.parent_beacon_block_root else {
            return Ok(None);
        };
        if let Some(acct) = base_db
            .get_account(&BEACON_ROOTS_ADDRESS)
            .map_err(|e| BlockExecutionError::msg(format!("pre-exec read beacon roots: {e}")))?
            && !acct.is_empty_code_hash()
        {
            if acct.code_hash != beacon_code_hash {
                return Ok(None);
            }
            let ring_idx = Word::from(ts % 8191);
            let root_slot = Word::from((ts % 8191) + 8191);
            let orig_ts = base_db
                .get_storage(&BEACON_ROOTS_ADDRESS, &ring_idx)
                .map_err(|e| BlockExecutionError::msg(format!("pre-exec read beacon ts: {e}")))?;
            let orig_root = base_db
                .get_storage(&BEACON_ROOTS_ADDRESS, &root_slot)
                .map_err(|e| {
                    BlockExecutionError::msg(format!("pre-exec read beacon root: {e}"))
                })?;
            let new_ts = Word::from(ts);
            let new_root = Word::from_be_bytes(parent_beacon_root.0);
            if orig_ts != new_ts || orig_root != new_root {
                let info = clone_info_no_code(&acct);
                pending.insert_account(BEACON_ROOTS_ADDRESS, Some(info.clone()), Some(info));
                pending.insert_storage(BEACON_ROOTS_ADDRESS, ring_idx, orig_ts, new_ts);
                pending.insert_storage(BEACON_ROOTS_ADDRESS, root_slot, orig_root, new_root);
            }
        }
    }

    // EIP-2935 historical block hashes (active whenever Prague is active and block_number > 0).
    if chain_spec.is_prague_active_at_timestamp(ts)
        && let Some(acct) = base_db
            .get_account(&HISTORY_STORAGE_ADDRESS)
            .map_err(|e| BlockExecutionError::msg(format!("pre-exec read history storage: {e}")))?
        && !acct.is_empty_code_hash()
    {
        if acct.code_hash != history_code_hash {
            return Ok(None);
        }
        let slot = Word::from((block_number - 1) % 8191);
        let orig = base_db
            .get_storage(&HISTORY_STORAGE_ADDRESS, &slot)
            .map_err(|e| BlockExecutionError::msg(format!("pre-exec read history slot: {e}")))?;
        let new_val = Word::from_be_bytes(header.parent_hash.0);
        if orig != new_val {
            let info = clone_info_no_code(&acct);
            pending.insert_account(HISTORY_STORAGE_ADDRESS, Some(info.clone()), Some(info));
            pending.insert_storage(HISTORY_STORAGE_ADDRESS, slot, orig, new_val);
        }
    }

    let mut block_state = BlockState::new();
    if !pending.is_empty() {
        for changes in pending.account_changes() {
            block_state.commit_account_changes(changes, None);
        }
    }
    Ok(Some(block_state.into_bundle()))
}

/// Checks one transaction's read_set and write_set against all commutative delta slots, deferred
/// fee-collector slots, expiring ring_ptr, validator token, and storage wipes.
///
/// Checking `first < tx_idx` is 100% mathematically equivalent to the sequential Pass 1 check
/// where delta/fee entries from `0..tx_idx` were inserted before checking `tx_idx`.
#[allow(clippy::too_many_arguments)]
#[inline]
fn check_tx_rw_conflicts(
    tx_idx: usize,
    outcome: &TxParallelOutcome<crate::TempoEvmTypes, TempoTxMeta>,
    delta_balances: &HashMap<StorageKey, (U256, U256, usize)>,
    dirty_delta_addrs: &SmallAddrFirstTx,
    dirty_fee_slots: &SmallSlotFirstTx,
    dirty_fee_addrs: &SmallAddrFirstTx,
    use_expiring_reservation: bool,
    ring_ptr_slot: U256,
    validator_token_slot: U256,
) -> Option<String> {
    let has_dirty_delta = !dirty_delta_addrs.is_empty();
    let has_dirty_fee = !dirty_fee_addrs.is_empty();

    for &(loc, _) in &outcome.read_set.reads {
        if let MemoryLocation::Storage(addr, key) = loc {
            if has_dirty_delta
                && dirty_delta_addrs
                    .first_tx(&addr)
                    .is_some_and(|first| first < tx_idx)
            {
                let sk = StorageKey::new(addr, key);
                if delta_balances
                    .get(&sk)
                    .is_some_and(|&(_, _, first)| first < tx_idx)
                {
                    return Some(format!(
                        "non_delta_read_dirty tx={tx_idx} addr={addr} key={key:#x}"
                    ));
                }
            }
            if has_dirty_fee
                && dirty_fee_addrs
                    .first_tx(&addr)
                    .is_some_and(|first| first < tx_idx)
            {
                let sk = StorageKey::new(addr, key);
                if dirty_fee_slots
                    .first_tx(&sk)
                    .is_some_and(|first| first < tx_idx)
                {
                    return Some(format!(
                        "non_delta_read_dirty tx={tx_idx} addr={addr} key={key:#x}"
                    ));
                }
            }
            if use_expiring_reservation
                && addr == NONCE_PRECOMPILE_ADDRESS
                && key == ring_ptr_slot
                && outcome.meta.expiring_rank.is_none()
            {
                return Some(format!("non_expiring_read_ring_ptr tx={tx_idx}"));
            }
        }
    }

    for (loc, _) in &outcome.write_set.writes {
        if let MemoryLocation::Storage(addr, key) = *loc {
            if has_dirty_delta
                && dirty_delta_addrs
                    .first_tx(&addr)
                    .is_some_and(|first| first < tx_idx)
            {
                let sk = StorageKey::new(addr, key);
                if delta_balances
                    .get(&sk)
                    .is_some_and(|&(_, _, first)| first < tx_idx)
                {
                    let rv = outcome.read_set.read_version_of(loc);
                    return Some(format!(
                        "non_delta_write_dirty tx={tx_idx} addr={addr} key={key:#x} rv={rv:?} deltas_len={}",
                        outcome.storage_deltas.len()
                    ));
                }
            }
            if has_dirty_fee
                && dirty_fee_addrs
                    .first_tx(&addr)
                    .is_some_and(|first| first < tx_idx)
            {
                let sk = StorageKey::new(addr, key);
                if dirty_fee_slots
                    .first_tx(&sk)
                    .is_some_and(|first| first < tx_idx)
                {
                    let rv = outcome.read_set.read_version_of(loc);
                    return Some(format!(
                        "non_delta_write_dirty tx={tx_idx} addr={addr} key={key:#x} rv={rv:?} deltas_len={}",
                        outcome.storage_deltas.len()
                    ));
                }
            }
            if use_expiring_reservation
                && addr == NONCE_PRECOMPILE_ADDRESS
                && key == ring_ptr_slot
            {
                return Some(format!("write_ring_ptr tx={tx_idx}"));
            }
            if addr == TIP_FEE_MANAGER_ADDRESS && key == validator_token_slot {
                return Some(format!("write_validator_token tx={tx_idx}"));
            }
        } else if let MemoryLocation::StorageWipe(addr) = *loc
            && (dirty_delta_addrs
                .first_tx(&addr)
                .is_some_and(|first| first < tx_idx)
                || dirty_fee_addrs
                    .first_tx(&addr)
                    .is_some_and(|first| first < tx_idx)
                || addr == NONCE_PRECOMPILE_ADDRESS
                || addr == TIP_FEE_MANAGER_ADDRESS)
        {
            return Some(format!("storage_wipe tx={tx_idx} addr={addr}"));
        }
    }

    None
}

/// Stack-allocated small map `Address -> first_tx_idx` (zero heap allocations up to 8 addresses,
/// overflowing to a `HashMap` if a block touches > 8 distinct TIP-20 / fee-manager contracts).
#[derive(Default)]
struct SmallAddrFirstTx {
    inline: [(Address, usize); 8],
    len: usize,
    overflow: Option<HashMap<Address, usize>>,
}

impl SmallAddrFirstTx {
    #[inline]
    fn is_empty(&self) -> bool {
        self.len == 0
    }

    #[inline]
    fn first_tx(&self, addr: &Address) -> Option<usize> {
        if self.len == 0 {
            return None;
        }
        let n = self.len.min(8);
        for i in 0..n {
            if self.inline[i].0 == *addr {
                return Some(self.inline[i].1);
            }
        }
        self.overflow.as_ref().and_then(|map| map.get(addr).copied())
    }

    #[inline]
    fn insert(&mut self, addr: Address, tx_idx: usize) {
        if self.first_tx(&addr).is_some() {
            return;
        }
        if self.len < 8 {
            self.inline[self.len] = (addr, tx_idx);
            self.len += 1;
        } else {
            self.overflow
                .get_or_insert_with(HashMap::default)
                .insert(addr, tx_idx);
            self.len += 1;
        }
    }
}

/// Stack-allocated small map `StorageKey -> first_tx_idx` (zero heap allocations up to 8 slots,
/// used for deferred fee-collector slots where blocks normally have only 2 entries).
struct SmallSlotFirstTx {
    inline: [(StorageKey, usize); 8],
    len: usize,
    overflow: Option<HashMap<StorageKey, usize>>,
}

impl Default for SmallSlotFirstTx {
    #[inline]
    fn default() -> Self {
        Self {
            inline: [(StorageKey::new(Address::ZERO, Word::ZERO), 0); 8],
            len: 0,
            overflow: None,
        }
    }
}

impl SmallSlotFirstTx {
    #[inline]
    fn first_tx(&self, sk: &StorageKey) -> Option<usize> {
        if self.len == 0 {
            return None;
        }
        let n = self.len.min(8);
        for i in 0..n {
            if self.inline[i].0 == *sk {
                return Some(self.inline[i].1);
            }
        }
        self.overflow.as_ref().and_then(|map| map.get(sk).copied())
    }

    #[inline]
    fn insert(&mut self, sk: StorageKey, tx_idx: usize) {
        if self.first_tx(&sk).is_some() {
            return;
        }
        if self.len < 8 {
            self.inline[self.len] = (sk, tx_idx);
            self.len += 1;
        } else {
            self.overflow
                .get_or_insert_with(HashMap::default)
                .insert(sk, tx_idx);
            self.len += 1;
        }
    }
}

/// Sequential Pass 2 fallback for small blocks (< 128 txs) or single-threaded / non-engine builds.
#[allow(clippy::too_many_arguments)]
fn sequential_pass2_bundle<DB: DatabaseRef>(
    outcomes: Vec<TxParallelOutcome<crate::TempoEvmTypes, TempoTxMeta>>,
    txs: &[Recovered<TempoTxEnvelope>],
    cumulative_gas_per_tx: &[u64],
    pre_exec_bundle: &reth_evm::BundleState,
    delta_balances: HashMap<StorageKey, (U256, U256, usize)>,
    fee_and_ptr_slots: Vec<(Address, U256, U256, U256)>,
    overlay_db: &DB,
    skip_reverts: bool,
) -> Result<(reth_evm::BundleState, Vec<TempoReceipt>), BlockExecutionError> {
    let mut block_state = BlockState::new();
    apply_bundle_to_block_state(&mut block_state, pre_exec_bundle);
    let mut receipts = Vec::with_capacity(txs.len());
    let receipt_builder = TempoReceiptBuilder::default();
    for (tx_idx, outcome) in outcomes.into_iter().enumerate() {
        for changes in outcome.pending_state.account_changes() {
            block_state.commit_account_changes(changes, None);
        }
        let receipt = receipt_builder.build_receipt::<crate::TempoEvmTypes>(ReceiptBuilderCtx {
            tx_type: txs[tx_idx].inner().tx_type(),
            result: outcome.result,
            cumulative_gas_used: cumulative_gas_per_tx[tx_idx],
        });
        receipts.push(receipt);
    }

    let mut final_pending = PendingState::default();
    let ensure_acct = |pending: &mut PendingState, addr: Address| -> Result<(), BlockExecutionError> {
        if pending.account_info(&addr).is_none() {
            let info = overlay_db
                .get_account(&addr)
                .map_err(|e| BlockExecutionError::msg(format!("read account {addr}: {e}")))?;
            pending.insert_account(addr, info.clone(), info);
        }
        Ok(())
    };
    for (sk, (base_val, final_val, _)) in delta_balances {
        if base_val != final_val {
            ensure_acct(&mut final_pending, sk.address())?;
            final_pending.insert_storage(sk.address(), sk.key(), base_val, final_val);
        }
    }
    for (addr, slot, orig, new_val) in fee_and_ptr_slots {
        ensure_acct(&mut final_pending, addr)?;
        final_pending.insert_storage(addr, slot, orig, new_val);
    }
    if !final_pending.is_empty() {
        for changes in final_pending.account_changes() {
            block_state.commit_account_changes(changes, None);
        }
    }

    let mut bundle = block_state.into_bundle();
    if skip_reverts {
        bundle.reverts = evm2::block::bundle_state::Reverts::new(Vec::new());
        bundle.reverts_size = 0;
    }
    Ok((bundle, receipts))
}

/// Sharded Parallel Pass 2 directly into `BundleState`:
/// 1. Splits `outcomes` into `P` chunks and folds each chunk's `PendingState`s + builds receipts
///    (and drops per-tx scratch maps) in parallel across worker threads.
/// 2. Groups transitions by `Address` (prepending `pre_exec_bundle` and appending `delta_balances`
///    + `fee_and_ptr_slots` in exact chronological order).
/// 3. Reduces every account in parallel across cores, using 64-way slot-sharded reduction +
///    `rayon::join` for simultaneous `BundleAccount.storage` and `AccountRevert.storage`
///    construction on mega-accounts (such as `PATH_USD` and `NONCE_PRECOMPILE`), with exact
///    `evm2` `TransitionAccount` delegation for any wiped/selfdestructed account. When
///    `skip_reverts == true`, skips allocating/building `AccountRevert` maps altogether while
///    preserving 100% bit-exact `BundleState.state`, `contracts`, and `state_size`.
#[cfg(feature = "engine")]
#[allow(clippy::too_many_arguments)]
fn parallel_pass2_sharded_bundle<DB: DatabaseRef>(
    outcomes: Vec<TxParallelOutcome<crate::TempoEvmTypes, TempoTxMeta>>,
    txs: &[Recovered<TempoTxEnvelope>],
    cumulative_gas_per_tx: &[u64],
    pre_exec_bundle: reth_evm::BundleState,
    delta_balances: HashMap<StorageKey, (U256, U256, usize)>,
    fee_and_ptr_slots: Vec<(Address, U256, U256, U256)>,
    overlay_db: &DB,
    num_threads: usize,
    skip_reverts: bool,
) -> Result<(reth_evm::BundleState, Vec<TempoReceipt>), BlockExecutionError> {
    use alloy_primitives::map::U256Map;
    use evm2::block::bundle_state::{
        AccountInfoRevert, AccountRevert, AccountStatus, BundleAccount, BundleState, RevertToSlot,
        Reverts, StorageSlot as BundleStorageSlot, TransitionAccount,
    };
    use evm2::evm::AccountChanges;
    use rayon::prelude::*;

    #[inline]
    fn loaded_status(info: Option<&AccountInfo>) -> AccountStatus {
        match info {
            None => AccountStatus::LoadedNotExisting,
            Some(info) if info.is_empty() => AccountStatus::LoadedEmptyEIP161,
            Some(_) => AccountStatus::Loaded,
        }
    }

    #[inline]
    fn merge_account_status(
        lhs: AccountStatus,
        rhs: AccountStatus,
        rhs_original: Option<&AccountInfo>,
    ) -> AccountStatus {
        match rhs {
            AccountStatus::Destroyed | AccountStatus::DestroyedAgain => lhs.on_selfdestructed(),
            AccountStatus::DestroyedChanged => AccountStatus::DestroyedChanged,
            AccountStatus::InMemoryChange => {
                if lhs.was_destroyed() {
                    AccountStatus::DestroyedChanged
                } else {
                    lhs.on_created()
                }
            }
            AccountStatus::Changed => lhs.on_changed(
                rhs_original.is_none_or(|i| i.nonce == 0 && i.is_empty_code_hash()),
            ),
            AccountStatus::Loaded
            | AccountStatus::LoadedNotExisting
            | AccountStatus::LoadedEmptyEIP161 => lhs,
        }
    }

    #[inline]
    fn merge_slot_non_wiped(
        map: &mut U256Map<BundleStorageSlot>,
        key: U256,
        slot: BundleStorageSlot,
    ) {
        match map.entry(key) {
            alloy_primitives::map::Entry::Vacant(e) => {
                e.insert(slot);
            }
            alloy_primitives::map::Entry::Occupied(mut e) => {
                if e.get().original_value() == slot.present_value() {
                    e.remove();
                } else {
                    e.get_mut().present_value = slot.present_value();
                }
            }
        }
    }

    fn commit_account_changes_into(
        transitions: &mut AddressMap<TransitionAccount>,
        contracts: &mut B256Map<Bytecode>,
        changes: AccountChanges<'_>,
    ) {
        if !changes.is_changed() {
            return;
        }
        if let Some((hash, code)) = changes.code {
            contracts.entry(hash).or_insert_with(|| code.clone());
        }
        let address = changes.address;
        let created = changes.created;
        let wiped = changes.storage.wiped;
        let original = changes.original.map(clone_info_no_code);
        let current = changes.current.map(clone_info_no_code);

        let entry = transitions.entry(address);
        let previous_status = match &entry {
            alloy_primitives::map::Entry::Occupied(e) => e.get().status,
            alloy_primitives::map::Entry::Vacant(_) => loaded_status(original.as_ref()),
        };
        let status = if current.is_none() {
            previous_status.on_selfdestructed()
        } else if wiped {
            AccountStatus::DestroyedChanged
        } else if created {
            previous_status.on_created()
        } else {
            previous_status.on_changed(
                original
                    .as_ref()
                    .is_none_or(|i| i.nonce == 0 && i.is_empty_code_hash()),
            )
        };

        match entry {
            alloy_primitives::map::Entry::Vacant(e) => {
                let mut storage =
                    U256Map::with_capacity_and_hasher(changes.storage.slots.len(), Default::default());
                for (&key, value) in changes.storage.changed_slots() {
                    storage.insert(key, BundleStorageSlot::new_changed(value.original, value.current));
                }
                e.insert(TransitionAccount {
                    info: current,
                    status,
                    previous_info: original,
                    previous_status,
                    storage,
                    storage_was_destroyed: wiped,
                });
            }
            alloy_primitives::map::Entry::Occupied(mut e) => {
                let account = e.get_mut();
                account.info = current;
                account.status = status;
                if wiped
                    || matches!(status, AccountStatus::Destroyed | AccountStatus::DestroyedAgain)
                {
                    account.storage.clear();
                    account.storage.reserve(changes.storage.slots.len());
                    for (&key, value) in changes.storage.changed_slots() {
                        account.storage.insert(
                            key,
                            BundleStorageSlot::new_changed(value.original, value.current),
                        );
                    }
                    account.storage_was_destroyed = true;
                } else {
                    let wiped_lifetime = account.storage_was_destroyed || status.was_destroyed();
                    account.storage.reserve(changes.storage.slots.len());
                    for (&key, value) in changes.storage.changed_slots() {
                        let slot = BundleStorageSlot::new_changed(value.original, value.current);
                        match account.storage.entry(key) {
                            alloy_primitives::map::Entry::Vacant(se) => {
                                se.insert(slot);
                            }
                            alloy_primitives::map::Entry::Occupied(mut se) => {
                                if !wiped_lifetime
                                    && se.get().original_value() == slot.present_value()
                                {
                                    se.remove();
                                } else {
                                    se.get_mut().present_value = slot.present_value();
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    fn transition_to_bundle_and_revert(
        transition: TransitionAccount,
    ) -> Option<(BundleAccount, AccountRevert)> {
        if matches!(
            transition.status,
            AccountStatus::Changed | AccountStatus::InMemoryChange
        ) {
            let mut present_bundle = BundleAccount::new(
                transition.previous_info.clone(),
                transition.previous_info.clone(),
                U256Map::default(),
                transition.previous_status,
            );
            let revert = present_bundle.update_and_create_revert(transition)?;
            Some((present_bundle, revert))
        } else {
            let present_bundle = transition.present_bundle_account();
            let revert = transition.create_revert()?;
            Some((present_bundle, revert))
        }
    }

    fn reduce_account_to_bundle_and_revert(
        chunks: Vec<TransitionAccount>,
        extra_slots: Vec<(U256, BundleStorageSlot)>,
        extra_info: Option<Option<AccountInfo>>,
        skip_reverts: bool,
    ) -> Option<(BundleAccount, Option<AccountRevert>)> {
        // Fold chronological account metadata & status and detect any wipe/selfdestruct.
        let mut iter = chunks.iter();
        let (previous_info, previous_status, mut cur_info, mut cur_status, mut any_destroyed) =
            if let Some(first) = iter.next() {
                let d = first.storage_was_destroyed
                    || matches!(
                        first.status,
                        AccountStatus::Destroyed | AccountStatus::DestroyedAgain
                    );
                (
                    first.previous_info.clone(),
                    first.previous_status,
                    first.info.clone(),
                    first.status,
                    d,
                )
            } else {
                // Only extra_slots (delta_balances / fee / ring_ptr) touched this account.
                let info = extra_info.clone().flatten();
                let prev_status = loaded_status(info.as_ref());
                let st = prev_status.on_changed(
                    info.as_ref()
                        .is_none_or(|i| i.nonce == 0 && i.is_empty_code_hash()),
                );
                (info.clone(), prev_status, info, st, false)
            };

        for c in iter {
            cur_status = merge_account_status(cur_status, c.status, c.previous_info.as_ref());
            cur_info = c.info.clone();
            if c.storage_was_destroyed
                || matches!(
                    c.status,
                    AccountStatus::Destroyed | AccountStatus::DestroyedAgain
                )
            {
                any_destroyed = true;
            }
        }

        if !extra_slots.is_empty() && !chunks.is_empty() {
            let extra_orig = extra_info.flatten();
            cur_status = cur_status.on_changed(
                extra_orig
                    .as_ref()
                    .is_none_or(|i| i.nonce == 0 && i.is_empty_code_hash()),
            );
            cur_info = extra_orig;
        }

        // Rare wipe / selfdestruct path: exact sequential TransitionAccount merge + evm2 revert.
        if any_destroyed {
            let mut acc_iter = chunks.into_iter();
            let mut lhs = acc_iter.next().expect("any_destroyed requires >= 1 chunk");
            for rhs in acc_iter {
                let new_status =
                    merge_account_status(lhs.status, rhs.status, rhs.previous_info.as_ref());
                lhs.info = rhs.info;
                lhs.status = new_status;
                if rhs.storage_was_destroyed
                    || matches!(
                        rhs.status,
                        AccountStatus::Destroyed | AccountStatus::DestroyedAgain
                    )
                {
                    lhs.storage = rhs.storage;
                    lhs.storage_was_destroyed = true;
                } else {
                    let wiped_lifetime =
                        lhs.storage_was_destroyed || new_status.was_destroyed();
                    lhs.storage.reserve(rhs.storage.len());
                    for (key, slot) in rhs.storage {
                        match lhs.storage.entry(key) {
                            alloy_primitives::map::Entry::Vacant(e) => {
                                e.insert(slot);
                            }
                            alloy_primitives::map::Entry::Occupied(mut e) => {
                                if !wiped_lifetime
                                    && e.get().original_value() == slot.present_value()
                                {
                                    e.remove();
                                } else {
                                    e.get_mut().present_value = slot.present_value();
                                }
                            }
                        }
                    }
                }
            }
            if !extra_slots.is_empty() {
                lhs.info = cur_info;
                lhs.status = cur_status;
                let wiped_lifetime = lhs.storage_was_destroyed || cur_status.was_destroyed();
                lhs.storage.reserve(extra_slots.len());
                for (key, slot) in extra_slots {
                    match lhs.storage.entry(key) {
                        alloy_primitives::map::Entry::Vacant(e) => {
                            e.insert(slot);
                        }
                        alloy_primitives::map::Entry::Occupied(mut e) => {
                            if !wiped_lifetime
                                && e.get().original_value() == slot.present_value()
                            {
                                e.remove();
                            } else {
                                e.get_mut().present_value = slot.present_value();
                            }
                        }
                    }
                }
            }
            return transition_to_bundle_and_revert(lhs)
                .map(|(bundle, revert)| (bundle, if skip_reverts { None } else { Some(revert) }));
        }

        // Fast non-wiped path: 64-way parallel slot-sharded merge + simultaneous rayon::join
        // storage/revert construction for mega-accounts (PATH_USD, NONCE_PRECOMPILE, etc.),
        // or single pre-sized HashMap for small accounts! When skip_reverts == true, skip
        // allocating and populating AccountRevert.storage completely.
        let total_slots_est: usize =
            chunks.iter().map(|c| c.storage.len()).sum::<usize>() + extra_slots.len();

        let (storage, revert_storage) = if total_slots_est >= 512 {
            const SHARDS: usize = 64;
            const MASK: usize = SHARDS - 1;

            let (chunk_buckets, extra_buckets) = rayon::join(
                || {
                    chunks
                        .into_par_iter()
                        .map(|c| {
                            let mut b: Vec<Vec<(U256, BundleStorageSlot)>> =
                                (0..SHARDS).map(|_| Vec::new()).collect();
                            for (k, slot) in c.storage {
                                let s = (k.as_limbs()[0] as usize) & MASK;
                                b[s].push((k, slot));
                            }
                            b
                        })
                        .collect::<Vec<_>>()
                },
                || {
                    if extra_slots.is_empty() {
                        Vec::new()
                    } else if extra_slots.len() >= 512 {
                        extra_slots
                            .par_chunks(256)
                            .map(|slice| {
                                let mut b: Vec<Vec<(U256, BundleStorageSlot)>> =
                                    (0..SHARDS).map(|_| Vec::new()).collect();
                                for &(k, slot) in slice {
                                    let s = (k.as_limbs()[0] as usize) & MASK;
                                    b[s].push((k, slot));
                                }
                                b
                            })
                            .collect::<Vec<_>>()
                    } else {
                        let mut b: Vec<Vec<(U256, BundleStorageSlot)>> =
                            (0..SHARDS).map(|_| Vec::new()).collect();
                        for (k, slot) in extra_slots {
                            let s = (k.as_limbs()[0] as usize) & MASK;
                            b[s].push((k, slot));
                        }
                        vec![b]
                    }
                },
            );

            let merged_shards: Vec<Vec<(U256, BundleStorageSlot)>> = (0..SHARDS)
                .into_par_iter()
                .map(|s| {
                    let est: usize = chunk_buckets.iter().map(|cb| cb[s].len()).sum::<usize>()
                        + extra_buckets.iter().map(|eb| eb[s].len()).sum::<usize>();
                    if est == 0 {
                        return Vec::new();
                    }
                    let mut map: U256Map<BundleStorageSlot> =
                        U256Map::with_capacity_and_hasher(est, Default::default());
                    for cb in &chunk_buckets {
                        for &(k, slot) in &cb[s] {
                            merge_slot_non_wiped(&mut map, k, slot);
                        }
                    }
                    for eb in &extra_buckets {
                        for &(k, slot) in &eb[s] {
                            merge_slot_non_wiped(&mut map, k, slot);
                        }
                    }
                    map.into_iter().collect()
                })
                .collect();

            let exact_len: usize = merged_shards.iter().map(Vec::len).sum();
            if skip_reverts {
                let mut m = U256Map::with_capacity_and_hasher(exact_len, Default::default());
                for shard in merged_shards {
                    for (k, slot) in shard {
                        m.insert(k, slot);
                    }
                }
                (m, None)
            } else {
                let (m, r) = rayon::join(
                    || {
                        let mut m = U256Map::with_capacity_and_hasher(exact_len, Default::default());
                        for shard in &merged_shards {
                            for &(k, slot) in shard {
                                m.insert(k, slot);
                            }
                        }
                        m
                    },
                    || {
                        let mut r = U256Map::with_capacity_and_hasher(exact_len, Default::default());
                        for shard in &merged_shards {
                            for &(k, slot) in shard {
                                if slot.is_changed() {
                                    r.insert(k, RevertToSlot::Some(slot.original_value()));
                                }
                            }
                        }
                        r
                    },
                );
                (m, Some(r))
            }
        } else if chunks.len() == 1 && extra_slots.is_empty() {
            let storage = chunks.into_iter().next().unwrap().storage;
            if skip_reverts {
                (storage, None)
            } else {
                let mut revert_storage =
                    U256Map::with_capacity_and_hasher(storage.len(), Default::default());
                for (&k, &slot) in &storage {
                    if slot.is_changed() {
                        revert_storage.insert(k, RevertToSlot::Some(slot.original_value()));
                    }
                }
                (storage, Some(revert_storage))
            }
        } else {
            let mut storage =
                U256Map::with_capacity_and_hasher(total_slots_est, Default::default());
            for c in chunks {
                for (k, slot) in c.storage {
                    merge_slot_non_wiped(&mut storage, k, slot);
                }
            }
            for (k, slot) in extra_slots {
                merge_slot_non_wiped(&mut storage, k, slot);
            }
            if skip_reverts {
                (storage, None)
            } else {
                let mut revert_storage =
                    U256Map::with_capacity_and_hasher(storage.len(), Default::default());
                for (&k, &slot) in &storage {
                    if slot.is_changed() {
                        revert_storage.insert(k, RevertToSlot::Some(slot.original_value()));
                    }
                }
                (storage, Some(revert_storage))
            }
        };

        match cur_status {
            AccountStatus::Changed => {
                if skip_reverts {
                    let info_changed = previous_info != cur_info;
                    let has_changed_storage = storage.values().any(|s| s.is_changed());
                    if !info_changed && !has_changed_storage {
                        None
                    } else {
                        let final_storage = match previous_status {
                            AccountStatus::Changed | AccountStatus::Loaded => storage,
                            AccountStatus::LoadedEmptyEIP161 => U256Map::default(),
                            _ => unreachable!(
                                "Invalid state transfer to Changed from {previous_status:?}"
                            ),
                        };
                        let bundle = BundleAccount::new(
                            previous_info,
                            cur_info,
                            final_storage,
                            AccountStatus::Changed,
                        );
                        Some((bundle, None))
                    }
                } else {
                    let info_revert = if previous_info != cur_info {
                        AccountInfoRevert::RevertTo(previous_info.clone().unwrap_or_default())
                    } else {
                        AccountInfoRevert::DoNothing
                    };
                    let final_storage = match previous_status {
                        AccountStatus::Changed | AccountStatus::Loaded => storage,
                        AccountStatus::LoadedEmptyEIP161 => U256Map::default(),
                        _ => unreachable!(
                            "Invalid state transfer to Changed from {previous_status:?}"
                        ),
                    };
                    let revert = AccountRevert {
                        account: info_revert,
                        storage: revert_storage.expect("revert_storage built when skip_reverts=false"),
                        previous_status,
                        wipe_storage: false,
                    };
                    if revert.is_empty() {
                        None
                    } else {
                        let bundle = BundleAccount::new(
                            previous_info,
                            cur_info,
                            final_storage,
                            AccountStatus::Changed,
                        );
                        Some((bundle, Some(revert)))
                    }
                }
            }
            AccountStatus::InMemoryChange => {
                if skip_reverts {
                    let info_reverted = match previous_status {
                        AccountStatus::Loaded
                        | AccountStatus::InMemoryChange
                        | AccountStatus::LoadedEmptyEIP161 => previous_info != cur_info,
                        AccountStatus::LoadedNotExisting => true,
                        _ => unreachable!(
                            "Invalid change to InMemoryChange from {previous_status:?}"
                        ),
                    };
                    let has_changed_storage = storage.values().any(|s| s.is_changed());
                    if !info_reverted && !has_changed_storage {
                        None
                    } else {
                        let bundle = BundleAccount::new(
                            previous_info,
                            cur_info,
                            storage,
                            AccountStatus::InMemoryChange,
                        );
                        Some((bundle, None))
                    }
                } else {
                    let info_revert = match previous_status {
                        AccountStatus::Loaded
                        | AccountStatus::InMemoryChange
                        | AccountStatus::LoadedEmptyEIP161 => {
                            if previous_info != cur_info {
                                AccountInfoRevert::RevertTo(
                                    previous_info.clone().unwrap_or_default(),
                                )
                            } else {
                                AccountInfoRevert::DoNothing
                            }
                        }
                        AccountStatus::LoadedNotExisting => AccountInfoRevert::DeleteIt,
                        _ => unreachable!(
                            "Invalid change to InMemoryChange from {previous_status:?}"
                        ),
                    };
                    let revert = AccountRevert {
                        account: info_revert,
                        storage: revert_storage.expect("revert_storage built when skip_reverts=false"),
                        previous_status,
                        wipe_storage: false,
                    };
                    if revert.is_empty() {
                        None
                    } else {
                        let bundle = BundleAccount::new(
                            previous_info,
                            cur_info,
                            storage,
                            AccountStatus::InMemoryChange,
                        );
                        Some((bundle, Some(revert)))
                    }
                }
            }
            AccountStatus::Loaded
            | AccountStatus::LoadedNotExisting
            | AccountStatus::LoadedEmptyEIP161 => None,
            _ => transition_to_bundle_and_revert(TransitionAccount {
                info: cur_info,
                status: cur_status,
                previous_info,
                previous_status,
                storage,
                storage_was_destroyed: false,
            })
            .map(|(bundle, revert)| (bundle, if skip_reverts { None } else { Some(revert) })),
        }
    }

    // Step A: Split outcomes into P chronological chunks and fold each chunk + build receipts
    // (and drop per-tx PendingState/ReadSet/WriteSet allocations) in parallel!
    let n = outcomes.len();
    let p = num_threads.min(n);
    let chunk_size = n.div_ceil(p);
    let mut starts = Vec::with_capacity(p);
    let mut s = 0usize;
    while s < n {
        starts.push(s);
        s = (s + chunk_size).min(n);
    }
    let mut rem = outcomes;
    let mut outcome_chunks = Vec::with_capacity(starts.len());
    for &start_idx in starts.iter().rev() {
        let chunk = rem.split_off(start_idx);
        outcome_chunks.push((start_idx, chunk));
    }
    outcome_chunks.reverse();

    let chunk_results: Vec<(
        AddressMap<TransitionAccount>,
        B256Map<Bytecode>,
        Vec<TempoReceipt>,
    )> = outcome_chunks
        .into_par_iter()
        .map(|(start_idx, chunk)| {
            let mut local_transitions = AddressMap::with_capacity_and_hasher(32, Default::default());
            let mut local_contracts = B256Map::default();
            let mut local_receipts = Vec::with_capacity(chunk.len());
            let receipt_builder = TempoReceiptBuilder::default();
            for (offset, outcome) in chunk.into_iter().enumerate() {
                let tx_idx = start_idx + offset;
                for changes in outcome.pending_state.account_changes() {
                    commit_account_changes_into(&mut local_transitions, &mut local_contracts, changes);
                }
                let receipt =
                    receipt_builder.build_receipt::<crate::TempoEvmTypes>(ReceiptBuilderCtx {
                        tx_type: txs[tx_idx].inner().tx_type(),
                        result: outcome.result,
                        cumulative_gas_used: cumulative_gas_per_tx[tx_idx],
                    });
                local_receipts.push(receipt);
            }
            (local_transitions, local_contracts, local_receipts)
        })
        .collect();

    // Step B: Group chronological per-address transitions (pre_exec -> chunk 0..P) and partition
    // final delta/fee/ring_ptr slots by address, fetching overlay AccountInfo once per dirty addr.
    let mut all_contracts: B256Map<Bytecode> = pre_exec_bundle.contracts;
    let mut per_addr: AddressMap<Vec<TransitionAccount>> =
        AddressMap::with_capacity_and_hasher(64, Default::default());

    if !pre_exec_bundle.state.is_empty() {
        let mut pre_pending = PendingState::default();
        for (addr, acc) in pre_exec_bundle.state {
            pre_pending.insert_account(addr, acc.original_info, acc.info);
            for (slot, sval) in acc.storage {
                pre_pending.insert_storage(addr, slot, sval.original_value(), sval.present_value);
            }
        }
        let mut pre_transitions = AddressMap::default();
        for changes in pre_pending.account_changes() {
            commit_account_changes_into(&mut pre_transitions, &mut all_contracts, changes);
        }
        for (addr, trans) in pre_transitions {
            per_addr.entry(addr).or_default().push(trans);
        }
    }

    let mut chunk_receipts = Vec::with_capacity(chunk_results.len());
    for (local_trans, local_contracts, local_rc) in chunk_results {
        for (hash, code) in local_contracts {
            all_contracts.entry(hash).or_insert(code);
        }
        for (addr, trans) in local_trans {
            per_addr.entry(addr).or_default().push(trans);
        }
        chunk_receipts.push(local_rc);
    }

    let mut extra_by_addr: AddressMap<Vec<(U256, BundleStorageSlot)>> = AddressMap::default();
    for (sk, (base_val, final_val, _)) in delta_balances {
        if base_val != final_val {
            extra_by_addr
                .entry(sk.address())
                .or_default()
                .push((sk.key(), BundleStorageSlot::new_changed(base_val, final_val)));
        }
    }
    for (addr, slot, orig, new_val) in fee_and_ptr_slots {
        extra_by_addr
            .entry(addr)
            .or_default()
            .push((slot, BundleStorageSlot::new_changed(orig, new_val)));
    }

    let mut extra_info_by_addr: AddressMap<Option<AccountInfo>> =
        AddressMap::with_capacity_and_hasher(extra_by_addr.len(), Default::default());
    for &addr in extra_by_addr.keys() {
        let info = overlay_db
            .get_account(&addr)
            .map_err(|e| BlockExecutionError::msg(format!("read account {addr}: {e}")))?
            .map(|i| clone_info_no_code(&i));
        extra_info_by_addr.insert(addr, info);
    }

    let mut addr_work: Vec<(
        Address,
        Vec<TransitionAccount>,
        Vec<(U256, BundleStorageSlot)>,
        Option<Option<AccountInfo>>,
    )> = Vec::with_capacity(per_addr.len() + extra_by_addr.len());
    for (addr, chunks) in per_addr {
        let extra_slots = extra_by_addr.remove(&addr).unwrap_or_default();
        let extra_info = extra_info_by_addr.remove(&addr);
        addr_work.push((addr, chunks, extra_slots, extra_info));
    }
    for (addr, extra_slots) in extra_by_addr {
        let extra_info = extra_info_by_addr.remove(&addr);
        addr_work.push((addr, Vec::new(), extra_slots, extra_info));
    }

    // Step C: Reduce all accounts in parallel (with 64-way sharded mega-account storage/revert
    // construction) while flattening receipts concurrently!
    let (reduced, receipts) = rayon::join(
        || {
            addr_work
                .into_par_iter()
                .filter_map(|(addr, chunks, extra_slots, extra_info)| {
                    reduce_account_to_bundle_and_revert(
                        chunks,
                        extra_slots,
                        extra_info,
                        skip_reverts,
                    )
                    .map(|(bundle, revert)| (addr, bundle, revert))
                })
                .collect::<Vec<_>>()
        },
        || {
            let mut all_receipts = Vec::with_capacity(n);
            for chunk in chunk_receipts {
                all_receipts.extend(chunk);
            }
            all_receipts
        },
    );

    // Step D: Assemble final BundleState with exact state_size (and reverts_size when enabled).
    let mut state = AddressMap::with_capacity_and_hasher(reduced.len(), Default::default());
    let mut state_size = 0usize;
    let (reverts, reverts_size) = if skip_reverts {
        for (addr, bundle_acc, _) in reduced {
            state_size += bundle_acc.size_hint();
            state.insert(addr, bundle_acc);
        }
        (Reverts::new(Vec::new()), 0usize)
    } else {
        let mut rev_vec = Vec::with_capacity(reduced.len());
        let mut rev_size = 0usize;
        for (addr, bundle_acc, revert) in reduced {
            state_size += bundle_acc.size_hint();
            let revert = revert.expect("revert built when skip_reverts=false");
            rev_size += revert.size_hint();
            state.insert(addr, bundle_acc);
            rev_vec.push((addr, revert));
        }
        (Reverts::new(vec![rev_vec]), rev_size)
    };

    let bundle = BundleState {
        state,
        contracts: all_contracts,
        reverts,
        state_size,
        reverts_size,
    };

    Ok((bundle, receipts))
}

/// Compact 1-byte account lifecycle status mirroring `evm2::block::bundle_state::AccountStatus`
/// for the zero-`BundleState` direct Pass 2 reduction path.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum DirectAccountStatus {
    LoadedNotExisting,
    Loaded,
    LoadedEmptyEIP161,
    InMemoryChange,
    Changed,
    Destroyed,
    DestroyedChanged,
    DestroyedAgain,
}

impl DirectAccountStatus {
    #[inline]
    fn loaded(info: Option<&AccountInfo>) -> Self {
        match info {
            None => Self::LoadedNotExisting,
            Some(info) if info.is_empty() => Self::LoadedEmptyEIP161,
            Some(_) => Self::Loaded,
        }
    }

    #[inline]
    const fn from_evm2(status: evm2::block::bundle_state::AccountStatus) -> Self {
        use evm2::block::bundle_state::AccountStatus as S;
        match status {
            S::LoadedNotExisting => Self::LoadedNotExisting,
            S::Loaded => Self::Loaded,
            S::LoadedEmptyEIP161 => Self::LoadedEmptyEIP161,
            S::InMemoryChange => Self::InMemoryChange,
            S::Changed => Self::Changed,
            S::Destroyed => Self::Destroyed,
            S::DestroyedChanged => Self::DestroyedChanged,
            S::DestroyedAgain => Self::DestroyedAgain,
        }
    }

    #[inline]
    const fn was_destroyed(self) -> bool {
        matches!(
            self,
            Self::Destroyed | Self::DestroyedChanged | Self::DestroyedAgain
        )
    }

    #[inline]
    const fn on_created(self) -> Self {
        match self {
            Self::Destroyed | Self::DestroyedChanged | Self::DestroyedAgain => {
                Self::DestroyedChanged
            }
            Self::LoadedNotExisting
            | Self::LoadedEmptyEIP161
            | Self::Loaded
            | Self::Changed
            | Self::InMemoryChange => Self::InMemoryChange,
        }
    }

    #[inline]
    const fn on_changed(self, had_no_nonce_and_code: bool) -> Self {
        match self {
            Self::LoadedNotExisting | Self::LoadedEmptyEIP161 => Self::InMemoryChange,
            Self::Loaded => {
                if had_no_nonce_and_code {
                    Self::InMemoryChange
                } else {
                    Self::Changed
                }
            }
            Self::Changed => Self::Changed,
            Self::InMemoryChange => Self::InMemoryChange,
            Self::DestroyedChanged | Self::Destroyed | Self::DestroyedAgain => {
                Self::DestroyedChanged
            }
        }
    }

    #[inline]
    const fn on_selfdestructed(self) -> Self {
        match self {
            Self::LoadedNotExisting => Self::LoadedNotExisting,
            Self::Destroyed | Self::DestroyedChanged | Self::DestroyedAgain => {
                Self::DestroyedAgain
            }
            Self::Loaded | Self::LoadedEmptyEIP161 | Self::Changed | Self::InMemoryChange => {
                Self::Destroyed
            }
        }
    }

    #[inline]
    fn merge(lhs: Self, rhs: Self, rhs_original: Option<&AccountInfo>) -> Self {
        match rhs {
            Self::Destroyed | Self::DestroyedAgain => lhs.on_selfdestructed(),
            Self::DestroyedChanged => Self::DestroyedChanged,
            Self::InMemoryChange => {
                if lhs.was_destroyed() {
                    Self::DestroyedChanged
                } else {
                    lhs.on_created()
                }
            }
            Self::Changed => lhs.on_changed(
                rhs_original.is_none_or(|i| i.nonce == 0 && i.is_empty_code_hash()),
            ),
            Self::Loaded | Self::LoadedNotExisting | Self::LoadedEmptyEIP161 => lhs,
        }
    }
}

#[derive(Clone, Debug)]
struct DirectAccountTrack {
    previous_info: Option<AccountInfo>,
    previous_status: DirectAccountStatus,
    info: Option<AccountInfo>,
    status: DirectAccountStatus,
    last_wipe_seq: Option<usize>,
}

#[derive(Clone, Copy, Debug)]
struct DirectSlotWrite {
    addr: Address,
    slot: B256,
    orig: U256,
    present: U256,
    seq: usize,
}

#[derive(Clone, Copy, Debug)]
enum AddrStorageFilter {
    DropAll,
    KeepFromSeq(usize),
}

type TxOutcomeGarbage = (
    PendingState,
    ReadSet,
    WriteSet,
    Vec<(StorageKey, StorageDelta)>,
);

struct DirectChunkOut {
    accounts: AddressMap<DirectAccountTrack>,
    bytecodes: B256Map<alloy_primitives::Bytes>,
    storage_shards: Vec<Vec<DirectSlotWrite>>,
    receipts: Vec<TempoReceipt>,
    garbage: Vec<TxOutcomeGarbage>,
}

fn fold_direct_chunk(
    start_idx: usize,
    chunk: Vec<TxParallelOutcome<crate::TempoEvmTypes, TempoTxMeta>>,
    txs: &[Recovered<TempoTxEnvelope>],
    cumulative_gas_per_tx: &[u64],
) -> DirectChunkOut {
    let mut accounts: AddressMap<DirectAccountTrack> =
        AddressMap::with_capacity_and_hasher(32, Default::default());
    let mut bytecodes: B256Map<alloy_primitives::Bytes> = B256Map::default();
    let mut storage_shards: Vec<Vec<DirectSlotWrite>> =
        (0..DIRECT_STORAGE_SHARDS).map(|_| Vec::new()).collect();
    let mut receipts = Vec::with_capacity(chunk.len());
    let mut garbage = Vec::with_capacity(chunk.len());
    let receipt_builder = TempoReceiptBuilder::default();

    for (offset, outcome) in chunk.into_iter().enumerate() {
        let tx_idx = start_idx + offset;
        let seq = tx_idx + 1;
        let TxParallelOutcome {
            result,
            pending_state,
            read_set,
            write_set,
            storage_deltas,
            meta: _,
        } = outcome;

        for changes in pending_state.account_changes() {
            if !changes.is_changed() {
                continue;
            }
            if let Some((hash, code)) = changes.code
                && !bytecodes.contains_key(&hash)
            {
                let raw = code.original_bytes();
                if !raw.is_empty() {
                    bytecodes.insert(hash, raw);
                }
            }

            let address = changes.address;
            let created = changes.created;
            let wiped = changes.storage.wiped;
            let original = changes.original.map(clone_info_no_code);
            let current = changes.current.map(clone_info_no_code);
            let is_destroyed_now = current.is_none();

            let entry = accounts.entry(address);
            let previous_status = match &entry {
                alloy_primitives::map::Entry::Occupied(e) => e.get().status,
                alloy_primitives::map::Entry::Vacant(_) => {
                    DirectAccountStatus::loaded(original.as_ref())
                }
            };
            let status = if is_destroyed_now {
                previous_status.on_selfdestructed()
            } else if wiped {
                DirectAccountStatus::DestroyedChanged
            } else if created {
                previous_status.on_created()
            } else {
                previous_status.on_changed(
                    original
                        .as_ref()
                        .is_none_or(|i| i.nonce == 0 && i.is_empty_code_hash()),
                )
            };
            let is_wipe = wiped
                || matches!(
                    status,
                    DirectAccountStatus::Destroyed | DirectAccountStatus::DestroyedAgain
                );

            match entry {
                alloy_primitives::map::Entry::Vacant(e) => {
                    e.insert(DirectAccountTrack {
                        previous_info: original,
                        previous_status,
                        info: current,
                        status,
                        last_wipe_seq: is_wipe.then_some(seq),
                    });
                }
                alloy_primitives::map::Entry::Occupied(mut e) => {
                    let acc = e.get_mut();
                    acc.info = current;
                    acc.status = status;
                    if is_wipe {
                        acc.last_wipe_seq = Some(seq);
                    }
                }
            }

            if !is_destroyed_now {
                for (&slot_u256, value) in changes.storage.changed_slots() {
                    let slot = B256::from(slot_u256.to_be_bytes::<32>());
                    let shard = direct_storage_shard(&address, &slot);
                    storage_shards[shard].push(DirectSlotWrite {
                        addr: address,
                        slot,
                        orig: value.original,
                        present: value.current,
                        seq,
                    });
                }
            }
        }

        let receipt = receipt_builder.build_receipt::<crate::TempoEvmTypes>(ReceiptBuilderCtx {
            tx_type: txs[tx_idx].inner().tx_type(),
            result,
            cumulative_gas_used: cumulative_gas_per_tx[tx_idx],
        });
        receipts.push(receipt);
        garbage.push((pending_state, read_set, write_set, storage_deltas));
    }

    DirectChunkOut {
        accounts,
        bytecodes,
        storage_shards,
        receipts,
        garbage,
    }
}

fn merge_direct_shard(
    shard_idx: usize,
    pre_exec_shards: &[Vec<DirectSlotWrite>],
    chunk_storage_shards: &[Vec<Vec<DirectSlotWrite>>],
    extra_shards: &[Vec<DirectSlotWrite>],
    addr_filters: &AddressMap<AddrStorageFilter>,
) -> (Vec<(Address, B256, U256)>, HashSet<Address>) {
    let est = pre_exec_shards[shard_idx].len()
        + chunk_storage_shards
            .iter()
            .map(|c| c[shard_idx].len())
            .sum::<usize>()
        + extra_shards[shard_idx].len();
    if est == 0 {
        return (Vec::new(), HashSet::default());
    }

    let has_filters = !addr_filters.is_empty();
    let mut map: HashMap<(Address, B256), (U256, U256)> =
        HashMap::with_capacity_and_hasher(est, Default::default());

    let mut apply_slice = |slice: &[DirectSlotWrite]| {
        for &w in slice {
            if has_filters
                && let Some(&filter) = addr_filters.get(&w.addr)
            {
                match filter {
                    AddrStorageFilter::DropAll => continue,
                    AddrStorageFilter::KeepFromSeq(wipe_seq) => {
                        if w.seq < wipe_seq {
                            continue;
                        }
                        match map.entry((w.addr, w.slot)) {
                            alloy_primitives::map::Entry::Vacant(e) => {
                                e.insert((w.orig, w.present));
                            }
                            alloy_primitives::map::Entry::Occupied(mut e) => {
                                e.get_mut().1 = w.present;
                            }
                        }
                        continue;
                    }
                }
            }

            match map.entry((w.addr, w.slot)) {
                alloy_primitives::map::Entry::Vacant(e) => {
                    if w.orig != w.present {
                        e.insert((w.orig, w.present));
                    }
                }
                alloy_primitives::map::Entry::Occupied(mut e) => {
                    if e.get().0 == w.present {
                        e.remove();
                    } else {
                        e.get_mut().1 = w.present;
                    }
                }
            }
        }
    };

    apply_slice(&pre_exec_shards[shard_idx]);
    for chunk in chunk_storage_shards {
        apply_slice(&chunk[shard_idx]);
    }
    apply_slice(&extra_shards[shard_idx]);

    let mut out = Vec::with_capacity(map.len());
    let mut addrs: HashSet<Address> = HashSet::default();
    for ((addr, slot), (_, present)) in map {
        addrs.insert(addr);
        out.push((addr, slot, present));
    }
    (out, addrs)
}

/// Zero-`BundleState` Pass 2 reduction directly from validated Block-STM outcomes into a
/// 256-shard [`DirectBlockStateDiff`] + `Vec<TempoReceipt>`:
/// 1. Splits `outcomes` into `P = num_threads.min(n).clamp(1, 24)` contiguous chunks folded in
///    parallel via rayon (building receipts, folding account lifecycles, and scattering storage
///    writes directly into 256 lock-free shard Vecs).
/// 2. Merges the `P` small account maps in chronological order (`pre_exec` -> chunks ->
///    `delta_balances` / `fee_and_ptr_slots`).
/// 3. Deduplicates all 256 storage shards in parallel via L1-resident per-shard maps while
///    flattening receipts concurrently, then off-thread drops raw outcome scratch buffers.
#[allow(clippy::too_many_arguments)]
fn pass2_direct_diff<DB: DatabaseRef>(
    outcomes: Vec<TxParallelOutcome<crate::TempoEvmTypes, TempoTxMeta>>,
    txs: &[Recovered<TempoTxEnvelope>],
    cumulative_gas_per_tx: &[u64],
    pre_exec_bundle: reth_evm::BundleState,
    delta_balances: HashMap<StorageKey, (U256, U256, usize)>,
    fee_and_ptr_slots: Vec<(Address, U256, U256, U256)>,
    overlay_db: &DB,
    num_threads: usize,
) -> Result<(DirectBlockStateDiff, Vec<TempoReceipt>), BlockExecutionError> {
    let n = outcomes.len();
    let p = num_threads.min(n).clamp(1, 24);
    let mut outcome_chunks = Vec::with_capacity(p);
    if n > 0 {
        let chunk_size = n.div_ceil(p);
        let mut starts = Vec::with_capacity(p);
        let mut s = 0usize;
        while s < n {
            starts.push(s);
            s = (s + chunk_size).min(n);
        }
        let mut rem = outcomes;
        for &start_idx in starts.iter().rev() {
            let chunk = rem.split_off(start_idx);
            outcome_chunks.push((start_idx, chunk));
        }
        outcome_chunks.reverse();
    }

    // Step A: Fold each chunk in parallel (receipts + account lifecycles + 256-shard slot scatter).
    #[cfg(feature = "engine")]
    let chunk_results: Vec<DirectChunkOut> = if n >= 64 && p > 1 {
        use rayon::prelude::*;
        outcome_chunks
            .into_par_iter()
            .map(|(start_idx, chunk)| {
                fold_direct_chunk(start_idx, chunk, txs, cumulative_gas_per_tx)
            })
            .collect()
    } else {
        outcome_chunks
            .into_iter()
            .map(|(start_idx, chunk)| {
                fold_direct_chunk(start_idx, chunk, txs, cumulative_gas_per_tx)
            })
            .collect()
    };

    #[cfg(not(feature = "engine"))]
    let chunk_results: Vec<DirectChunkOut> = outcome_chunks
        .into_iter()
        .map(|(start_idx, chunk)| fold_direct_chunk(start_idx, chunk, txs, cumulative_gas_per_tx))
        .collect();

    // Step B: Merge pre_exec + P small account maps + bytecodes + delta/fee/ring_ptr touched addrs.
    let mut seen_code: HashSet<B256> = HashSet::with_capacity_and_hasher(
        pre_exec_bundle.contracts.len() + 8,
        Default::default(),
    );
    let mut new_bytecodes: Vec<(B256, alloy_primitives::Bytes)> =
        Vec::with_capacity(pre_exec_bundle.contracts.len() + 8);
    for (hash, code) in pre_exec_bundle.contracts {
        let raw = code.original_bytes();
        if !raw.is_empty() && seen_code.insert(hash) {
            new_bytecodes.push((hash, raw));
        }
    }

    let merged_cap = pre_exec_bundle.state.len()
        + chunk_results.iter().map(|c| c.accounts.len()).sum::<usize>()
        + delta_balances.len().min(256)
        + 16;
    let mut merged_accounts: AddressMap<DirectAccountTrack> =
        AddressMap::with_capacity_and_hasher(merged_cap, Default::default());
    let mut pre_exec_shards: Vec<Vec<DirectSlotWrite>> =
        (0..DIRECT_STORAGE_SHARDS).map(|_| Vec::new()).collect();

    for (addr, acc) in pre_exec_bundle.state {
        if let Some(ref info) = acc.info
            && let Some(ref code) = info.code
        {
            let unchanged = acc
                .original_info
                .as_ref()
                .is_some_and(|orig| orig.code_hash == info.code_hash);
            if !unchanged {
                let raw = code.original_bytes();
                if !raw.is_empty() && seen_code.insert(info.code_hash) {
                    new_bytecodes.push((info.code_hash, raw));
                }
            }
        }
        let previous_info = acc.original_info.as_ref().map(clone_info_no_code);
        let previous_status = DirectAccountStatus::loaded(previous_info.as_ref());
        let status = DirectAccountStatus::from_evm2(acc.status);
        let info = acc.info.as_ref().map(clone_info_no_code);
        let was_destroyed = status.was_destroyed();
        merged_accounts.insert(
            addr,
            DirectAccountTrack {
                previous_info,
                previous_status,
                info,
                status,
                last_wipe_seq: was_destroyed.then_some(0),
            },
        );
        if !matches!(
            status,
            DirectAccountStatus::Destroyed | DirectAccountStatus::DestroyedAgain
        ) {
            for (slot_u256, sval) in acc.storage {
                let slot = B256::from(slot_u256.to_be_bytes::<32>());
                let shard = direct_storage_shard(&addr, &slot);
                pre_exec_shards[shard].push(DirectSlotWrite {
                    addr,
                    slot,
                    orig: sval.original_value(),
                    present: sval.present_value,
                    seq: 0,
                });
            }
        }
    }

    let mut chunk_storage_shards: Vec<Vec<Vec<DirectSlotWrite>>> =
        Vec::with_capacity(chunk_results.len());
    let mut chunk_receipts: Vec<Vec<TempoReceipt>> = Vec::with_capacity(chunk_results.len());
    let mut chunk_garbage: Vec<Vec<TxOutcomeGarbage>> = Vec::with_capacity(chunk_results.len());

    for chunk in chunk_results {
        for (hash, raw) in chunk.bytecodes {
            if seen_code.insert(hash) {
                new_bytecodes.push((hash, raw));
            }
        }
        for (addr, rhs) in chunk.accounts {
            match merged_accounts.entry(addr) {
                alloy_primitives::map::Entry::Vacant(e) => {
                    e.insert(rhs);
                }
                alloy_primitives::map::Entry::Occupied(mut e) => {
                    let lhs = e.get_mut();
                    lhs.status = DirectAccountStatus::merge(
                        lhs.status,
                        rhs.status,
                        rhs.previous_info.as_ref(),
                    );
                    lhs.info = rhs.info;
                    if let Some(wipe_seq) = rhs.last_wipe_seq {
                        lhs.last_wipe_seq = Some(wipe_seq);
                    }
                }
            }
        }
        chunk_storage_shards.push(chunk.storage_shards);
        chunk_receipts.push(chunk.receipts);
        chunk_garbage.push(chunk.garbage);
    }

    let seq_extra = n + 1;
    let extra_cap = if delta_balances.len() >= DIRECT_STORAGE_SHARDS {
        (delta_balances.len() / DIRECT_STORAGE_SHARDS) + 4
    } else {
        0
    };
    let mut extra_shards: Vec<Vec<DirectSlotWrite>> = (0..DIRECT_STORAGE_SHARDS)
        .map(|_| Vec::with_capacity(extra_cap))
        .collect();
    let mut extra_addrs: HashSet<Address> = HashSet::with_capacity_and_hasher(
        (delta_balances.len() + fee_and_ptr_slots.len()).min(4096),
        Default::default(),
    );

    for (sk, (base_val, final_val, _)) in delta_balances {
        if base_val != final_val {
            let addr = sk.address();
            let slot = B256::from(sk.key().to_be_bytes::<32>());
            extra_addrs.insert(addr);
            extra_shards[direct_storage_shard(&addr, &slot)].push(DirectSlotWrite {
                addr,
                slot,
                orig: base_val,
                present: final_val,
                seq: seq_extra,
            });
        }
    }
    for (addr, slot_u256, orig, new_val) in fee_and_ptr_slots {
        if orig != new_val {
            let slot = B256::from(slot_u256.to_be_bytes::<32>());
            extra_addrs.insert(addr);
            extra_shards[direct_storage_shard(&addr, &slot)].push(DirectSlotWrite {
                addr,
                slot,
                orig,
                present: new_val,
                seq: seq_extra,
            });
        }
    }

    for addr in extra_addrs {
        match merged_accounts.entry(addr) {
            alloy_primitives::map::Entry::Occupied(mut e) => {
                let acc = e.get_mut();
                let had_no_nonce_and_code = acc
                    .info
                    .as_ref()
                    .is_none_or(|i| i.nonce == 0 && i.is_empty_code_hash());
                acc.status = acc.status.on_changed(had_no_nonce_and_code);
            }
            alloy_primitives::map::Entry::Vacant(e) => {
                let info = overlay_db
                    .get_account(&addr)
                    .map_err(|err| BlockExecutionError::msg(format!("read account {addr}: {err}")))?
                    .map(|i| clone_info_no_code(&i));
                let previous_status = DirectAccountStatus::loaded(info.as_ref());
                let status = previous_status.on_changed(
                    info.as_ref()
                        .is_none_or(|i| i.nonce == 0 && i.is_empty_code_hash()),
                );
                e.insert(DirectAccountTrack {
                    previous_info: info.clone(),
                    previous_status,
                    info,
                    status,
                    last_wipe_seq: None,
                });
            }
        }
    }

    // Build sparse wipe/destroy filter map (empty for 99.99%+ of blocks).
    let mut addr_filters: AddressMap<AddrStorageFilter> = AddressMap::default();
    for (&addr, track) in &merged_accounts {
        match track.status {
            DirectAccountStatus::Destroyed
            | DirectAccountStatus::DestroyedAgain
            | DirectAccountStatus::Loaded
            | DirectAccountStatus::LoadedNotExisting
            | DirectAccountStatus::LoadedEmptyEIP161 => {
                addr_filters.insert(addr, AddrStorageFilter::DropAll);
            }
            DirectAccountStatus::DestroyedChanged => {
                if let Some(wipe_seq) = track.last_wipe_seq {
                    addr_filters.insert(addr, AddrStorageFilter::KeepFromSeq(wipe_seq));
                }
            }
            DirectAccountStatus::Changed
                if track.previous_status == DirectAccountStatus::LoadedEmptyEIP161 =>
            {
                addr_filters.insert(addr, AddrStorageFilter::DropAll);
            }
            DirectAccountStatus::Changed | DirectAccountStatus::InMemoryChange => {}
        }
    }

    // Step C: Deduplicate all 256 storage shards in parallel while flattening receipts.
    #[cfg(feature = "engine")]
    let (shard_results, receipts): (
        Vec<(Vec<(Address, B256, U256)>, HashSet<Address>)>,
        Vec<TempoReceipt>,
    ) = if n >= 64 && num_threads > 1 {
        use rayon::prelude::*;
        rayon::join(
            || {
                (0..DIRECT_STORAGE_SHARDS)
                    .into_par_iter()
                    .map(|s| {
                        merge_direct_shard(
                            s,
                            &pre_exec_shards,
                            &chunk_storage_shards,
                            &extra_shards,
                            &addr_filters,
                        )
                    })
                    .collect()
            },
            || {
                let mut all_receipts = Vec::with_capacity(n);
                for chunk in chunk_receipts {
                    all_receipts.extend(chunk);
                }
                all_receipts
            },
        )
    } else {
        let shards = (0..DIRECT_STORAGE_SHARDS)
            .map(|s| {
                merge_direct_shard(
                    s,
                    &pre_exec_shards,
                    &chunk_storage_shards,
                    &extra_shards,
                    &addr_filters,
                )
            })
            .collect();
        let mut all_receipts = Vec::with_capacity(n);
        for chunk in chunk_receipts {
            all_receipts.extend(chunk);
        }
        (shards, all_receipts)
    };

    #[cfg(not(feature = "engine"))]
    let (shard_results, receipts): (
        Vec<(Vec<(Address, B256, U256)>, HashSet<Address>)>,
        Vec<TempoReceipt>,
    ) = {
        let shards = (0..DIRECT_STORAGE_SHARDS)
            .map(|s| {
                merge_direct_shard(
                    s,
                    &pre_exec_shards,
                    &chunk_storage_shards,
                    &extra_shards,
                    &addr_filters,
                )
            })
            .collect();
        let mut all_receipts = Vec::with_capacity(n);
        for chunk in chunk_receipts {
            all_receipts.extend(chunk);
        }
        (shards, all_receipts)
    };

    let mut storage_shards = Vec::with_capacity(DIRECT_STORAGE_SHARDS);
    let mut addrs_with_storage: HashSet<Address> = HashSet::with_capacity_and_hasher(
        shard_results.iter().map(|(_, a)| a.len()).sum::<usize>(),
        Default::default(),
    );
    for (shard_vec, shard_addrs) in shard_results {
        addrs_with_storage.extend(shard_addrs);
        storage_shards.push(shard_vec);
    }

    // Step D: Emit final account list matching BundleState inclusion & EIP-161 rules bit-for-bit.
    let mut accounts = Vec::with_capacity(merged_accounts.len());
    for (addr, track) in merged_accounts {
        let has_storage = addrs_with_storage.contains(&addr);
        let include = match track.status {
            DirectAccountStatus::Loaded
            | DirectAccountStatus::LoadedNotExisting
            | DirectAccountStatus::LoadedEmptyEIP161 => false,
            DirectAccountStatus::Changed => track.previous_info != track.info || has_storage,
            DirectAccountStatus::InMemoryChange => match track.previous_status {
                DirectAccountStatus::LoadedNotExisting => true,
                DirectAccountStatus::Loaded
                | DirectAccountStatus::InMemoryChange
                | DirectAccountStatus::LoadedEmptyEIP161 => {
                    track.previous_info != track.info || has_storage
                }
                _ => true,
            },
            DirectAccountStatus::Destroyed | DirectAccountStatus::DestroyedAgain => {
                track.previous_status != DirectAccountStatus::LoadedNotExisting
            }
            DirectAccountStatus::DestroyedChanged => true,
        };
        if include {
            let final_info = match track.status {
                DirectAccountStatus::Destroyed | DirectAccountStatus::DestroyedAgain => None,
                _ => track.info,
            };
            accounts.push((addr, final_info, track.status.was_destroyed()));
        }
    }

    // Off-thread drop raw outcomes and intermediate shard buffers off the critical path.
    async_drop((
        chunk_garbage,
        chunk_storage_shards,
        pre_exec_shards,
        extra_shards,
    ));

    Ok((
        DirectBlockStateDiff {
            accounts,
            new_bytecodes,
            storage_shards,
        },
        receipts,
    ))
}

fn apply_bundle_to_block_state(block_state: &mut BlockState, bundle: &reth_evm::BundleState) {
    let mut pending = PendingState::default();
    for (&addr, acc) in &bundle.state {
        pending.insert_account(addr, acc.original_info.clone(), acc.info.clone());
        for (&slot, sval) in &acc.storage {
            pending.insert_storage(addr, slot, sval.original_value(), sval.present_value);
        }
    }
    if !pending.is_empty() {
        for changes in pending.account_changes() {
            block_state.commit_account_changes(changes, None);
        }
    }
}

struct RefDbAdapter<'a, DB: DatabaseRef>(&'a DB);

impl<DB: DatabaseRef> evm2::evm::Database for RefDbAdapter<'_, DB> {
    type Error = DB::Error;

    #[inline]
    fn is_fatal(error: &Self::Error) -> bool {
        DB::is_fatal(error)
    }

    #[inline]
    fn get_account(&mut self, address: &Address) -> Result<Option<AccountInfo>, Self::Error> {
        self.0.get_account(address)
    }

    #[inline]
    fn get_code_by_hash(&mut self, code_hash: &B256) -> Result<Bytecode, Self::Error> {
        self.0.get_code_by_hash(code_hash)
    }

    #[inline]
    fn get_storage(&mut self, address: &Address, key: &Word) -> Result<Word, Self::Error> {
        self.0.get_storage(address, key)
    }

    #[inline]
    fn get_block_hash(&mut self, number: &Word) -> Result<B256, Self::Error> {
        self.0.get_block_hash(number)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy_consensus::Header;
    use alloy_primitives::{Bytes, address};
    use alloy_signer::SignerSync;
    use alloy_signer_local::{MnemonicBuilder, PrivateKeySigner};
    use evm2::evm::InMemoryDB;
    use reth_chainspec::EthChainSpec;
    use reth_primitives_traits::{Block as _, SignerRecoverable};
    use std::num::NonZeroU64;
    use tempo_chainspec::spec::{DEV, TEMPO_T1_BASE_FEE, TempoChainSpec};
    use tempo_primitives::{
        BlockBody as TempoBlockBody, TempoHeader, TempoTransaction, transaction::Call,
    };

    const TEST_MNEMONIC: &str = "test test test test test test test test test test test junk";

    fn test_chainspec_high_gas() -> Arc<TempoChainSpec> {
        let mut genesis = DEV.genesis().clone();
        genesis
            .config
            .extra_fields
            .insert("generalGasLimit".to_owned(), 2_500_000_000u64.into());
        Arc::new(TempoChainSpec::from_genesis(genesis))
    }

    fn seed_in_memory_dev_db(signers: &[PrivateKeySigner]) -> InMemoryDB {
        let mut db = InMemoryDB::default();
        for (&addr, alloc) in &DEV.genesis().alloc {
            let mut info = AccountInfo::default()
                .with_nonce(alloc.nonce.unwrap_or(0))
                .with_balance(alloc.balance);
            if let Some(ref code) = alloc.code {
                info = info.with_code(Bytecode::new_raw(code.clone()));
            }
            db.insert_account_info(&addr, info);
            if let Some(ref storage) = alloc.storage {
                for (&slot, &val) in storage {
                    db.insert_account_storage(
                        &addr,
                        &U256::from_be_bytes(slot.0),
                        &U256::from_be_bytes(val.0),
                    );
                }
            }
        }
        let huge = U256::from(100_000_000_000_000u128);
        for s in signers {
            db.insert_account_storage(
                &PATH_USD_ADDRESS,
                &s.address().mapping_slot(tip20_slots::BALANCES),
                &huge,
            );
        }
        let recip0 = address!("0x1111111111111111111111111111111111111111");
        db.insert_account_storage(
            &PATH_USD_ADDRESS,
            &recip0.mapping_slot(tip20_slots::BALANCES),
            &U256::from(1_000u64),
        );
        db
    }

    fn sign_aa(
        signer: &PrivateKeySigner,
        chain_id: u64,
        valid_before: u64,
        calls: Vec<Call>,
    ) -> Recovered<TempoTxEnvelope> {
        let tx = TempoTransaction {
            chain_id,
            fee_token: Some(PATH_USD_ADDRESS),
            max_priority_fee_per_gas: TEMPO_T1_BASE_FEE as u128,
            max_fee_per_gas: (TEMPO_T1_BASE_FEE as u128) * 2,
            gas_limit: 1_000_000,
            calls,
            access_list: Default::default(),
            nonce_key: TEMPO_EXPIRING_NONCE_KEY,
            nonce: 0,
            fee_payer_signature: None,
            valid_before: Some(NonZeroU64::new(valid_before).unwrap()),
            valid_after: None,
            key_authorization: None,
            tempo_authorization_list: Vec::new(),
        };
        let sig = signer.sign_hash_sync(&tx.signature_hash()).unwrap();
        TempoTxEnvelope::from(tx.into_signed(sig.into()))
            .try_into_recovered()
            .unwrap()
    }

    fn make_block(number: u64, ts: u64) -> SealedBlock<TempoBlock> {
        let header = TempoHeader {
            inner: Header {
                parent_hash: B256::repeat_byte(0x11),
                number,
                timestamp: ts,
                gas_limit: 5_000_000_000,
                base_fee_per_gas: Some(TEMPO_T1_BASE_FEE),
                beneficiary: Address::repeat_byte(0x42),
                blob_gas_used: Some(0),
                excess_blob_gas: Some(0),
                parent_beacon_block_root: Some(B256::ZERO),
                ..Default::default()
            },
            general_gas_limit: 2_500_000_000,
            shared_gas_limit: 2_500_000_000,
            ..Default::default()
        };
        TempoBlock {
            header,
            body: TempoBlockBody::default(),
        }
        .seal_slow()
    }

    #[test]
    fn parallel_and_sx_match_sequential_bit_exact_on_expiring_nonces_and_tip20() {
        let signers: Vec<PrivateKeySigner> = (0u32..8)
            .map(|i| MnemonicBuilder::from_phrase_nth(TEST_MNEMONIC, i))
            .collect();
        let db = seed_in_memory_dev_db(&signers);
        let spec = test_chainspec_high_gas();
        let chain_id = spec.chain().id();
        let ts = DEV.genesis_header().inner.timestamp + 10;
        let block = make_block(1, ts);

        let recip0 = address!("0x1111111111111111111111111111111111111111");
        let mut txs = Vec::new();
        for i in 0..64usize {
            let signer = &signers[i % signers.len()];
            let to = if i % 4 == 0 {
                recip0
            } else {
                Address::from_slice(&keccak256((i as u64).to_be_bytes())[12..32])
            };
            let input = Bytes::from(
                ITIP20::transferCall {
                    to,
                    amount: U256::from(10u64 + i as u64),
                }
                .abi_encode(),
            );
            txs.push(sign_aa(
                signer,
                chain_id,
                ts + 25,
                vec![Call {
                    to: TxKind::Call(PATH_USD_ADDRESS),
                    value: U256::ZERO,
                    input,
                }],
            ));
        }

        let cfg_plain = TempoEvmConfig::new(spec.clone());
        let mut seq_exec = cfg_plain
            .executor_for_block(RefDbAdapter(&db), &block)
            .unwrap();
        seq_exec.apply_pre_execution_changes().unwrap();
        for tx in &txs {
            seq_exec.execute_transaction(tx.as_recovered_ref()).unwrap();
        }
        let seq_out = seq_exec.finish().unwrap();
        assert!(seq_out.result.receipts.iter().all(|r| r.success));

        let cfg_sx = TempoEvmConfig::new(spec.clone()).with_superinstructions(true);
        let mut sx_exec = cfg_sx
            .executor_for_block(RefDbAdapter(&db), &block)
            .unwrap();
        sx_exec.apply_pre_execution_changes().unwrap();
        for tx in &txs {
            sx_exec.execute_transaction(tx.as_recovered_ref()).unwrap();
        }
        let sx_out = sx_exec.finish().unwrap();
        assert_eq!(seq_out.result, sx_out.result, "sx result mismatch");
        assert_eq!(seq_out.state.state(), sx_out.state.state(), "sx state mismatch");

        let mut predictor = TempoPublicMixPredictor::default();
        for threads in [4usize, 8usize] {
            let par = TempoParallelExecutor::new(TempoParallelConfig::default().with_threads(threads));
            let prepared = par
                .prepare_block(&cfg_sx, &block, &txs, &db, &predictor)
                .unwrap();
            let par_out = par
                .execute_prepared_block(&cfg_sx, &block, &txs, &db, prepared)
                .unwrap();
            predictor.record_block_feedback(&par_out.feedback);

            assert_eq!(par_out.sequential_fallbacks, 0, "expected 0 sequential fallbacks, reason={:?}", par_out.fallback_reason);
            assert_eq!(
                par_out.stats.conflict_aborts, 0,
                "expected 0 conflict aborts on expiring nonces + TIP-20 transfers"
            );
            assert_eq!(
                seq_out.result, par_out.output.result,
                "parallel({threads}t) result mismatch vs sequential"
            );
            assert_eq!(
                seq_out.state.state(),
                par_out.output.state.state(),
                "parallel({threads}t) state mismatch vs sequential"
            );
        }
    }

    #[test]
    fn parallel_handles_balance_of_read_after_delta_via_exact_fallback() {
        let signers: Vec<PrivateKeySigner> = (0u32..4)
            .map(|i| MnemonicBuilder::from_phrase_nth(TEST_MNEMONIC, i))
            .collect();
        let db = seed_in_memory_dev_db(&signers);
        let spec = test_chainspec_high_gas();
        let chain_id = spec.chain().id();
        let ts = DEV.genesis_header().inner.timestamp + 10;
        let block = make_block(1, ts);

        let recip = address!("0x1111111111111111111111111111111111111111");
        let txs = vec![
            sign_aa(
                &signers[0],
                chain_id,
                ts + 25,
                vec![Call {
                    to: TxKind::Call(PATH_USD_ADDRESS),
                    value: U256::ZERO,
                    input: Bytes::from(
                        ITIP20::transferCall {
                            to: recip,
                            amount: U256::from(500u64),
                        }
                        .abi_encode(),
                    ),
                }],
            ),
            sign_aa(
                &signers[1],
                chain_id,
                ts + 25,
                vec![Call {
                    to: TxKind::Call(PATH_USD_ADDRESS),
                    value: U256::ZERO,
                    input: Bytes::from(
                        ITIP20::balanceOfCall {
                            account: signers[0].address(),
                        }
                        .abi_encode(),
                    ),
                }],
            ),
        ];

        let cfg_sx = TempoEvmConfig::new(spec).with_superinstructions(true);
        let mut seq_exec = cfg_sx
            .executor_for_block(RefDbAdapter(&db), &block)
            .unwrap();
        seq_exec.apply_pre_execution_changes().unwrap();
        for tx in &txs {
            seq_exec.execute_transaction(tx.as_recovered_ref()).unwrap();
        }
        let seq_out = seq_exec.finish().unwrap();

        let predictor = TempoPublicMixPredictor::default();
        let par = TempoParallelExecutor::new(TempoParallelConfig::default().with_threads(4));
        let prepared = par
            .prepare_block(&cfg_sx, &block, &txs, &db, &predictor)
            .unwrap();
        let par_out = par
            .execute_prepared_block(&cfg_sx, &block, &txs, &db, prepared)
            .unwrap();

        assert_eq!(seq_out.result, par_out.output.result);
        assert_eq!(seq_out.state.state(), par_out.output.state.state());
    }

    #[test]
    fn parallel_merge_256_txs_matches_sequential_bit_exact() {
        let signers: Vec<PrivateKeySigner> = (0u32..16)
            .map(|i| MnemonicBuilder::from_phrase_nth(TEST_MNEMONIC, i))
            .collect();
        let db = seed_in_memory_dev_db(&signers);
        let spec = test_chainspec_high_gas();
        let chain_id = spec.chain().id();
        let ts = DEV.genesis_header().inner.timestamp + 10;
        let block = make_block(1, ts);

        let recip0 = address!("0x1111111111111111111111111111111111111111");
        let mut txs = Vec::with_capacity(256);
        for i in 0..256usize {
            let signer = &signers[i % signers.len()];
            let to = match i % 5 {
                0 => recip0,
                1 => signers[(i + 1) % signers.len()].address(),
                _ => Address::from_slice(&keccak256((i as u64).to_be_bytes())[12..32]),
            };
            let input = Bytes::from(
                ITIP20::transferCall {
                    to,
                    amount: U256::from(10u64 + i as u64),
                }
                .abi_encode(),
            );
            txs.push(sign_aa(
                signer,
                chain_id,
                ts + 25,
                vec![Call {
                    to: TxKind::Call(PATH_USD_ADDRESS),
                    value: U256::ZERO,
                    input,
                }],
            ));
        }

        let cfg_sx = TempoEvmConfig::new(spec).with_superinstructions(true);
        let mut seq_exec = cfg_sx
            .executor_for_block(RefDbAdapter(&db), &block)
            .unwrap();
        seq_exec.apply_pre_execution_changes().unwrap();
        for tx in &txs {
            seq_exec.execute_transaction(tx.as_recovered_ref()).unwrap();
        }
        let seq_out = seq_exec.finish().unwrap();
        assert!(seq_out.result.receipts.iter().all(|r| r.success));

        let mut predictor = TempoPublicMixPredictor::default();
        for threads in [4usize, 16usize] {
            let par =
                TempoParallelExecutor::new(TempoParallelConfig::default().with_threads(threads));
            let prepared = par
                .prepare_block(&cfg_sx, &block, &txs, &db, &predictor)
                .unwrap();
            assert_eq!(prepared.hints.len(), txs.len());
            assert!(!prepared.extra_accounts.is_empty());
            assert!(!prepared.extra_storage.is_empty());
            let par_out = par
                .execute_prepared_block(&cfg_sx, &block, &txs, &db, prepared)
                .unwrap();
            predictor.record_block_feedback(&par_out.feedback);

            assert_eq!(
                par_out.sequential_fallbacks, 0,
                "expected 0 sequential fallbacks on 256-tx parallel merge, reason={:?}",
                par_out.fallback_reason
            );
            assert_eq!(
                par_out.stats.conflict_aborts, 0,
                "expected 0 conflict aborts on 256-tx block"
            );
            assert_eq!(
                seq_out.result, par_out.output.result,
                "parallel({threads}t) 256-tx result mismatch"
            );
            assert_eq!(
                seq_out.state.state(),
                par_out.output.state.state(),
                "parallel({threads}t) 256-tx state mismatch"
            );
        }
    }

    #[test]
    fn skip_reverts_and_prepare_with_ring_ptr_match_sequential_bit_exact() {
        let signers: Vec<PrivateKeySigner> = (0u32..16)
            .map(|i| MnemonicBuilder::from_phrase_nth(TEST_MNEMONIC, i))
            .collect();
        let db = seed_in_memory_dev_db(&signers);
        let spec = test_chainspec_high_gas();
        let chain_id = spec.chain().id();
        let ts = DEV.genesis_header().inner.timestamp + 10;
        let block = make_block(1, ts);

        let recip0 = address!("0x1111111111111111111111111111111111111111");
        let mut txs = Vec::with_capacity(256);
        for i in 0..256usize {
            let signer = &signers[i % signers.len()];
            let to = match i % 5 {
                0 => recip0,
                1 => signers[(i + 1) % signers.len()].address(),
                _ => Address::from_slice(&keccak256((i as u64).to_be_bytes())[12..32]),
            };
            let input = Bytes::from(
                ITIP20::transferCall {
                    to,
                    amount: U256::from(10u64 + i as u64),
                }
                .abi_encode(),
            );
            txs.push(sign_aa(
                signer,
                chain_id,
                ts + 25,
                vec![Call {
                    to: TxKind::Call(PATH_USD_ADDRESS),
                    value: U256::ZERO,
                    input,
                }],
            ));
        }

        let cfg_sx = TempoEvmConfig::new(spec).with_superinstructions(true);
        let mut seq_exec = cfg_sx
            .executor_for_block(RefDbAdapter(&db), &block)
            .unwrap();
        seq_exec.apply_pre_execution_changes().unwrap();
        for tx in &txs {
            seq_exec.execute_transaction(tx.as_recovered_ref()).unwrap();
        }
        let seq_out = seq_exec.finish().unwrap();

        let predictor = TempoPublicMixPredictor::default();
        let par = TempoParallelExecutor::new(
            TempoParallelConfig::default()
                .with_threads(8)
                .with_skip_reverts(true),
        );
        let prepared = par
            .prepare_block_with_ring_ptr(&cfg_sx, &block, &txs, 0, &predictor)
            .unwrap();
        assert_eq!(prepared.next_ring_ptr(), 256);
        let par_out = par
            .execute_prepared_block(&cfg_sx, &block, &txs, &db, prepared)
            .unwrap();

        assert_eq!(par_out.sequential_fallbacks, 0);
        assert_eq!(seq_out.result, par_out.output.result);
        assert_eq!(seq_out.state.state(), par_out.output.state.state());
        assert_eq!(seq_out.state.contracts, par_out.output.state.contracts);
        assert_eq!(seq_out.state.state_size, par_out.output.state.state_size);
        assert!(par_out.output.state.reverts.is_empty());
        assert_eq!(par_out.output.state.reverts_size, 0);
    }

    #[test]
    fn direct_parallel_execution_matches_sequential_bundle_state_bit_exact() {
        let signers: Vec<PrivateKeySigner> = (0u32..16)
            .map(|i| MnemonicBuilder::from_phrase_nth(TEST_MNEMONIC, i))
            .collect();
        let db = seed_in_memory_dev_db(&signers);
        let spec = test_chainspec_high_gas();
        let chain_id = spec.chain().id();
        let ts = DEV.genesis_header().inner.timestamp + 10;
        let block = make_block(1, ts);

        let recip0 = address!("0x1111111111111111111111111111111111111111");
        let mut txs = Vec::with_capacity(256);
        for i in 0..256usize {
            let signer = &signers[i % signers.len()];
            let to = match i % 5 {
                0 => recip0,
                1 => signers[(i + 1) % signers.len()].address(),
                _ => Address::from_slice(&keccak256((i as u64).to_be_bytes())[12..32]),
            };
            let input = if i % 7 == 0 {
                Bytes::from(
                    ITIP20::transferWithMemoCall {
                        to,
                        amount: U256::from(10u64 + i as u64),
                        memo: B256::from(U256::from(i as u64).to_be_bytes::<32>()),
                    }
                    .abi_encode(),
                )
            } else {
                Bytes::from(
                    ITIP20::transferCall {
                        to,
                        amount: U256::from(10u64 + i as u64),
                    }
                    .abi_encode(),
                )
            };
            txs.push(sign_aa(
                signer,
                chain_id,
                ts + 25,
                vec![Call {
                    to: TxKind::Call(PATH_USD_ADDRESS),
                    value: U256::ZERO,
                    input,
                }],
            ));
        }

        let cfg_sx = TempoEvmConfig::new(spec).with_superinstructions(true);
        let mut seq_exec = cfg_sx
            .executor_for_block(RefDbAdapter(&db), &block)
            .unwrap();
        seq_exec.apply_pre_execution_changes().unwrap();
        for tx in &txs {
            seq_exec.execute_transaction(tx.as_recovered_ref()).unwrap();
        }
        let seq_out = seq_exec.finish().unwrap();
        assert!(seq_out.result.receipts.iter().all(|r| r.success));

        let expected_accounts: AddressMap<(Option<AccountInfo>, bool)> = seq_out
            .state
            .state()
            .iter()
            .map(|(&addr, acc)| (addr, (acc.info.as_ref().map(clone_info_no_code), acc.was_destroyed())))
            .collect();
        let mut expected_storage: HashMap<(Address, B256), U256> = HashMap::default();
        for (&addr, acc) in seq_out.state.state() {
            for (&slot_u256, sval) in &acc.storage {
                let slot = B256::from(slot_u256.to_be_bytes::<32>());
                expected_storage.insert((addr, slot), sval.present_value);
            }
        }
        let expected_bytecodes: B256Map<Bytes> = seq_out
            .state
            .contracts
            .iter()
            .filter_map(|(&h, code)| {
                let raw = code.original_bytes();
                (!raw.is_empty()).then_some((h, raw))
            })
            .collect();

        let mut predictor = TempoPublicMixPredictor::default();
        for threads in [4usize, 16usize] {
            let par =
                TempoParallelExecutor::new(TempoParallelConfig::default().with_threads(threads));
            let prepared = par
                .prepare_block(&cfg_sx, &block, &txs, &db, &predictor)
                .unwrap();
            let direct_out = par
                .execute_prepared_block_direct(&cfg_sx, &block, &txs, &db, prepared)
                .unwrap();
            predictor.record_block_feedback(&direct_out.feedback);

            assert_eq!(
                direct_out.sequential_fallbacks, 0,
                "expected 0 sequential fallbacks on direct 256-tx execution, reason={:?}",
                direct_out.fallback_reason
            );
            assert_eq!(
                direct_out.stats.conflict_aborts, 0,
                "expected 0 conflict aborts on direct 256-tx execution"
            );
            assert_eq!(
                direct_out.gas_used, seq_out.result.gas_used,
                "direct({threads}t) gas_used mismatch"
            );
            assert_eq!(
                direct_out.receipts, seq_out.result.receipts,
                "direct({threads}t) receipts mismatch"
            );
            assert_eq!(
                direct_out.diff.storage_shards.len(),
                DIRECT_STORAGE_SHARDS,
                "expected exactly 256 storage shards"
            );

            let mut actual_accounts: AddressMap<(Option<AccountInfo>, bool)> =
                AddressMap::with_capacity_and_hasher(direct_out.diff.accounts.len(), Default::default());
            for (addr, info, was_destroyed) in &direct_out.diff.accounts {
                assert!(
                    actual_accounts
                        .insert(*addr, (info.clone(), *was_destroyed))
                        .is_none(),
                    "duplicate account {addr} in DirectBlockStateDiff"
                );
            }
            assert_eq!(
                actual_accounts, expected_accounts,
                "direct({threads}t) accounts mismatch vs sequential BundleState"
            );

            let mut actual_storage: HashMap<(Address, B256), U256> = HashMap::default();
            for (shard_idx, shard) in direct_out.diff.storage_shards.iter().enumerate() {
                for &(addr, slot, val) in shard {
                    assert_eq!(
                        direct_storage_shard(&addr, &slot),
                        shard_idx,
                        "slot ({addr}, {slot}) placed in wrong shard {shard_idx}"
                    );
                    assert!(
                        actual_storage.insert((addr, slot), val).is_none(),
                        "duplicate storage slot ({addr}, {slot}) in shard {shard_idx}"
                    );
                }
            }
            assert_eq!(
                actual_storage, expected_storage,
                "direct({threads}t) storage slots mismatch vs sequential BundleState"
            );

            let actual_bytecodes: B256Map<Bytes> = direct_out
                .diff
                .new_bytecodes
                .iter()
                .map(|(h, raw)| (*h, raw.clone()))
                .collect();
            assert_eq!(
                actual_bytecodes, expected_bytecodes,
                "direct({threads}t) bytecodes mismatch vs sequential BundleState"
            );

            // Verify patch_storage_slot both updates an existing slot and inserts a new slot in O(1).
            let mut patched = direct_out.diff.clone();
            let hist_slot = B256::from(U256::ZERO.to_be_bytes::<32>());
            let new_hash = U256::from(0xdead_beefu64);
            patched.patch_storage_slot(HISTORY_STORAGE_ADDRESS, hist_slot, new_hash);
            let hist_shard = direct_storage_shard(&HISTORY_STORAGE_ADDRESS, &hist_slot);
            let matches: Vec<_> = patched.storage_shards[hist_shard]
                .iter()
                .filter(|&&(a, s, _)| a == HISTORY_STORAGE_ADDRESS && s == hist_slot)
                .collect();
            assert_eq!(matches.len(), 1);
            assert_eq!(matches[0].2, new_hash);

            let extra_slot = B256::repeat_byte(0xaa);
            let extra_val = U256::from(42u64);
            patched.patch_storage_slot(HISTORY_STORAGE_ADDRESS, extra_slot, extra_val);
            let extra_shard = direct_storage_shard(&HISTORY_STORAGE_ADDRESS, &extra_slot);
            assert!(
                patched.storage_shards[extra_shard]
                    .iter()
                    .any(|&(a, s, v)| a == HISTORY_STORAGE_ADDRESS && s == extra_slot && v == extra_val)
            );
        }

        // Verify DirectBlockStateDiff::from_bundle_state matches sequential BundleState bit-for-bit.
        let from_bundle = DirectBlockStateDiff::from_bundle_state(&seq_out.state);
        assert_eq!(from_bundle.storage_shards.len(), DIRECT_STORAGE_SHARDS);
        let from_bundle_accounts: AddressMap<(Option<AccountInfo>, bool)> = from_bundle
            .accounts
            .into_iter()
            .map(|(a, info, d)| (a, (info, d)))
            .collect();
        assert_eq!(from_bundle_accounts, expected_accounts);
        let mut from_bundle_storage: HashMap<(Address, B256), U256> = HashMap::default();
        for (shard_idx, shard) in from_bundle.storage_shards.iter().enumerate() {
            for &(addr, slot, val) in shard {
                assert_eq!(direct_storage_shard(&addr, &slot), shard_idx);
                assert!(from_bundle_storage.insert((addr, slot), val).is_none());
            }
        }
        assert_eq!(from_bundle_storage, expected_storage);
    }
}
