//! Speculative parallel block execution for Tempo using `evm2::parallel` (Block-STM + MVCC),
//! `AccessPredictor` (static + cross-block runtime stats), 2-phase deterministic expiring-nonce
//! ring-pointer reservation, deferred fee-collector settlement, and commutative `sinc`/`sdec`
//! TIP-20 balance delta tracking — with 100% bit-exact sequential verification and fallback.

use crate::{
    ProtocolFeeContext, ProtocolFeeManager, TempoEvmConfig, TempoEvmEnv, TempoEvmExt,
    TempoReceiptBuilder, TempoTx, TempoTxEnv, tempo_tx_registry,
};
use alloy_consensus::transaction::{Recovered, TxHashRef};
use alloy_primitives::{
    Address, B256, IntoLogData, TxKind, U256, address, keccak256,
    map::{AddressMap, HashMap, HashSet},
};
use alloy_sol_types::SolCall;
use evm2::{
    AccountInfo, Evm, EvmFeatures, StorageKey,
    bytecode::Bytecode,
    evm::{DatabaseRef, PendingState},
    interpreter::Word,
    parallel::{
        AccessPredictor, BlockAccessFeedback, BlockExecutionPlan, CallSignature, CalldataSample,
        MemoryLocation, ParallelError, ParallelStats, ParallelWorkerPool, PostExecResult,
        PredictorConfig, PrefetchPlan, ReadSet, ReadVersion, StaticAccessInferrer, StorageDelta,
        TxAccessHint,
    },
};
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
use tempo_chainspec::hardfork::TempoHardfork;
use tempo_contracts::precompiles::{ITIP20, TIP20Event};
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

    /// Feeds observed non-delta runtime accesses and conflicts from a completed block back into
    /// cross-block statistics.
    pub fn record_block_feedback(&mut self, feedback: &BlockAccessFeedback) {
        self.inner.record_block_feedback(feedback);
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
}

impl Default for TempoParallelConfig {
    fn default() -> Self {
        Self {
            threads: 16,
            use_predicted_lanes: true,
            enable_commutative_deltas: true,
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
    /// Execution plan (prefetch keys + conflict lanes) computed by [`TempoPublicMixPredictor`].
    pub plan: BlockExecutionPlan,
}

#[derive(Clone, Copy, Debug)]
struct TempoTxMeta {
    deferred_fee: Option<DeferredTempoFee>,
    expiring_rank: Option<usize>,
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
        let evm_env = evm_config
            .evm_env(block.header())
            .map_err(BlockExecutionError::other)?;
        let spec = evm_env.spec;
        let capacity = spec.expiring_nonce_set_capacity();

        let ptr_slot = NonceManager::new().expiring_nonce_ring_ptr.slot();
        let base_ring_ptr = base_db
            .get_storage(&NONCE_PRECOMPILE_ADDRESS, &ptr_slot)
            .map_err(|e| BlockExecutionError::msg(format!("read ring_ptr failed: {e}")))?
            .saturating_to::<u32>();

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

        // Build TempoTxEnvs and compute static access hints in parallel across cores!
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
                    let hint = inferrer.infer(&rec);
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
                let hint = inferrer.infer(&rec);
                (rec, hint)
            })
            .unzip();

        let mut plan = predictor.plan_block_from_hints(hints);

        // Insert block-constant Tempo protocol & system contract keys via binary search into the
        // already-sorted plan (O(log N) per key — avoids re-sorting tens of thousands of keys!).
        let mut extra_accts = vec![
            PATH_USD_ADDRESS,
            TIP_FEE_MANAGER_ADDRESS,
            NONCE_PRECOMPILE_ADDRESS,
            TIP403_REGISTRY_ADDRESS,
            STORAGE_CREDITS_ADDRESS,
            ACCOUNT_KEYCHAIN_ADDRESS,
            evm_env.block.beneficiary,
        ];
        let mut extra_stor = vec![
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

        // Include EIP-2935 / EIP-4788 pre-execution system contract slots in the unified prefetch
        // plan so apply_pre_execution_changes() incurs zero synchronous NVMe page stalls.
        const HISTORY_STORAGE_ADDR: Address =
            address!("0x0000F90827F1C53a10cb7A02335B175320002935");
        const BEACON_ROOTS_ADDR: Address =
            address!("0x000F3df6D732807Ef1319fB7B8bB8522d0Beac02");
        let block_num = block.header().inner.number;
        if block_num > 0 {
            extra_accts.push(HISTORY_STORAGE_ADDR);
            extra_stor.push(StorageKey::new(
                HISTORY_STORAGE_ADDR,
                Word::from((block_num - 1) % 8191),
            ));
        }
        if block.header().inner.parent_beacon_block_root.is_some() {
            let ts = block.header().inner.timestamp;
            let ring_idx = ts % 8191;
            extra_accts.push(BEACON_ROOTS_ADDR);
            extra_stor.push(StorageKey::new(BEACON_ROOTS_ADDR, Word::from(ring_idx)));
            extra_stor.push(StorageKey::new(
                BEACON_ROOTS_ADDR,
                Word::from(ring_idx + 8191),
            ));
        }
        extra_accts.sort_unstable();
        extra_accts.dedup();
        for addr in extra_accts {
            if plan.prefetch.accounts.binary_search(&addr).is_err() {
                plan.prefetch.accounts.push(addr);
            }
        }
        extra_stor.sort_unstable();
        extra_stor.dedup();
        for sk in extra_stor {
            if plan.prefetch.storage.binary_search(&sk).is_err() {
                plan.prefetch.storage.push(sk);
            }
        }

        Ok(PreparedTempoParallelBlock {
            evm_env,
            tx_envs,
            expiring_count,
            base_ring_ptr,
            expiring_capacity: capacity,
            use_expiring_reservation,
            inferrer,
            plan,
        })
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
        let PreparedTempoParallelBlock {
            evm_env,
            tx_envs,
            expiring_count,
            base_ring_ptr,
            expiring_capacity,
            use_expiring_reservation,
            plan,
            ..
        } = prepared;

        let pre_exec_bundle = {
            let mut pre_exec = evm_config
                .executor_for_block(RefDbAdapter(base_db), block)
                .map_err(BlockExecutionError::other)?;
            pre_exec.apply_pre_execution_changes()?;
            pre_exec.into_state()
        };
        let overlay_db = PreExecOverlayDb::from_bundle(base_db, &pre_exec_bundle);

        if txs.is_empty() || txs.iter().any(|t| t.inner().is_system_tx()) {
            let out = self.execute_sequential_full(evm_config, block, txs, base_db)?;
            return Ok(TempoParallelBlockOutput {
                output: out,
                stats: ParallelStats {
                    tx_count: txs.len(),
                    total_executions: txs.len(),
                    ..Default::default()
                },
                prefetch_plan: plan.prefetch,
                feedback: BlockAccessFeedback::default(),
                sequential_fallbacks: txs.len(),
                fallback_reason: Some("empty_or_system_tx".to_owned()),
                par_stm_ms: 0.0,
                par_merge_ms: 0.0,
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
        let raw = pool.execute_block_with_hooks(
            &overlay_db,
            &tx_envs,
            plan,
            self.config.use_predicted_lanes,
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

        let raw = match raw {
            Ok(raw) => raw,
            Err(ParallelError::Database(e)) => {
                return Err(BlockExecutionError::msg(format!(
                    "parallel database error: {e}"
                )));
            }
            Err(ParallelError::Transaction { tx_idx, error }) => {
                let out = self.execute_sequential_full(evm_config, block, txs, base_db)?;
                return Ok(TempoParallelBlockOutput {
                    output: out,
                    stats: ParallelStats {
                        tx_count: txs.len(),
                        total_executions: txs.len(),
                        ..Default::default()
                    },
                    prefetch_plan: PrefetchPlan::default(),
                    feedback: BlockAccessFeedback::default(),
                    sequential_fallbacks: txs.len(),
                    fallback_reason: Some(format!("parallel_tx_err tx={tx_idx}: {error}")),
                    par_stm_ms,
                    par_merge_ms: 0.0,
                });
            }
        };

        let t_merge = Instant::now();
        let beneficiary = evm_env.block.beneficiary;
        let ring_ptr_slot = NonceManager::new().expiring_nonce_ring_ptr.slot();
        let validator_token_slot = beneficiary.mapping_slot(fee_manager_slots::VALIDATOR_TOKENS);

        let mut block_state = BlockState::new();
        apply_bundle_to_block_state(&mut block_state, &pre_exec_bundle);

        let mut delta_balances: HashMap<StorageKey, (U256, U256)> = HashMap::default();
        let mut dirty_delta_slots: HashSet<StorageKey> = HashSet::default();
        let mut deferred_fee_totals: HashMap<(Address, Address), U256> = HashMap::default();
        let mut dirty_fee_slots: HashSet<StorageKey> = HashSet::default();

        let use_regular_gas = evm_env.version.feature(EvmFeatures::EIP8037);
        let mut cumulative_gas_used = 0u64;
        let mut block_gas_used = 0u64;
        let block_gas_limit = evm_env.block.gas_limit.saturating_to::<u64>();
        let ts_u64 = evm_env.block.timestamp.saturating_to::<u64>();
        let shared_limit = evm_config.chain_spec().shared_gas_limit_at(ts_u64, block_gas_limit);
        let mut non_shared_gas_left = block_gas_limit.saturating_sub(block.header().shared_gas_limit);
        let mut non_payment_gas_left =
            evm_config.chain_spec().general_gas_limit_at(ts_u64, block_gas_limit, shared_limit);
        let mut receipts = Vec::with_capacity(txs.len());
        let receipt_builder = TempoReceiptBuilder::default();
        let mut fallback_reason: Option<String> = None;
        let mut actual_expiring_committed = 0usize;

        for (tx_idx, outcome) in raw.outcomes.iter().enumerate() {
            for &(loc, _) in &outcome.read_set.reads {
                if let MemoryLocation::Storage(addr, key) = loc {
                    let sk = StorageKey::new(addr, key);
                    if dirty_delta_slots.contains(&sk) || dirty_fee_slots.contains(&sk) {
                        fallback_reason = Some(format!("non_delta_read_dirty tx={tx_idx} addr={addr} key={key:#x}"));
                        break;
                    }
                    if use_expiring_reservation
                        && addr == NONCE_PRECOMPILE_ADDRESS
                        && key == ring_ptr_slot
                        && outcome.meta.expiring_rank.is_none()
                    {
                        fallback_reason = Some(format!("non_expiring_read_ring_ptr tx={tx_idx}"));
                        break;
                    }
                }
            }
            if fallback_reason.is_some() {
                break;
            }
            for (loc, _) in &outcome.write_set.writes {
                if let MemoryLocation::Storage(addr, key) = *loc {
                    let sk = StorageKey::new(addr, key);
                    if dirty_delta_slots.contains(&sk) || dirty_fee_slots.contains(&sk) {
                        let rv = outcome.read_set.read_version_of(loc);
                        fallback_reason = Some(format!("non_delta_write_dirty tx={tx_idx} addr={addr} key={key:#x} rv={rv:?} deltas_len={}", outcome.storage_deltas.len()));
                        break;
                    }
                    if use_expiring_reservation
                        && addr == NONCE_PRECOMPILE_ADDRESS
                        && key == ring_ptr_slot
                    {
                        fallback_reason = Some(format!("write_ring_ptr tx={tx_idx}"));
                        break;
                    }
                    if addr == TIP_FEE_MANAGER_ADDRESS && key == validator_token_slot {
                        fallback_reason = Some(format!("write_validator_token tx={tx_idx}"));
                        break;
                    }
                } else if let MemoryLocation::StorageWipe(addr) = *loc
                    && (dirty_delta_slots.iter().any(|s| s.address() == addr)
                        || dirty_fee_slots.iter().any(|s| s.address() == addr)
                        || addr == NONCE_PRECOMPILE_ADDRESS
                        || addr == TIP_FEE_MANAGER_ADDRESS)
                {
                    fallback_reason = Some(format!("storage_wipe tx={tx_idx} addr={addr}"));
                    break;
                }
            }
            if fallback_reason.is_some() {
                break;
            }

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
                        e.insert((base_val, base_val))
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
                dirty_delta_slots.insert(sk);
            }
            if fallback_reason.is_some() {
                break;
            }

            if let Some(df) = outcome.meta.deferred_fee {
                let key = (df.fee_token, df.beneficiary);
                let total = deferred_fee_totals.entry(key).or_insert(U256::ZERO);
                match total.checked_add(df.actual_spending) {
                    Some(sum) => *total = sum,
                    None => {
                        fallback_reason = Some(format!("fee_overflow tx={tx_idx}"));
                        break;
                    }
                }
                if !df.actual_spending.is_zero() {
                    dirty_fee_slots.insert(StorageKey::new(
                        df.fee_token,
                        TIP_FEE_MANAGER_ADDRESS.mapping_slot(tip20_slots::BALANCES),
                    ));
                    dirty_fee_slots.insert(StorageKey::new(
                        TIP_FEE_MANAGER_ADDRESS,
                        df.fee_token.mapping_slot(
                            df.beneficiary
                                .mapping_slot(fee_manager_slots::COLLECTED_FEES),
                        ),
                    ));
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
        }

        if fallback_reason.is_none() && use_expiring_reservation && actual_expiring_committed != expiring_count {
            fallback_reason = Some("expiring_count_mismatch".to_owned());
        }

        if let Some(reason) = fallback_reason {
            let out = self.execute_sequential_full(evm_config, block, txs, base_db)?;
            return Ok(TempoParallelBlockOutput {
                output: out,
                stats: raw.stats,
                prefetch_plan: raw.prefetch_plan,
                feedback: raw.feedback,
                sequential_fallbacks: txs.len(),
                fallback_reason: Some(reason),
                par_stm_ms,
                par_merge_ms: t_merge.elapsed().as_secs_f64() * 1000.0,
            });
        }

        let mut cumulative_gas = 0u64;
        for (tx_idx, outcome) in raw.outcomes.into_iter().enumerate() {
            for changes in outcome.pending_state.account_changes() {
                block_state.commit_account_changes(changes, None);
            }

            cumulative_gas = cumulative_gas.saturating_add(outcome.result.tx_gas_used());
            let receipt = receipt_builder.build_receipt::<crate::TempoEvmTypes>(ReceiptBuilderCtx {
                tx_type: txs[tx_idx].inner().tx_type(),
                result: outcome.result,
                cumulative_gas_used: cumulative_gas,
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

        for (sk, (base_val, final_val)) in delta_balances {
            if base_val != final_val {
                ensure_acct(&mut final_pending, sk.address())?;
                final_pending.insert_storage(sk.address(), sk.key(), base_val, final_val);
            }
        }

        for ((fee_token, ben), total_fee) in deferred_fee_totals {
            if total_fee.is_zero() {
                continue;
            }
            let fm_bal_slot = TIP_FEE_MANAGER_ADDRESS.mapping_slot(tip20_slots::BALANCES);
            let orig_fm_bal = overlay_db
                .get_storage(&fee_token, &fm_bal_slot)
                .map_err(|e| BlockExecutionError::msg(format!("read fm balance: {e}")))?;
            let Some(new_fm_bal) = orig_fm_bal.checked_add(total_fee) else {
                let out = self.execute_sequential_full(evm_config, block, txs, base_db)?;
                return Ok(TempoParallelBlockOutput {
                    output: out,
                    stats: raw.stats,
                    prefetch_plan: raw.prefetch_plan,
                    feedback: raw.feedback,
                    sequential_fallbacks: txs.len(),
                    fallback_reason: Some("fee_commit_overflow".to_owned()),
                    par_stm_ms,
                    par_merge_ms: t_merge.elapsed().as_secs_f64() * 1000.0,
                });
            };
            ensure_acct(&mut final_pending, fee_token)?;
            final_pending.insert_storage(fee_token, fm_bal_slot, orig_fm_bal, new_fm_bal);

            let cf_slot = fee_token
                .mapping_slot(ben.mapping_slot(fee_manager_slots::COLLECTED_FEES));
            let orig_cf = overlay_db
                .get_storage(&TIP_FEE_MANAGER_ADDRESS, &cf_slot)
                .map_err(|e| BlockExecutionError::msg(format!("read collected_fees: {e}")))?;
            let Some(new_cf) = orig_cf.checked_add(total_fee) else {
                let out = self.execute_sequential_full(evm_config, block, txs, base_db)?;
                return Ok(TempoParallelBlockOutput {
                    output: out,
                    stats: raw.stats,
                    prefetch_plan: raw.prefetch_plan,
                    feedback: raw.feedback,
                    sequential_fallbacks: txs.len(),
                    fallback_reason: Some("fee_commit_overflow".to_owned()),
                    par_stm_ms,
                    par_merge_ms: t_merge.elapsed().as_secs_f64() * 1000.0,
                });
            };
            ensure_acct(&mut final_pending, TIP_FEE_MANAGER_ADDRESS)?;
            final_pending.insert_storage(TIP_FEE_MANAGER_ADDRESS, cf_slot, orig_cf, new_cf);
        }

        if use_expiring_reservation && expiring_count > 0 {
            let final_ptr = (base_ring_ptr + expiring_count as u32) % expiring_capacity;
            if final_ptr != base_ring_ptr {
                ensure_acct(&mut final_pending, NONCE_PRECOMPILE_ADDRESS)?;
                final_pending.insert_storage(
                    NONCE_PRECOMPILE_ADDRESS,
                    ring_ptr_slot,
                    U256::from(base_ring_ptr),
                    U256::from(final_ptr),
                );
            }
        }

        if !final_pending.is_empty() {
            for changes in final_pending.account_changes() {
                block_state.commit_account_changes(changes, None);
            }
        }

        let gas_used = if use_regular_gas {
            block_gas_used
        } else {
            cumulative_gas_used
        };

        let bundle = block_state.into_bundle();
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
}
