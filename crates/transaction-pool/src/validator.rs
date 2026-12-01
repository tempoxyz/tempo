use crate::{
    AddressFilter,
    amm::AmmLiquidityCache,
    metrics::ValidationMetrics,
    state_cache::{StateCache, StateCacheDb},
    transaction::{TempoPoolTransactionError, TempoPooledTransaction},
};

use alloy_consensus::{Transaction, transaction::Recovered};
use alloy_primitives::{Address, B256, KECCAK256_EMPTY, U256};
use evm2::{
    EvmFeatures,
    ethereum::{
        validate_execution_gas_limit_cap, validate_floor_gas, validate_intrinsic_gas,
        validate_tx_gas_limit_cap,
    },
    evm::DynDatabase,
    interpreter::gas::{COLD_SLOAD_COST, WARM_SSTORE_RESET},
    registry::HandlerError,
    version::GasId,
};
use parking_lot::{Mutex, RwLock};
use rayon::prelude::*;
use reth_chainspec::{ChainSpecProvider, EthChainSpec};
use reth_evm::{BlockExecutorFactory, ConfigureEvm, EvmEnv as _, database::StateProviderDatabase};
use reth_primitives_traits::{
    Account, Bytecode, SealedBlock, transaction::error::InvalidTransactionError,
};
use reth_provider::BlockReaderIdExt;
use reth_storage_api::{
    AccountReader, BytecodeReader, StateProvider, StateProviderBox, StateProviderFactory,
    errors::{ProviderError, ProviderResult},
};
use reth_transaction_pool::{
    EthTransactionValidator, PoolTransaction, TransactionOrigin, TransactionValidationOutcome,
    TransactionValidator, error::InvalidPoolTransactionError,
};
use std::{
    cell::RefCell,
    sync::{
        Arc,
        atomic::{AtomicU8, Ordering},
    },
    time::{Duration, Instant},
};
use tempo_chainspec::{
    hardfork::{TempoHardfork, TempoHardforks},
    spec::TEMPO_T7_BASE_FEE_FLOOR,
};
use tempo_evm::{
    FeePaymentError, ResolvedFeeToken, TempoEvm, TempoEvmConfig, TempoEvmEnv, TempoEvmTypes,
    TempoInvalidTransaction, TempoStateAccess, fee_token_inference_target,
};
use tempo_precompiles::{
    NONCE_PRECOMPILE_ADDRESS,
    configurable_account::CONFIGURABLE_ACCOUNT_CODE_HASH,
    nonce::{INonce, NonceManager},
    storage::StorageActions,
    tip20::TIP20Token,
    tip20_factory::TIP20Factory,
    tip403_registry::ALLOW_ALL_POLICY_ID,
};
use tempo_primitives::{
    Block, MAX_WEBAUTHN_SIGNATURE_LENGTH, TempoAddressExt, TempoHeader, TempoPrimitives,
    subblock::has_sub_block_nonce_key_prefix,
    transaction::{
        TEMPO_EXPIRING_NONCE_KEY, TempoTransaction,
        tt_signature::{PrimitiveSignature, TempoSignature},
    },
};

// Reject AA txs where `valid_before` is too close to current time (or already expired) to prevent block invalidation.
const AA_VALID_BEFORE_MIN_SECS: u64 = 3;

/// Default maximum number of authorizations allowed in an AA transaction's authorization list.
pub const DEFAULT_MAX_TEMPO_AUTHORIZATIONS: usize = 16;

/// Maximum number of calls allowed per AA transaction (DoS protection).
pub const MAX_AA_CALLS: usize = 32;

/// Maximum size of input data per call in bytes (128KB, DoS protection).
pub const MAX_CALL_INPUT_SIZE: usize = 128 * 1024;

/// Maximum number of accounts in the access list (DoS protection).
pub const MAX_ACCESS_LIST_ACCOUNTS: usize = 256;

/// Maximum number of storage keys per account in the access list (DoS protection).
pub const MAX_STORAGE_KEYS_PER_ACCOUNT: usize = 256;

/// Maximum total number of storage keys across all accounts in the access list (DoS protection).
pub const MAX_ACCESS_LIST_STORAGE_KEYS_TOTAL: usize = 2048;

/// Maximum number of token limits in a KeyAuthorization (DoS protection).
pub const MAX_TOKEN_LIMITS: usize = 256;

/// Default maximum allowed `valid_after` offset for AA txs (in seconds).
///
/// Aligned with the default queued transaction lifetime (`max_queued_lifetime = 120s`)
/// so that transactions with a future `valid_after` are not silently evicted before
/// they become executable.
pub const DEFAULT_AA_VALID_AFTER_MAX_SECS: u64 = 120;

/// Maximum number of call scopes per account key.
const MAX_KEYCHAIN_CALL_SCOPES: u8 = 64;
/// Maximum number of selector rules per call scope.
const MAX_KEYCHAIN_SELECTOR_RULES_PER_SCOPE: u8 = 64;
/// Maximum number of recipients per selector rule.
const MAX_KEYCHAIN_RECIPIENTS_PER_SELECTOR: u8 = 64;
/// Gas cost for expiring nonce transactions (matches `tempo_evm::handler::EXPIRING_NONCE_GAS`).
const EXPIRING_NONCE_GAS: u64 = 2 * COLD_SLOAD_COST as u64 + 100 + 3 * WARM_SSTORE_RESET as u64;
/// Maximum number of pooled tip state providers reused across validations in the same epoch.
const MAX_POOLED_STATE_PROVIDERS: usize = 16;
/// Maximum reuse age of a pooled tip state provider (expired entries are dropped on next
/// checkout, release, or head advance).
const MAX_POOLED_PROVIDER_AGE: Duration = Duration::from_secs(2);
const MAX_TXPOOL_VALIDATION_WORKERS: usize = 8;

fn txpool_validation_pool() -> Option<&'static rayon::ThreadPool> {
    static POOL: std::sync::OnceLock<Option<rayon::ThreadPool>> = std::sync::OnceLock::new();
    POOL.get_or_init(|| {
        let threads = std::thread::available_parallelism()
            .map_or(4, |n| n.get().clamp(1, MAX_TXPOOL_VALIDATION_WORKERS));
        match rayon::ThreadPoolBuilder::new()
            .num_threads(threads)
            .thread_name(|idx| format!("txpool-val-{idx}"))
            .build()
        {
            Ok(pool) => Some(pool),
            Err(err) => {
                tracing::warn!(
                    target: "txpool",
                    %err,
                    "failed to build txpool validation rayon pool; falling back to sequential validation"
                );
                None
            }
        }
    })
    .as_ref()
}

/// Minimum batch size to fan validation out across rayon worker threads.
const PARALLEL_VALIDATION_MIN_BATCH: usize = 1024;
/// Chunk size for parallel validation batches so epoch advances are observed promptly.
const PARALLEL_VALIDATION_EPOCH_CHUNK: usize = 512;

/// Validator for Tempo transactions.
#[derive(Debug)]
pub struct TempoTransactionValidator<Client, EvmConfig = TempoEvmConfig> {
    /// Inner validator that performs default Ethereum tx validation.
    pub(crate) inner: EthTransactionValidator<Client, TempoPooledTransaction, EvmConfig>,
    /// Maximum allowed `valid_after` offset for AA txs.
    pub(crate) aa_valid_after_max_secs: u64,
    /// Maximum number of authorizations allowed in an AA transaction.
    pub(crate) max_tempo_authorizations: usize,
    /// Cache of AMM liquidity for validator tokens.
    pub(crate) amm_liquidity_cache: AmmLiquidityCache,
    /// Whether to skip the FeeAMM liquidity check during pool admission.
    pub(crate) disable_fee_amm_check: bool,
    /// Minimum fee cap accepted by this chain's pool.
    minimum_fee_cap: u128,
    /// Addresses checked during pool admission; see [`AddressFilter`] for what it checks.
    address_filter: AddressFilter,
    /// Cached EVM environment from the latest tip block, updated on each `on_new_head_block`.
    cached_evm_env: RwLock<TempoEvmEnv>,
    /// Tip hash and cache of state reads shared across validation calls, replaced on each
    /// `on_new_head_block`.
    cached_state: RwLock<(B256, Arc<StateCache>)>,
    /// Pool of open state providers anchored to `(admission_epoch, tip_hash)` to avoid
    /// reopening an MDBX read transaction on every single-tx RPC admission.
    cached_providers: StateProviderPool,
    /// The Tempo hardfork active at the current tip, stored as an index into
    /// [`TempoHardfork::VARIANTS`] and updated on each `on_new_head_block`.
    ///
    /// Cached here so hot paths can resolve the active hardfork with a single atomic load
    /// instead of walking the chain spec's fork schedule.
    active_hardfork: AtomicU8,
    metrics: ValidationMetrics,
    /// Advanced after what validation reads is refreshed for a canonical update and before the
    /// pool is repaired for it. Validation reports each outcome with the value it read before
    /// opening the state it validated against, and admission inserts, under the read lock, only
    /// outcomes reported with the current value.
    pub(crate) admission_epoch: RwLock<u64>,
}

impl<Client, EvmConfig> TempoTransactionValidator<Client, EvmConfig>
where
    Client: ChainSpecProvider<ChainSpec: EthChainSpec<Header = TempoHeader> + TempoHardforks>
        + StateProviderFactory,
    EvmConfig: ConfigureTempoPoolEvm,
{
    pub fn new(
        inner: EthTransactionValidator<Client, TempoPooledTransaction, EvmConfig>,
        aa_valid_after_max_secs: u64,
        max_tempo_authorizations: usize,
        amm_liquidity_cache: AmmLiquidityCache,
    ) -> Self
    where
        Client: BlockReaderIdExt<Header = TempoHeader>,
    {
        let latest_header = inner
            .client()
            .latest_header()
            .expect("failed to fetch latest header")
            .expect("latest header is None");
        let evm_env = inner
            .evm_config()
            .evm_env(latest_header.header())
            .expect("failed constructing EvmEnv from latest header");
        let active_hardfork = AtomicU8::new(evm_env.spec.variant_index());
        Self {
            inner,
            aa_valid_after_max_secs,
            max_tempo_authorizations,
            amm_liquidity_cache,
            disable_fee_amm_check: false,
            minimum_fee_cap: u128::from(TEMPO_T7_BASE_FEE_FLOOR),
            address_filter: AddressFilter::default(),
            cached_evm_env: parking_lot::RwLock::new(evm_env),
            cached_state: RwLock::new((latest_header.hash(), Arc::new(StateCache::default()))),
            cached_providers: StateProviderPool::new(latest_header.hash()),
            active_hardfork,
            metrics: ValidationMetrics::default(),
            admission_epoch: RwLock::default(),
        }
    }

    /// Configures whether to skip the FeeAMM liquidity check during pool admission.
    pub const fn with_disable_fee_amm_check(mut self, disable: bool) -> Self {
        self.disable_fee_amm_check = disable;
        self
    }

    /// Sets the minimum fee cap for chains with a custom protocol fee policy.
    ///
    /// Tempo defaults to the T7 fee floor. Zero-base-fee chains such as Zones can opt into
    /// accepting zero-fee transactions without disabling any other admission checks.
    pub const fn with_minimum_fee_cap(mut self, minimum_fee_cap: u128) -> Self {
        self.minimum_fee_cap = minimum_fee_cap;
        self
    }

    /// Configures the [`AddressFilter`] checked during pool admission.
    pub fn with_address_filter(mut self, address_filter: AddressFilter) -> Self {
        self.address_filter = address_filter;
        self
    }

    /// Returns the Tempo hardfork active at the current tip.
    ///
    /// Updated on each `on_new_head_block`.
    pub fn active_hardfork(&self) -> TempoHardfork {
        TempoHardfork::from_variant_index(self.active_hardfork.load(Ordering::Relaxed))
            .expect("stored hardfork index is valid")
    }

    /// Obtains a clone of the shared [`AmmLiquidityCache`].
    pub fn amm_liquidity_cache(&self) -> AmmLiquidityCache {
        self.amm_liquidity_cache.clone()
    }

    /// Returns the configured client
    pub fn client(&self) -> &Client {
        self.inner.client()
    }

    /// Pool-only time-bound admission checks.
    ///
    /// These enforce propagation-liveness constraints that are stricter than the EVM's
    /// block-timestamp checks:
    /// - `valid_before` must be far enough in the future (propagation buffer)
    /// - `valid_after` must not be too far in the future (wall-clock bound)
    fn ensure_pool_time_bounds(
        &self,
        tx: &TempoTransaction,
    ) -> Result<(), TempoPoolTransactionError> {
        let tip_timestamp = self.inner.fork_tracker().tip_timestamp();

        // Reject AA txs where `valid_before` is too close to current time (or already expired).
        // The EVM checks `valid_before > block_timestamp` but the pool needs an extra
        // propagation buffer to prevent txs from expiring at peers with slightly newer tips.
        let min_allowed = tip_timestamp.saturating_add(AA_VALID_BEFORE_MIN_SECS);
        tx.ensure_valid_before(min_allowed)?;

        // Reject AA txs where `valid_after` is too far in the future.
        // Uses wall-clock time to avoid rejecting valid txs when node is lagging.
        if tx.valid_after.is_some() {
            let current_time = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0);
            let max_allowed = current_time.saturating_add(self.aa_valid_after_max_secs);
            tx.ensure_valid_after(max_allowed)?;
        }

        Ok(())
    }

    /// Validates that an AA transaction does not exceed the maximum authorization list size.
    fn ensure_authorization_list_size(
        &self,
        transaction: &TempoPooledTransaction,
    ) -> Result<(), TempoPoolTransactionError> {
        let Some(aa_tx) = transaction.inner().as_aa() else {
            return Ok(());
        };

        let count = aa_tx.tx().tempo_authorization_list.len();
        if count > self.max_tempo_authorizations {
            return Err(TempoPoolTransactionError::TooManyAuthorizations {
                count,
                max_allowed: self.max_tempo_authorizations,
            });
        }

        Ok(())
    }
    /// Validates AA transaction field limits (calls, access list, token limits, WebAuthn
    /// signature size).
    ///
    /// These limits are enforced at the pool level rather than RLP decoding to:
    /// - Keep the core transaction format flexible
    /// - Allow peer penalization for sending bad transactions
    ///
    /// The WebAuthn signature size is also enforced by RLP decoding; checking it here covers
    /// transactions that never went through decoding.
    fn ensure_aa_field_limits(
        &self,
        transaction: &TempoPooledTransaction,
    ) -> Result<(), TempoPoolTransactionError> {
        let Some(aa_tx) = transaction.inner().as_aa() else {
            return Ok(());
        };

        let tx = aa_tx.tx();

        // Check number of calls
        if tx.calls.len() > MAX_AA_CALLS {
            return Err(TempoPoolTransactionError::TooManyCalls {
                count: tx.calls.len(),
                max_allowed: MAX_AA_CALLS,
            });
        }

        // Check each call's input size
        for (idx, call) in tx.calls.iter().enumerate() {
            if call.input.len() > MAX_CALL_INPUT_SIZE {
                return Err(TempoPoolTransactionError::CallInputTooLarge {
                    call_index: idx,
                    size: call.input.len(),
                    max_allowed: MAX_CALL_INPUT_SIZE,
                });
            }
        }

        // Check access list accounts
        if tx.access_list.len() > MAX_ACCESS_LIST_ACCOUNTS {
            return Err(TempoPoolTransactionError::TooManyAccessListAccounts {
                count: tx.access_list.len(),
                max_allowed: MAX_ACCESS_LIST_ACCOUNTS,
            });
        }

        // Check storage keys per account and total
        let mut total_storage_keys = 0usize;
        for (idx, entry) in tx.access_list.iter().enumerate() {
            if entry.storage_keys.len() > MAX_STORAGE_KEYS_PER_ACCOUNT {
                return Err(TempoPoolTransactionError::TooManyStorageKeysPerAccount {
                    account_index: idx,
                    count: entry.storage_keys.len(),
                    max_allowed: MAX_STORAGE_KEYS_PER_ACCOUNT,
                });
            }
            total_storage_keys = total_storage_keys.saturating_add(entry.storage_keys.len());
        }

        if total_storage_keys > MAX_ACCESS_LIST_STORAGE_KEYS_TOTAL {
            return Err(TempoPoolTransactionError::TooManyTotalStorageKeys {
                count: total_storage_keys,
                max_allowed: MAX_ACCESS_LIST_STORAGE_KEYS_TOTAL,
            });
        }

        // Check key_authorization cardinality limits (DoS protection).
        // Semantic validation (duplicates, zero-address, TIP-20, u128 cap) is handled by the
        // EVM precompile via `validate_with_evm`.
        if let Some(ref key_auth) = tx.key_authorization {
            if let Some(limits) = &key_auth.limits
                && limits.len() > MAX_TOKEN_LIMITS
            {
                return Err(TempoPoolTransactionError::TooManyTokenLimits {
                    count: limits.len(),
                    max_allowed: MAX_TOKEN_LIMITS,
                });
            }

            if let Some(scopes) = &key_auth.allowed_calls {
                if scopes.len() > MAX_KEYCHAIN_CALL_SCOPES as usize {
                    return Err(TempoPoolTransactionError::Keychain(
                        "too many call scopes in key authorization",
                    ));
                }

                for scope in scopes {
                    if scope.selector_rules.len() > MAX_KEYCHAIN_SELECTOR_RULES_PER_SCOPE as usize {
                        return Err(TempoPoolTransactionError::Keychain(
                            "too many selector rules in call scope",
                        ));
                    }

                    for rule in &scope.selector_rules {
                        if rule.recipients.len() > MAX_KEYCHAIN_RECIPIENTS_PER_SELECTOR as usize {
                            return Err(TempoPoolTransactionError::Keychain(
                                "too many recipients in selector rule",
                            ));
                        }
                    }
                }
            }
        }

        // RLP decoding caps WebAuthn signatures in `PrimitiveSignature::from_bytes`, but
        // transactions built in memory, e.g. by `eth_sendTransaction`, skip decoding.
        let signatures = aa_tx
            .signature()
            .primitive_signatures()
            .iter()
            .chain(
                tx.tempo_authorization_list
                    .iter()
                    .flat_map(|auth| auth.signature().primitive_signatures()),
            )
            .chain(
                tx.key_authorization
                    .iter()
                    .flat_map(|auth| auth.signature().primitive_signatures()),
            );
        for signature in signatures {
            if let PrimitiveSignature::WebAuthn(_) = signature {
                // `from_bytes` bounds the bytes after the type identifier.
                let size = signature.encoded_length() - 1;
                if size > MAX_WEBAUTHN_SIGNATURE_LENGTH {
                    return Err(TempoPoolTransactionError::WebAuthnSignatureTooLarge {
                        size,
                        max_allowed: MAX_WEBAUTHN_SIGNATURE_LENGTH,
                    });
                }
            }
        }

        Ok(())
    }

    /// Validates `transactions` in order against the tip's state, passing each outcome to
    /// `on_outcome` before validating the next, with the tag its transaction came with.
    ///
    /// State is opened once, and again only after the admission epoch advances. The epoch passed
    /// with an outcome is the one read before opening the state it was validated against. A
    /// failure to open state passes an error outcome for every transaction left.
    ///
    /// Transactions validated against one state share an EVM and the validator's tip-scoped
    /// [`StateCache`], so repeated state reads are served from memory across transactions and
    /// across concurrent validation calls.
    pub(crate) fn validate_each<TTag: Send>(
        &self,
        transactions: impl IntoIterator<Item = (TTag, TransactionOrigin, TempoPooledTransaction)>,
        mut on_outcome: impl FnMut(TTag, u64, TransactionValidationOutcome<TempoPooledTransaction>),
    ) {
        let start = Instant::now();
        let mut transactions = transactions.into_iter().peekable();
        if transactions.size_hint().0 >= PARALLEL_VALIDATION_MIN_BATCH
            && let Some(pool) = txpool_validation_pool()
        {
            let rt_handle = tokio::runtime::Handle::try_current().ok();
            let mut pending: std::collections::VecDeque<(
                TTag,
                TransactionOrigin,
                TempoPooledTransaction,
            )> = std::collections::VecDeque::new();
            while !pending.is_empty() || transactions.peek().is_some() {
                let admission_epoch = *self.admission_epoch.read_recursive();
                let mut chunk_items = Vec::with_capacity(PARALLEL_VALIDATION_EPOCH_CHUNK);
                while chunk_items.len() < PARALLEL_VALIDATION_EPOCH_CHUNK {
                    if let Some(item) = pending.pop_front() {
                        chunk_items.push(item);
                    } else if let Some(item) = transactions.next() {
                        chunk_items.push(item);
                    } else {
                        break;
                    }
                }
                let evm_env = self.validation_evm_env();
                let subchunk_size =
                    (chunk_items.len() / pool.current_num_threads().max(1)).clamp(16, 128);
                let mut buckets: Vec<Vec<(TTag, TransactionOrigin, TempoPooledTransaction)>> =
                    Vec::with_capacity(chunk_items.len().div_ceil(subchunk_size));
                let mut it = chunk_items.into_iter();
                loop {
                    let sub: Vec<_> = it.by_ref().take(subchunk_size).collect();
                    if sub.is_empty() {
                        break;
                    }
                    buckets.push(sub);
                }
                let results: Vec<_> = pool.install(|| {
                    buckets
                        .into_par_iter()
                        .map(|sub| {
                            let _rt_guard = rt_handle.as_ref().map(|h| h.enter());
                            self.validate_subchunk(admission_epoch, &evm_env, sub)
                        })
                        .collect()
                });
                for (sub_results, leftovers) in results {
                    for (tag, outcome) in sub_results {
                        on_outcome(tag, admission_epoch, outcome);
                    }
                    pending.extend(leftovers);
                }
            }
            self.metrics.batch_duration_seconds.record(start.elapsed());
            return;
        }

        while transactions.peek().is_some() {
            let admission_epoch = *self.admission_epoch.read_recursive();
            let (tip, opened_at, state_provider, cached_state) =
                match self.acquire_provider_and_cache(admission_epoch) {
                    Ok(v) => v,
                    Err(err) => {
                        for (tag, _, transaction) in transactions {
                            on_outcome(
                                tag,
                                admission_epoch,
                                TransactionValidationOutcome::Error(
                                    *transaction.hash(),
                                    Box::new(err.clone()),
                                ),
                            );
                        }
                        break;
                    }
                };
            let evm_env = self.validation_evm_env();
            let mut lazy_evm: Option<TempoEvm<'_>> = None;
            let mut had_error = false;

            for (tag, origin, transaction) in transactions.by_ref() {
                let outcome = match self.try_validate_fast(
                    origin,
                    transaction,
                    &*state_provider,
                    &cached_state,
                    &evm_env,
                ) {
                    Ok(outcome) => outcome,
                    Err(transaction) => {
                        let evm = lazy_evm.get_or_insert_with(|| {
                            let db = StateCacheDb::new(
                                &cached_state,
                                StateProviderDatabase::new(
                                    (&state_provider as &dyn StateProvider)
                                        .into_evm_state_provider(),
                                ),
                            );
                            let mut evm = self.inner.evm_config().evm_with_env(db, evm_env.clone());
                            evm.ext_mut().skip_valid_after_check = true;
                            evm.ext_mut().skip_liquidity_check = true;
                            evm
                        });
                        self.validate_one_with_evm(origin, transaction, evm, &cached_state)
                    }
                };
                if matches!(outcome, TransactionValidationOutcome::Error(..)) {
                    had_error = true;
                }
                on_outcome(tag, admission_epoch, outcome);
                if *self.admission_epoch.read_recursive() != admission_epoch {
                    break;
                }
            }
            drop(lazy_evm);
            self.release_provider(admission_epoch, tip, opened_at, state_provider, had_error);
        }
        self.metrics.batch_duration_seconds.record(start.elapsed());
    }

    fn validation_evm_env(&self) -> TempoEvmEnv {
        let mut evm_env = self
            .cached_evm_env
            .read()
            .clone()
            .with_nonce_check_disabled();
        evm_env.version.features.remove(EvmFeatures::BASE_FEE_CHECK);
        evm_env
    }

    #[allow(clippy::type_complexity)]
    fn validate_subchunk<TTag>(
        &self,
        admission_epoch: u64,
        evm_env: &TempoEvmEnv,
        items: Vec<(TTag, TransactionOrigin, TempoPooledTransaction)>,
    ) -> (
        Vec<(TTag, TransactionValidationOutcome<TempoPooledTransaction>)>,
        Vec<(TTag, TransactionOrigin, TempoPooledTransaction)>,
    ) {
        let (tip, opened_at, state_provider, cached_state) =
            match self.acquire_provider_and_cache(admission_epoch) {
                Ok(v) => v,
                Err(err) => {
                    return (
                        items
                            .into_iter()
                            .map(|(tag, _, tx)| {
                                (
                                    tag,
                                    TransactionValidationOutcome::Error(
                                        *tx.hash(),
                                        Box::new(err.clone()),
                                    ),
                                )
                            })
                            .collect(),
                        Vec::new(),
                    );
                }
            };

        let mut out = Vec::with_capacity(items.len());
        let mut leftovers = Vec::new();
        let mut lazy_evm: Option<TempoEvm<'_>> = None;
        let mut had_error = false;
        let mut iter = items.into_iter();

        while let Some((tag, origin, transaction)) = iter.next() {
            if *self.admission_epoch.read_recursive() != admission_epoch {
                leftovers.push((tag, origin, transaction));
                leftovers.extend(iter);
                break;
            }
            let outcome = match self.try_validate_fast(
                origin,
                transaction,
                &*state_provider,
                &cached_state,
                evm_env,
            ) {
                Ok(outcome) => outcome,
                Err(transaction) => {
                    let evm = lazy_evm.get_or_insert_with(|| {
                        let db = StateCacheDb::new(
                            &cached_state,
                            StateProviderDatabase::new(
                                (&state_provider as &dyn StateProvider).into_evm_state_provider(),
                            ),
                        );
                        let mut evm = self.inner.evm_config().evm_with_env(db, evm_env.clone());
                        evm.ext_mut().skip_valid_after_check = true;
                        evm.ext_mut().skip_liquidity_check = true;
                        evm
                    });
                    self.validate_one_with_evm(origin, transaction, evm, &cached_state)
                }
            };
            if matches!(outcome, TransactionValidationOutcome::Error(..)) {
                had_error = true;
            }
            out.push((tag, outcome));
        }

        drop(lazy_evm);
        self.release_provider(admission_epoch, tip, opened_at, state_provider, had_error);
        (out, leftovers)
    }

    fn acquire_provider_and_cache(
        &self,
        admission_epoch: u64,
    ) -> ProviderResult<(B256, Instant, StateProviderBox, Arc<StateCache>)> {
        let tip = self.inner.client().chain_info()?.best_hash;
        {
            let mut pool = self.cached_providers.0.lock();
            if pool.0 == admission_epoch && pool.1 == tip {
                while let Some((opened_at, provider)) = pool.2.pop() {
                    if opened_at.elapsed() <= MAX_POOLED_PROVIDER_AGE {
                        drop(pool);
                        return Ok((tip, opened_at, provider, self.state_cache_for_tip(tip)));
                    }
                }
            }
        }
        let opened_at = Instant::now();
        let tip_provider = self.inner.client().state_by_block_hash(tip);
        match tip_provider {
            Ok(provider) => Ok((tip, opened_at, provider, self.state_cache_for_tip(tip))),
            Err(err) => {
                tracing::debug!(
                    target: "txpool",
                    %err,
                    %tip,
                    "no state provider for tip, validating against latest state"
                );
                Ok((
                    B256::ZERO,
                    opened_at,
                    self.inner.client().latest()?,
                    Arc::new(StateCache::default()),
                ))
            }
        }
    }

    fn release_provider(
        &self,
        admission_epoch: u64,
        tip: B256,
        opened_at: Instant,
        provider: StateProviderBox,
        had_error: bool,
    ) {
        if had_error || tip.is_zero() || opened_at.elapsed() > MAX_POOLED_PROVIDER_AGE {
            return;
        }
        if *self.admission_epoch.read_recursive() != admission_epoch {
            return;
        }
        let mut pool = self.cached_providers.0.lock();
        if pool.0 != admission_epoch || pool.1 != tip {
            pool.0 = admission_epoch;
            pool.1 = tip;
            pool.2.clear();
        }
        if pool.2.len() < MAX_POOLED_STATE_PROVIDERS {
            pool.2.push((opened_at, provider));
        }
    }

    /// Zero-EVM validation fast path for standard T14+ single-call Secp256k1 expiring-nonce
    /// AA transactions with an explicit TIP-20 fee token that is already verified as valid,
    /// unpaused, and using `ALLOW_ALL_POLICY_ID` for this tip.
    ///
    /// Returns `Err(transaction)` on any cache miss, non-standard shape, or potential rejection
    /// so the caller falls back to full EVM validation for exact error reporting and cache warming.
    #[allow(clippy::result_large_err)]
    fn try_validate_fast(
        &self,
        origin: TransactionOrigin,
        transaction: TempoPooledTransaction,
        state_provider: &dyn StateProvider,
        cached_state: &StateCache,
        evm_env: &TempoEvmEnv,
    ) -> Result<TransactionValidationOutcome<TempoPooledTransaction>, TempoPooledTransaction> {
        // Only run the zero-EVM fast path for the standard L1 TempoEvmConfig; custom EVM
        // configurations (such as zone overlays) stay on the full EVM validation path.
        let Some(tempo_evm_config) =
            (self.inner.evm_config() as &dyn std::any::Any).downcast_ref::<TempoEvmConfig>()
        else {
            return Err(transaction);
        };
        if !tempo_evm_config.supports_fast_pool_validation() {
            return Err(transaction);
        }
        let spec = self.active_hardfork();
        if !spec.is_t14()
            || !evm_env.version.features.contains(EvmFeatures::FEE_CHARGE)
            || !evm_env.version.features.contains(EvmFeatures::EIP3607)
            || !cached_state.is_expiring_nonce_ring_ready()
        {
            return Err(transaction);
        }

        if transaction.inner().is_system_tx()
            || transaction.max_fee_per_gas() < self.minimum_fee_cap
            || transaction.encoded_length() > self.inner.max_tx_input_bytes()
        {
            return Err(transaction);
        }

        let Some(aa_tx) = transaction.inner().as_aa() else {
            return Err(transaction);
        };
        let tx = aa_tx.tx();
        if tx.nonce_key != TEMPO_EXPIRING_NONCE_KEY
            || tx.fee_payer_signature.is_some()
            || tx.key_authorization.is_some()
            || !tx.tempo_authorization_list.is_empty()
            || !tx.access_list.is_empty()
            || !matches!(
                aa_tx.signature(),
                TempoSignature::Primitive(PrimitiveSignature::Secp256k1(_))
            )
            || tx.calls.len() != 1
        {
            return Err(transaction);
        }

        let call = &tx.calls[0];
        if !call.to.is_call() || !call.value.is_zero() || call.input.len() > MAX_CALL_INPUT_SIZE {
            return Err(transaction);
        }

        let Some(fee_token) = tx.fee_token else {
            return Err(transaction);
        };
        if !cached_state.is_fast_fee_token(&fee_token) {
            return Err(transaction);
        }

        if self.address_filter.check(&transaction).is_err()
            || self.ensure_pool_time_bounds(tx).is_err()
        {
            return Err(transaction);
        }

        let Some(valid_before) = tx.valid_before.map(|v| v.get()) else {
            return Err(transaction);
        };
        let block_ts = evm_env.block.timestamp.saturating_to::<u64>();
        if valid_before <= block_ts
            || valid_before > block_ts.saturating_add(spec.expiring_nonce_max_expiry_secs())
        {
            return Err(transaction);
        }

        if tx.chain_id != evm_env.version.chain_id
            || tx.max_priority_fee_per_gas > tx.max_fee_per_gas
            || U256::from(tx.gas_limit) > evm_env.block.gas_limit
            || validate_tx_gas_limit_cap(&evm_env.version, tx.gas_limit).is_err()
        {
            return Err(transaction);
        }

        // Exact intrinsic and floor gas for a single CALL Secp256k1 expiring-nonce AA tx.
        let params = &evm_env.version.gas_params;
        let non_zero = call.input.iter().filter(|&&b| b != 0).count() as u64;
        let tokens =
            (call.input.len() as u64 - non_zero).saturating_add(non_zero.saturating_mul(4));
        let intrinsic = params
            .get(GasId::TxBaseStipend)
            .saturating_add(tokens.saturating_mul(params.get(GasId::TxTokenCost)))
            .saturating_add(EXPIRING_NONCE_GAS);
        let floor = if evm_env.version.features.contains(EvmFeatures::EIP7623) {
            params
                .get(GasId::TxFloorCostBase)
                .saturating_add(tokens.saturating_mul(params.get(GasId::TxFloorCostPerToken)))
        } else {
            0
        };
        if validate_intrinsic_gas(tx.gas_limit, intrinsic, 0).is_err()
            || validate_floor_gas(tx.gas_limit, floor).is_err()
            || validate_execution_gas_limit_cap(&evm_env.version, tx.gas_limit, intrinsic, floor)
                .is_err()
        {
            return Err(transaction);
        }

        let sender = transaction.sender();
        let sender_account = match cached_state.get_account_or_load(&sender, state_provider) {
            Ok(account) => account,
            Err(_) => return Err(transaction),
        };
        if let Some(ref info) = sender_account
            && info.code_hash != KECCAK256_EMPTY
        {
            return Err(transaction);
        }

        let max_fee = transaction.fee_token_cost();
        let token = TIP20Token::from_address_unchecked(fee_token);
        let balance_slot = token.balances[sender].slot();
        let balance =
            match cached_state.get_storage_or_load(fee_token, balance_slot, state_provider) {
                Ok(b) => b,
                Err(_) => return Err(transaction),
            };
        if balance < max_fee {
            return Err(transaction);
        }

        // Verify sender is opted out of rewards (`reward_recipient == Address::ZERO`) so
        // `transfer_fee_pre_tx` does not touch `opted_in_supply`.
        let reward_slot = token.user_reward_info[sender].base_slot();
        match cached_state.get_storage_or_load(fee_token, reward_slot, state_provider) {
            Ok(v) if v.is_zero() => {}
            _ => return Err(transaction),
        }

        if !self.disable_fee_amm_check
            && self
                .amm_liquidity_cache
                .has_cached_liquidity(fee_token, max_fee)
                != Some(true)
        {
            return Err(transaction);
        }

        // Single uncached storage read for expiring nonce replay protection.
        let Some(seen_slot) = transaction.expiring_nonce_slot() else {
            return Err(transaction);
        };
        match state_provider.storage(NONCE_PRECOMPILE_ADDRESS, seen_slot.into()) {
            Ok(None) => {}
            Ok(Some(v)) if v.saturating_to::<u64>() <= block_ts => {}
            _ => return Err(transaction),
        }

        transaction.set_resolved_fee_token(ResolvedFeeToken::Selected(fee_token));
        let account_reader = FastAccountReader {
            sender,
            account: sender_account.map(Account::from),
            state_provider,
        };
        let inner_validation =
            self.inner
                .validate_one_with_state_provider(origin, transaction, &account_reader);
        match inner_validation {
            TransactionValidationOutcome::Valid {
                balance,
                state_nonce,
                bytecode_hash,
                transaction,
                propagate,
                authorities,
            } => {
                if let Err(err) = self.address_filter.check_recovered(
                    transaction.transaction(),
                    authorities.as_deref().unwrap_or_default(),
                ) {
                    return Ok(TransactionValidationOutcome::Invalid(
                        transaction.into_transaction(),
                        InvalidPoolTransactionError::other(err),
                    ));
                }
                transaction.transaction().fee_balance_slot();
                let _ = transaction.transaction().expiring_nonce_slot();
                let _ = transaction.transaction().nonce_key_slot();
                transaction.transaction().precalculate_keccak_slots();
                Ok(TransactionValidationOutcome::Valid {
                    balance,
                    state_nonce,
                    bytecode_hash,
                    transaction,
                    propagate,
                    authorities,
                })
            }
            outcome => Ok(outcome),
        }
    }

    #[cfg(test)]
    fn latest_state_provider_and_cache(
        &self,
    ) -> ProviderResult<(StateProviderBox, Arc<StateCache>)> {
        let tip = self.inner.client().chain_info()?.best_hash;
        let tip_provider = self.inner.client().state_by_block_hash(tip);
        self.provider_and_cache_for_tip(tip, tip_provider)
    }

    #[cfg(test)]
    fn provider_and_cache_for_tip(
        &self,
        tip: B256,
        tip_provider: ProviderResult<StateProviderBox>,
    ) -> ProviderResult<(StateProviderBox, Arc<StateCache>)> {
        match tip_provider {
            Ok(provider) => Ok((provider, self.state_cache_for_tip(tip))),
            Err(_) => Ok((
                self.inner.client().latest()?,
                Arc::new(StateCache::default()),
            )),
        }
    }

    /// Returns the shared cache if its tip matches `tip_hash`, otherwise a fresh cache.
    fn state_cache_for_tip(&self, tip_hash: B256) -> Arc<StateCache> {
        let (cached_tip_hash, cached_state) = self.cached_state.read().clone();
        if cached_tip_hash == tip_hash {
            cached_state
        } else {
            Arc::new(StateCache::default())
        }
    }

    /// Validates one transaction with the given throwaway EVM.
    ///
    /// Registered handlers validate the transaction; temporary writes are discarded.
    fn validate_one_with_evm(
        &self,
        origin: TransactionOrigin,
        transaction: TempoPooledTransaction,
        evm: &mut TempoEvm<'_>,
        cached_state: &StateCache,
    ) -> TransactionValidationOutcome<TempoPooledTransaction> {
        // Get the hardfork active at the current tip
        let spec = self.active_hardfork();

        // Reject system transactions, those are never allowed in the pool.
        if transaction.inner().is_system_tx() {
            return TransactionValidationOutcome::Invalid(
                transaction,
                InvalidPoolTransactionError::Consensus(InvalidTransactionError::TxTypeNotSupported),
            );
        }

        // Fees below the chain's configured floor can never become executable; fees below
        // the current dynamic base fee can wait for block selection.
        if transaction.max_fee_per_gas() < self.minimum_fee_cap {
            let error = HandlerError::FeeCapLessThanBaseFee {
                max_fee_per_gas: U256::from(transaction.max_fee_per_gas()),
                base_fee: U256::from(self.minimum_fee_cap),
            };
            return TransactionValidationOutcome::Invalid(
                transaction,
                InvalidPoolTransactionError::other(TempoPoolTransactionError::Evm(error)),
            );
        }

        // Early reject oversized transactions before doing any expensive validation.
        let tx_size = transaction.encoded_length();
        let max_size = self.inner.max_tx_input_bytes();
        if tx_size > max_size {
            return TransactionValidationOutcome::Invalid(
                transaction,
                InvalidPoolTransactionError::OversizedData {
                    size: tx_size,
                    limit: max_size,
                },
            );
        }

        // Validate AA transaction authorization list size (pool-only DoS limit).
        if let Err(err) = self.ensure_authorization_list_size(&transaction) {
            return TransactionValidationOutcome::Invalid(
                transaction,
                InvalidPoolTransactionError::other(err),
            );
        }

        // Validate AA transaction field limits (pool-only DoS limits: calls, access list, token limits).
        if let Err(err) = self.ensure_aa_field_limits(&transaction) {
            return TransactionValidationOutcome::Invalid(
                transaction,
                InvalidPoolTransactionError::other(err),
            );
        }

        if let Err(err) = self.address_filter.check(&transaction) {
            return TransactionValidationOutcome::Invalid(
                transaction,
                InvalidPoolTransactionError::other(err),
            );
        }

        // Pool-only time-bound checks: valid_before propagation buffer, valid_after max offset.
        if let Some(tx) = transaction.inner().as_aa()
            && let Err(err) = self.ensure_pool_time_bounds(tx.tx())
        {
            return TransactionValidationOutcome::Invalid(
                transaction,
                InvalidPoolTransactionError::other(err),
            );
        }

        // Run the unified EVM validation pipeline.
        // This covers: non-zero value, keychain version, intrinsic gas, fee payer/token
        // resolution & validation, nonce checks (protocol, 2D, expiring), keychain
        // authorization, and balance checks.
        //
        // Returns resolved fee token and key expiry for pool caching.
        let tx_env = transaction
            .cached_tx_env()
            .cloned()
            .unwrap_or_else(|| transaction.tx_env_slow());
        let tx = Recovered::new_unchecked(tx_env, *transaction.sender_ref());
        let inference_target = tx
            .fee_payer()
            .map(|fee_payer| fee_token_inference_target(&*tx, fee_payer, spec));
        let result = evm.validate_tx(&tx);
        transaction.cache_tx_env(tx.into_inner());
        let fee_token = evm.ext_mut().resolved_fee_token.take();
        let key_expiry = evm.ext_mut().key_expiry.take();
        match result {
            Ok(()) => {}
            Err(HandlerError::Fatal(err)) => {
                return TransactionValidationOutcome::Error(*transaction.hash(), Box::new(err));
            }
            Err(HandlerError::Database(err)) if err.is_fatal() => {
                return TransactionValidationOutcome::Error(*transaction.hash(), Box::new(err));
            }
            Err(err) => {
                let error = if let HandlerError::External(error) = &err
                    && let Some(TempoInvalidTransaction::CollectFeePreTx(
                        FeePaymentError::InsufficientFeeTokenBalance { fee, balance },
                    )) = error.downcast_ref::<TempoInvalidTransaction>()
                {
                    InvalidPoolTransactionError::Consensus(
                        InvalidTransactionError::InsufficientFunds((*balance, *fee).into()),
                    )
                } else {
                    InvalidPoolTransactionError::other(TempoPoolTransactionError::Evm(err))
                };
                return TransactionValidationOutcome::Invalid(transaction, error);
            }
        }
        let Some(fee_token) = fee_token else {
            return TransactionValidationOutcome::Error(
                *transaction.hash(),
                "successful Tempo handler did not resolve a fee token".into(),
            );
        };

        // Once this TIP-20 is created, execution pays with it instead of the cached fallback.
        // `validate_tx` already rejected an unrecoverable fee payer.
        if fee_token.is_fallback()
            && let Ok(Some(token)) = inference_target
            && token.is_tip20()
        {
            let created = match evm.overlay_db_mut().with_read_only_storage_ctx(
                spec,
                StorageActions::disabled(),
                || TIP20Factory::new().is_tip20(token),
            ) {
                Ok(created) => created,
                Err(err) => {
                    return TransactionValidationOutcome::Error(*transaction.hash(), Box::new(err));
                }
            };
            if !created {
                return TransactionValidationOutcome::Invalid(
                    transaction,
                    InvalidPoolTransactionError::other(TempoPoolTransactionError::UncreatedTip20 {
                        token,
                    }),
                );
            }
        }

        // Warm fast-path tip caches once EVM validation has confirmed expiring-nonce ring
        // capacity and fee-token validity.
        if spec.is_t1()
            && transaction
                .inner()
                .as_aa()
                .is_some_and(|aa| aa.tx().nonce_key == TEMPO_EXPIRING_NONCE_KEY)
        {
            cached_state.mark_expiring_nonce_ring_ready();
        }
        let fee_token_addr = fee_token.address();
        if spec.is_t14()
            && fee_token_addr.is_tip20()
            && !cached_state.has_fast_fee_token_entry(&fee_token_addr)
            && let Ok(eligible) = evm.overlay_db_mut().with_read_only_storage_ctx(
                spec,
                StorageActions::disabled(),
                || {
                    let token = TIP20Token::from_address_unchecked(fee_token_addr);
                    Ok::<_, tempo_precompiles::error::TempoPrecompileError>(
                        !token.paused()?
                            && token.transfer_policy_id()? == ALLOW_ALL_POLICY_ID
                            && token.currency()?.as_str() == tempo_precompiles::tip20::USD_CURRENCY,
                    )
                },
            )
        {
            cached_state.record_fast_fee_token(fee_token_addr, eligible);
        }

        // Cache the resolved fee token from EVM validation for pool maintenance.
        transaction.set_resolved_fee_token(fee_token);

        // Pool-only key-expiry checks: reject keychain txs whose key expires too soon
        // (within AA_VALID_BEFORE_MIN_SECS of tip timestamp) or at or before `valid_after`,
        // since such a transaction can never execute.
        if let Some(key_expiry) = key_expiry {
            let min_allowed = self
                .inner
                .fork_tracker()
                .tip_timestamp()
                .saturating_add(AA_VALID_BEFORE_MIN_SECS)
                .max(transaction.inner().valid_after().unwrap_or_default());
            if key_expiry <= min_allowed {
                return TransactionValidationOutcome::Invalid(
                    transaction,
                    InvalidPoolTransactionError::other(
                        TempoPoolTransactionError::AccessKeyExpired {
                            expiry: key_expiry,
                            min_allowed,
                        },
                    ),
                );
            }

            // Cache the key expiry for pool maintenance eviction.
            transaction.set_key_expiry(Some(key_expiry));
        }

        // Validate that transaction has enough liquidity against at least one of the recent
        // validator tokens, unless the node's fee mechanism does not use the FeeAMM.
        if !self.disable_fee_amm_check {
            let fee = transaction.fee_token_cost();
            match self.amm_liquidity_cache.has_enough_liquidity(
                fee_token.address(),
                fee,
                evm.overlay_db_mut(),
            ) {
                Ok(true) => {}
                Ok(false) => {
                    #[cfg(feature = "fuzz")]
                    antithesis_sdk::assert_reachable!(
                        "Pool rejects a transaction for insufficient fee AMM liquidity"
                    );
                    return TransactionValidationOutcome::Invalid(
                        transaction,
                        InvalidPoolTransactionError::other(TempoPoolTransactionError::Evm(
                            HandlerError::external(TempoInvalidTransaction::CollectFeePreTx(
                                FeePaymentError::InsufficientAmmLiquidity {
                                    user_token: Some(fee_token.address()),
                                    validator_token: None,
                                    fee,
                                },
                            )),
                        )),
                    );
                }
                Err(err) => {
                    return TransactionValidationOutcome::Error(*transaction.hash(), Box::new(err));
                }
            }
        }

        // Delegate to the inner ETH validator for remaining checks
        // (chain_id, EIP-3607 code check, protocol nonce, etc.) and to produce
        // the Valid outcome with state_nonce and balance for pool ordering.
        // The Tempo pipeline has already checked the commitment, marker and signature authority.
        // Exempt that sender from the inner validator's Ethereum-only EIP-3607 rule.
        let configurable_sender = if evm.config_spec_id().is_t14() {
            match evm.read_account_info(transaction.sender_ref()) {
                Ok(Some(info)) if info.code_hash == CONFIGURABLE_ACCOUNT_CODE_HASH => {
                    Some(*transaction.sender_ref())
                }
                Ok(_) => None,
                Err(error) => {
                    return TransactionValidationOutcome::Error(
                        *transaction.hash(),
                        Box::new(error),
                    );
                }
            }
        } else {
            None
        };
        let inner_validation = {
            let cached_state_provider =
                CachedAccountInfoReader::new(evm.overlay_db_mut(), configurable_sender);
            self.inner
                .validate_one_with_state_provider(origin, transaction, &cached_state_provider)
        };

        match inner_validation {
            TransactionValidationOutcome::Valid {
                balance,
                mut state_nonce,
                bytecode_hash,
                transaction,
                propagate,
                authorities,
            } => {
                let bytecode_hash = configurable_sender
                    .map(|_| CONFIGURABLE_ACCOUNT_CODE_HASH)
                    .or(bytecode_hash);
                let mut authorities = authorities;
                if let Some(aa_tx) = transaction.transaction().inner().as_aa() {
                    let mut recovered_aa_authorities = aa_tx
                        .tx()
                        .tempo_authorization_list
                        .iter()
                        // Execution skips these from T0 (`apply_authorization_list`).
                        .filter(|authorization| {
                            !(spec.is_t0() && authorization.signature().is_keychain())
                        })
                        .filter_map(|authorization| authorization.recover_authority().ok())
                        .collect::<Vec<_>>();

                    if !recovered_aa_authorities.is_empty() {
                        match authorities.as_mut() {
                            Some(existing_authorities) => {
                                existing_authorities.append(&mut recovered_aa_authorities)
                            }
                            None => authorities = Some(recovered_aa_authorities),
                        }
                    }
                }

                if let Err(err) = self.address_filter.check_recovered(
                    transaction.transaction(),
                    authorities.as_deref().unwrap_or_default(),
                ) {
                    return TransactionValidationOutcome::Invalid(
                        transaction.into_transaction(),
                        InvalidPoolTransactionError::other(err),
                    );
                }

                // Additional nonce validations for non-protocol nonce keys
                if let Some(nonce_key) = transaction.transaction().nonce_key()
                    && !nonce_key.is_zero()
                {
                    // ensure the nonce key isn't prefixed with the sub-block prefix
                    if has_sub_block_nonce_key_prefix(&nonce_key) {
                        return TransactionValidationOutcome::Invalid(
                            transaction.into_transaction(),
                            InvalidPoolTransactionError::other(
                                TempoPoolTransactionError::SubblockNonceKey,
                            ),
                        );
                    }

                    // Expiring nonces are only recognized once T1 is active at the tip.
                    if spec.is_t1() && nonce_key == TEMPO_EXPIRING_NONCE_KEY {
                        // Expiring nonce transactions are validated by the EVM
                    } else {
                        // This is a 2D nonce transaction - validate against 2D nonce
                        state_nonce = match evm.overlay_db_mut().with_read_only_storage_ctx(
                            spec,
                            StorageActions::disabled(),
                            || {
                                NonceManager::new().get_nonce(INonce::getNonceCall {
                                    account: transaction.transaction().sender(),
                                    nonceKey: nonce_key,
                                })
                            },
                        ) {
                            Ok(nonce) => nonce,
                            Err(err) => {
                                return TransactionValidationOutcome::Error(
                                    *transaction.hash(),
                                    Box::new(err),
                                );
                            }
                        };
                        let tx_nonce = transaction.nonce();
                        if tx_nonce < state_nonce {
                            return TransactionValidationOutcome::Invalid(
                                transaction.into_transaction(),
                                InvalidTransactionError::NonceNotConsistent {
                                    tx: tx_nonce,
                                    state: state_nonce,
                                }
                                .into(),
                            );
                        }
                    }
                }

                // Precompute the fee balance slot after validation has resolved the fee token.
                transaction.transaction().fee_balance_slot();

                // Precompute nonce storage slots for this transaction.
                let _ = transaction.transaction().expiring_nonce_slot();
                let _ = transaction.transaction().nonce_key_slot();

                // Warm the global keccak cache with storage slot hashes for this transaction.
                transaction.transaction().precalculate_keccak_slots();

                TransactionValidationOutcome::Valid {
                    balance,
                    state_nonce,
                    bytecode_hash,
                    transaction,
                    propagate,
                    authorities,
                }
            }
            outcome => outcome,
        }
    }
}

impl<Client, EvmConfig> TransactionValidator for TempoTransactionValidator<Client, EvmConfig>
where
    Client: ChainSpecProvider<ChainSpec: EthChainSpec<Header = TempoHeader> + TempoHardforks>
        + StateProviderFactory,
    EvmConfig: ConfigureTempoPoolEvm,
{
    type Transaction = TempoPooledTransaction;
    type Block = Block;

    async fn validate_transaction(
        &self,
        origin: TransactionOrigin,
        transaction: Self::Transaction,
    ) -> TransactionValidationOutcome<Self::Transaction> {
        let mut outcomes = Vec::with_capacity(1);
        self.validate_each(
            core::iter::once(((), origin, transaction)),
            |(), _, outcome| outcomes.push(outcome),
        );
        outcomes
            .pop()
            .expect("validate_each passes one outcome per transaction")
    }

    async fn validate_transactions(
        &self,
        transactions: impl IntoIterator<Item = (TransactionOrigin, Self::Transaction), IntoIter: Send>
        + Send,
    ) -> Vec<TransactionValidationOutcome<Self::Transaction>> {
        let mut outcomes = Vec::new();
        self.validate_each(
            transactions
                .into_iter()
                .map(|(origin, tx)| ((), origin, tx)),
            |(), _, outcome| outcomes.push(outcome),
        );
        outcomes
    }

    async fn validate_transactions_with_origin(
        &self,
        origin: TransactionOrigin,
        transactions: impl IntoIterator<Item = Self::Transaction> + Send,
    ) -> Vec<TransactionValidationOutcome<Self::Transaction>> {
        let mut outcomes = Vec::new();
        self.validate_each(
            transactions.into_iter().map(|tx| ((), origin, tx)),
            |(), _, outcome| outcomes.push(outcome),
        );
        outcomes
    }

    fn on_new_head_block(&self, new_tip_block: &SealedBlock<Self::Block>) {
        self.inner.on_new_head_block(new_tip_block);

        // Cache the EVM environment for the new tip block.
        let evm_env = self
            .inner
            .evm_config()
            .evm_env(new_tip_block.header())
            .expect("invalid block in on_new_head_block");
        self.active_hardfork
            .store(evm_env.spec.variant_index(), Ordering::Relaxed);
        *self.cached_evm_env.write() = evm_env;

        // State changed, drop all cached reads and anchor the new cache to this tip.
        *self.cached_state.write() = (new_tip_block.hash(), Arc::new(StateCache::default()));
        self.cached_providers.0.lock().2.clear();

        // Reth calls this before it updates its pool for the new tip, so the advance comes after
        // everything refreshed above and before that repair.
        *self.admission_epoch.write() += 1;
    }
}

/// Adapts an EVM2 database back into the account info reader interface
/// expected by the inner ETH transaction validator.
/// Minimal [`AccountReader`]/[`BytecodeReader`] for the fast validation path where the
/// sender account has already been loaded and confirmed to have empty bytecode.
type StateProviderPoolInner = (u64, B256, Vec<(Instant, StateProviderBox)>);
struct StateProviderPool(Mutex<StateProviderPoolInner>);

impl StateProviderPool {
    fn new(tip: B256) -> Self {
        Self(Mutex::new((0, tip, Vec::new())))
    }
}

impl std::fmt::Debug for StateProviderPool {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let guard = self.0.lock();
        f.debug_struct("StateProviderPool")
            .field("epoch", &guard.0)
            .field("tip", &guard.1)
            .field("pooled", &guard.2.len())
            .finish()
    }
}

struct FastAccountReader<'a> {
    sender: Address,
    account: Option<Account>,
    state_provider: &'a dyn StateProvider,
}

impl AccountReader for FastAccountReader<'_> {
    fn basic_account(&self, address: &Address) -> ProviderResult<Option<Account>> {
        if *address == self.sender {
            Ok(self.account.clone())
        } else {
            self.state_provider.basic_account(address)
        }
    }
}

impl BytecodeReader for FastAccountReader<'_> {
    fn bytecode_by_hash(&self, code_hash: &B256) -> ProviderResult<Option<Bytecode>> {
        self.state_provider.bytecode_by_hash(code_hash)
    }
}

struct CachedAccountInfoReader<DB> {
    db: RefCell<DB>,
    configurable_sender: Option<Address>,
}

impl<DB> CachedAccountInfoReader<DB> {
    const fn new(db: DB, configurable_sender: Option<Address>) -> Self {
        Self {
            db: RefCell::new(db),
            configurable_sender,
        }
    }
}

impl<DB> AccountReader for CachedAccountInfoReader<DB>
where
    DB: DynDatabase,
{
    fn basic_account(&self, address: &Address) -> ProviderResult<Option<Account>> {
        Ok(self
            .db
            .borrow_mut()
            .get_account(address)
            .map_err(ProviderError::other)?
            .map(|info| {
                let exempt = self.configurable_sender == Some(*address)
                    && info.code_hash == CONFIGURABLE_ACCOUNT_CODE_HASH;
                let mut account = Account::from(info);
                if exempt {
                    account.bytecode_hash = None;
                }
                account
            }))
    }
}

impl<DB> BytecodeReader for CachedAccountInfoReader<DB>
where
    DB: DynDatabase,
{
    fn bytecode_by_hash(&self, code_hash: &B256) -> ProviderResult<Option<Bytecode>> {
        Ok(Some(Bytecode(
            self.db
                .borrow_mut()
                .get_code_by_hash(code_hash)
                .map_err(ProviderError::other)?,
        )))
    }
}

/// EVM configuration with the types required by Tempo's transaction pool.
///
/// Implemented automatically for compatible configurations; pool setup and validation
/// remain in the transaction validator.
pub trait ConfigureTempoPoolEvm:
    ConfigureEvm<
        Primitives = TempoPrimitives,
        BlockExecutorFactory: for<'a> BlockExecutorFactory<
            EvmTypes = TempoEvmTypes,
            EvmEnv = TempoEvmEnv,
            Evm<'a> = TempoEvm<'a>,
        >,
    > + 'static
{
}

impl<T> ConfigureTempoPoolEvm for T where
    T: ConfigureEvm<
            Primitives = TempoPrimitives,
            BlockExecutorFactory: for<'a> BlockExecutorFactory<
                EvmTypes = TempoEvmTypes,
                EvmEnv = TempoEvmEnv,
                Evm<'a> = TempoEvm<'a>,
            >,
        > + 'static
{
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{test_utils::TxBuilder, transaction::TempoPoolTransactionError};
    use alloy_consensus::{Header, SignableTransaction, Transaction, TxLegacy};
    use alloy_eips::{
        eip2930::{AccessList, AccessListItem},
        eip7702::Authorization,
    };
    use alloy_primitives::{Address, B256, Bytes, TxKind, U256, address, uint};
    use alloy_signer::{Signature, SignerSync};
    use alloy_signer_local::PrivateKeySigner;
    use alloy_sol_types::SolCall;
    use evm2::{
        DatabaseError, TxResult,
        bytecode::Bytecode as EvmBytecode,
        evm::{AccountInfo, Database, Db, InMemoryDB, precompile::NoPrecompiles},
        registry::{HandlerResult, TxRegistry, TxRequest, handler},
    };
    use reth_chainspec::EthChainSpec;
    use reth_primitives_traits::{Account, Bytecode, SignedTransaction};
    use reth_provider::test_utils::{ExtendedAccount, MockEthProvider};
    use reth_storage_api::{AccountReader, BlockNumReader, BytecodeReader};
    use reth_transaction_pool::{
        PoolTransaction, blobstore::InMemoryBlobStore, validate::EthTransactionValidatorBuilder,
    };
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };
    use tempo_chainspec::{
        TempoChainSpec,
        spec::{MODERATO, TEMPO_T0_BASE_FEE, TEMPO_T1_TX_GAS_LIMIT_CAP},
    };
    use tempo_contracts::precompiles::{IStablecoinDEX, ITIP20, STABLECOIN_DEX_ADDRESS};
    use tempo_evm::{TempoBlockEnv, TempoEvmExt, TempoTxEnv, build_tempo_evm};
    use tempo_precompiles::{
        PATH_USD_ADDRESS,
        tip20::{TIP20Token, slots as tip20_slots},
    };
    use tempo_primitives::{
        Block, TempoHeader, TempoPrimitives, TempoTxEnvelope, TempoTxType,
        transaction::{
            KeyAuthorization, SignatureType, TempoSignedAuthorization, TempoTransaction,
            envelope::TEMPO_SYSTEM_TX_SIGNATURE,
            tempo_transaction::Call,
            tt_signature::{PrimitiveSignature, TempoSignature, WebAuthnSignature},
        },
    };
    use test_case::test_case;

    /// Arbitrary validity window (in seconds) used for expiring-nonce transactions in tests.
    const TEST_VALIDITY_WINDOW: u64 = 25;

    struct CountingDatabase {
        address: Address,
        code_hash: B256,
        account: AccountInfo,
        bytecode: EvmBytecode,
        account_reads: Arc<AtomicUsize>,
        bytecode_reads: Arc<AtomicUsize>,
    }

    impl Database for CountingDatabase {
        type Error = ProviderError;

        fn get_account(&mut self, address: &Address) -> Result<Option<AccountInfo>, Self::Error> {
            self.account_reads.fetch_add(1, Ordering::Relaxed);
            Ok((*address == self.address).then(|| self.account.clone()))
        }

        fn get_code_by_hash(&mut self, code_hash: &B256) -> Result<EvmBytecode, Self::Error> {
            self.bytecode_reads.fetch_add(1, Ordering::Relaxed);
            Ok(if *code_hash == self.code_hash {
                self.bytecode.clone()
            } else {
                Default::default()
            })
        }

        fn get_storage(&mut self, _address: &Address, _index: &U256) -> Result<U256, Self::Error> {
            Ok(U256::ZERO)
        }

        fn get_block_hash(&mut self, _number: &U256) -> Result<B256, Self::Error> {
            Ok(B256::ZERO)
        }
    }

    #[test]
    fn cached_account_info_reader_uses_native_cached_reads() {
        let address = Address::random();
        let code_hash = B256::random();
        let account = Account {
            nonce: 7,
            balance: U256::from(42),
            bytecode_hash: Some(code_hash),
            ..Default::default()
        };
        let bytecode = EvmBytecode::default();
        let account_reads = Arc::new(AtomicUsize::new(0));
        let bytecode_reads = Arc::new(AtomicUsize::new(0));
        let provider = CountingDatabase {
            address,
            code_hash,
            account: AccountInfo::new(
                account.balance,
                account.nonce,
                code_hash,
                Some(bytecode.clone()),
            ),
            bytecode: bytecode.clone(),
            account_reads: account_reads.clone(),
            bytecode_reads: bytecode_reads.clone(),
        };
        let cache = StateCache::default();
        let cached =
            CachedAccountInfoReader::new(Db::new(StateCacheDb::new(&cache, provider)), None);

        assert_eq!(
            cached.basic_account(&address).unwrap(),
            Some(account.clone())
        );
        assert_eq!(cached.basic_account(&address).unwrap(), Some(account));
        assert_eq!(account_reads.load(Ordering::Relaxed), 1);

        assert_eq!(
            cached.bytecode_by_hash(&code_hash).unwrap(),
            Some(Bytecode(bytecode.clone()))
        );
        assert_eq!(
            cached.bytecode_by_hash(&code_hash).unwrap(),
            Some(Bytecode(bytecode))
        );
        assert_eq!(bytecode_reads.load(Ordering::Relaxed), 1);
    }

    /// Helper to create a mock sealed block with the given timestamp.
    fn create_mock_block(timestamp: u64) -> SealedBlock<Block> {
        let header = TempoHeader {
            inner: Header {
                timestamp,
                gas_limit: TEMPO_T1_TX_GAS_LIMIT_CAP,
                excess_blob_gas: Some(0),
                base_fee_per_gas: Some(TEMPO_T0_BASE_FEE),
                ..Default::default()
            },
            ..Default::default()
        };
        let block = Block {
            header,
            body: Default::default(),
        };
        SealedBlock::seal_slow(block)
    }

    /// Helper function to create an AA transaction with the given `valid_after` and `valid_before`
    /// timestamps
    fn create_aa_transaction(
        valid_after: Option<u64>,
        valid_before: Option<u64>,
    ) -> TempoPooledTransaction {
        let mut builder = TxBuilder::aa(Address::random()).fee_token(Address::with_last_byte(2));
        if let Some(va) = valid_after {
            builder = builder.valid_after(va);
        }
        if let Some(vb) = valid_before {
            builder = builder.valid_before(vb);
        }
        builder.build()
    }

    /// Helper function to setup validator with the given transaction and tip timestamp.
    fn setup_validator(
        transaction: &TempoPooledTransaction,
        tip_timestamp: u64,
    ) -> TempoTransactionValidator<MockEthProvider<TempoPrimitives, TempoChainSpec>> {
        let provider = MockEthProvider::<TempoPrimitives>::new()
            .with_chain_spec(Arc::unwrap_or_clone(MODERATO.clone()));
        provider.add_account(
            transaction.sender(),
            ExtendedAccount::new(transaction.nonce(), alloy_primitives::U256::ZERO),
        );
        let block_with_gas = Block {
            header: TempoHeader {
                inner: Header {
                    gas_limit: TEMPO_T1_TX_GAS_LIMIT_CAP,
                    ..Default::default()
                },
                ..Default::default()
            },
            ..Default::default()
        };
        provider.add_block(B256::random(), block_with_gas);

        // Setup PATH_USD as a valid fee token with USD currency and always-allow transfer policy
        // USD_CURRENCY_SLOT_VALUE: "USD" left-padded with length marker (3 bytes * 2 = 6)
        let usd_currency_value =
            uint!(0x5553440000000000000000000000000000000000000000000000000000000006_U256);
        // transfer_policy_id is packed at byte offset 20 in slot 7, so we need to shift
        // policy_id=1 left by 160 bits (20 * 8) to position it correctly
        let transfer_policy_id_packed =
            uint!(0x0000000000000000000000010000000000000000000000000000000000000000_U256);
        // Compute the balance slot for the sender in the PATH_USD token
        let balance_slot = TIP20Token::from_address(PATH_USD_ADDRESS)
            .expect("PATH_USD_ADDRESS is a valid TIP20 token")
            .balances[transaction.sender()]
        .slot();
        // Give the sender enough balance to cover the transaction cost
        let fee_payer_balance = U256::from(1_000_000_000_000u64); // 1M USD in 6 decimals
        provider.add_account(
            PATH_USD_ADDRESS,
            ExtendedAccount::new(0, U256::ZERO).extend_storage([
                (tip20_slots::CURRENCY.into(), usd_currency_value),
                (
                    tip20_slots::TRANSFER_POLICY_ID.into(),
                    transfer_policy_id_packed,
                ),
                (balance_slot.into(), fee_payer_balance),
            ]),
        );

        let inner =
            EthTransactionValidatorBuilder::new(provider.clone(), TempoEvmConfig::moderato())
                .with_custom_tx_type(TempoTxType::AA as u8)
                .disable_balance_check()
                .build(InMemoryBlobStore::default());
        let amm_cache =
            AmmLiquidityCache::new(provider).expect("failed to setup AmmLiquidityCache");
        let validator = TempoTransactionValidator::new(
            inner,
            DEFAULT_AA_VALID_AFTER_MAX_SECS,
            DEFAULT_MAX_TEMPO_AUTHORIZATIONS,
            amm_cache,
        );

        // Set the tip timestamp by simulating a new head block
        let mock_block = create_mock_block(tip_timestamp);
        validator.on_new_head_block(&mock_block);

        validator
    }

    #[test]
    fn nonce_bound_check_only_exempts_expiring_nonces() {
        for nonce in [0, 1, u64::MAX - 1, u64::MAX] {
            let sender = Address::random();
            for tx in [
                TxBuilder::eip1559(sender).nonce(nonce).build_eip1559(),
                TxBuilder::aa(sender).nonce(nonce).build(),
                TxBuilder::aa(sender)
                    .nonce_key(U256::ONE)
                    .nonce(nonce)
                    .build(),
                TxBuilder::aa(sender)
                    .nonce_key(TEMPO_EXPIRING_NONCE_KEY)
                    .nonce(nonce)
                    .valid_before(TEST_VALIDITY_WINDOW)
                    .build(),
            ] {
                assert_eq!(
                    tx.nonce(),
                    nonce,
                    "test transaction must preserve its nonce"
                );
                let validator = setup_validator(&tx, 1);
                let result = validator
                    .inner
                    .validate_stateless(TransactionOrigin::External, &tx);
                if nonce == u64::MAX && !tx.is_expiring_nonce() {
                    assert!(
                        matches!(result, Err(InvalidPoolTransactionError::Eip2681)),
                        "expected EIP-2681 rejection for nonce key {:?}, got {result:?}",
                        tx.nonce_key(),
                    );
                } else {
                    assert!(result.is_ok(), "unexpected stateless rejection: {result:?}");
                }
            }
        }
    }

    #[test]
    fn state_cache_for_tip_reuses_only_matching_tip_cache() {
        let tx = TxBuilder::eip1559(Address::random()).build_eip1559();
        let validator = setup_validator(&tx, 1);
        let (shared_tip_hash, shared_cache) = validator.cached_state.read().clone();

        let matching_cache = validator.state_cache_for_tip(shared_tip_hash);
        assert!(Arc::ptr_eq(&matching_cache, &shared_cache));

        let mismatched_tip_hash = if shared_tip_hash == B256::repeat_byte(0x42) {
            B256::repeat_byte(0x43)
        } else {
            B256::repeat_byte(0x42)
        };
        let ephemeral_cache = validator.state_cache_for_tip(mismatched_tip_hash);
        assert!(!Arc::ptr_eq(&ephemeral_cache, &shared_cache));
    }

    #[tokio::test]
    async fn address_filter_checks_later_tempo_calls_during_admission() {
        let checked_address = Address::with_last_byte(0x42);
        let transaction = TxBuilder::aa(Address::random())
            .calls(vec![
                Call::new(Address::with_last_byte(0x41), Bytes::new()),
                Call::new(checked_address, Bytes::new()),
            ])
            .build();
        let validator = setup_validator(&transaction, 1)
            .with_address_filter(AddressFilter::new([checked_address]));

        let outcome = validator
            .validate_transaction(TransactionOrigin::External, transaction)
            .await;

        match outcome {
            TransactionValidationOutcome::Invalid(_, ref err) => {
                assert!(matches!(
                    err.downcast_other_ref::<TempoPoolTransactionError>(),
                    Some(TempoPoolTransactionError::AddressCheck { address })
                        if *address == checked_address
                ));
            }
            _ => panic!("Expected Invalid outcome with address check error, got: {outcome:?}"),
        }
    }

    #[tokio::test]
    async fn address_filter_checks_recovered_authorization_authority() {
        let current_time = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();

        let authority_signer = PrivateKeySigner::random();
        let authority = authority_signer.address();
        let authorization = Authorization {
            chain_id: U256::ONE,
            nonce: 0,
            address: Address::random(),
        };
        let signature = authority_signer
            .sign_hash_sync(&authorization.signature_hash())
            .expect("authorization signing should succeed");
        let transaction = TxBuilder::aa(Address::random())
            .fee_token(PATH_USD_ADDRESS)
            .authorization_list(vec![TempoSignedAuthorization::new_unchecked(
                authorization,
                signature.into(),
            )])
            .build();
        let validator = setup_validator(&transaction, current_time)
            .with_address_filter(AddressFilter::new([authority]));

        let outcome = validator
            .validate_transaction(TransactionOrigin::External, transaction)
            .await;

        match outcome {
            TransactionValidationOutcome::Invalid(_, ref err) => {
                assert!(matches!(
                    err.downcast_other_ref::<TempoPoolTransactionError>(),
                    Some(TempoPoolTransactionError::AddressCheck { address })
                        if *address == authority
                ));
            }
            _ => panic!("Expected Invalid outcome with address check error, got: {outcome:?}"),
        }
    }

    #[test]
    fn latest_state_provider_uses_shared_cache_for_current_tip() {
        let tx = TxBuilder::eip1559(Address::random()).build_eip1559();
        let validator = setup_validator(&tx, 1);
        let latest_hash = validator.client().chain_info().unwrap().best_hash;
        let shared_cache = Arc::new(StateCache::default());
        *validator.cached_state.write() = (latest_hash, shared_cache.clone());

        let (_, validation_cache) = validator.latest_state_provider_and_cache().unwrap();

        assert!(Arc::ptr_eq(&validation_cache, &shared_cache));
    }

    #[test]
    fn latest_state_provider_uses_ephemeral_cache_when_tip_hash_mismatches_latest() {
        let tx = TxBuilder::eip1559(Address::random()).build_eip1559();
        let validator = setup_validator(&tx, 1);
        let latest_hash = validator.client().chain_info().unwrap().best_hash;
        let mismatched_tip_hash = if latest_hash == B256::repeat_byte(0x42) {
            B256::repeat_byte(0x43)
        } else {
            B256::repeat_byte(0x42)
        };
        let shared_cache = Arc::new(StateCache::default());
        *validator.cached_state.write() = (mismatched_tip_hash, shared_cache.clone());

        let (_, validation_cache) = validator.latest_state_provider_and_cache().unwrap();

        assert!(!Arc::ptr_eq(&validation_cache, &shared_cache));
    }

    /// A head update between provider and cache lookup must keep old state out of the new cache.
    #[test]
    fn provider_for_old_tip_never_uses_cache_retagged_to_new_tip() {
        let tx = TxBuilder::eip1559(Address::random()).build_eip1559();
        let validator = setup_validator(&tx, 1);
        let tip_x = validator.client().chain_info().unwrap().best_hash;
        let tip_y = B256::repeat_byte(0x59);
        assert_ne!(tip_x, tip_y);

        let provider_x = validator.client().state_by_block_hash(tip_x);

        let cache_y = Arc::new(StateCache::default());
        *validator.cached_state.write() = (tip_y, cache_y.clone());

        let (_, validation_cache) = validator
            .provider_and_cache_for_tip(tip_x, provider_x)
            .unwrap();

        assert!(!Arc::ptr_eq(&validation_cache, &cache_y));
        assert!(Arc::ptr_eq(&validator.cached_state.read().1, &cache_y));
    }

    #[test]
    fn missing_tip_provider_falls_back_to_latest_with_ephemeral_cache() {
        let tx = TxBuilder::eip1559(Address::random()).build_eip1559();
        let validator = setup_validator(&tx, 1);
        let tip = validator.client().chain_info().unwrap().best_hash;
        let shared_cache = Arc::new(StateCache::default());
        *validator.cached_state.write() = (tip, shared_cache.clone());

        // Fallback state must not use the shared cache, even when its tag matches `tip`.
        let (provider, validation_cache) = validator
            .provider_and_cache_for_tip(tip, Err(ProviderError::StateForHashNotFound(tip)))
            .unwrap();

        assert!(!Arc::ptr_eq(&validation_cache, &shared_cache));
        provider.basic_account(&Address::ZERO).unwrap();
    }

    #[tokio::test]
    async fn test_aa_authorization_list_authorities_tracked() {
        let current_time = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();

        let authority_signer = PrivateKeySigner::random();
        let expected_authority = authority_signer.address();
        let authorization = Authorization {
            chain_id: U256::ONE,
            nonce: 0,
            address: Address::random(),
        };
        let signature = authority_signer
            .sign_hash_sync(&authorization.signature_hash())
            .expect("authorization signing should succeed");
        let tempo_authorization =
            TempoSignedAuthorization::new_unchecked(authorization, signature.into());

        let transaction = TxBuilder::aa(Address::random())
            .fee_token(PATH_USD_ADDRESS)
            .authorization_list(vec![tempo_authorization])
            .build();
        let validator = setup_validator(&transaction, current_time);

        let outcome = validator
            .validate_transaction(TransactionOrigin::External, transaction)
            .await;

        match outcome {
            TransactionValidationOutcome::Valid { authorities, .. } => {
                let authorities = authorities.expect(
                    "AA transactions with tempo_authorization_list should return authorities",
                );
                assert!(
                    authorities.contains(&expected_authority),
                    "AA authority recovered from tempo_authorization_list must be tracked"
                );
            }
            other => panic!("Expected Valid outcome with recovered authorities, got: {other:?}"),
        }
    }

    #[tokio::test]
    async fn test_some_balance() {
        let transaction = TxBuilder::eip1559(Address::random())
            .value(U256::ONE)
            .build_eip1559();
        let validator = setup_validator(&transaction, 0);

        let outcome = validator
            .validate_transaction(TransactionOrigin::External, transaction.clone())
            .await;

        match outcome {
            TransactionValidationOutcome::Invalid(_, ref err) => {
                assert!(matches!(
                    err.downcast_other_ref::<TempoPoolTransactionError>(),
                    Some(TempoPoolTransactionError::Evm(error))
                        if matches!(
                            error.external_ref::<TempoInvalidTransaction>(),
                            Some(TempoInvalidTransaction::ValueTransferNotAllowed)
                        )
                ));
            }
            _ => panic!("Expected Invalid outcome with Evm error, got: {outcome:?}"),
        }
    }

    #[tokio::test]
    async fn test_system_tx_rejected_as_invalid() {
        let tx = TxLegacy {
            chain_id: Some(MODERATO.chain_id()),
            nonce: 0,
            gas_price: 0,
            gas_limit: 0,
            to: TxKind::Call(Address::ZERO),
            value: U256::ZERO,
            input: Default::default(),
        };
        let envelope = TempoTxEnvelope::Legacy(tx.into_signed(TEMPO_SYSTEM_TX_SIGNATURE));
        let transaction = TempoPooledTransaction::new(
            reth_primitives_traits::Recovered::new_unchecked(envelope, Address::ZERO),
        );
        let validator = setup_validator(&transaction, 0);

        let outcome = validator
            .validate_transaction(TransactionOrigin::External, transaction)
            .await;

        match outcome {
            TransactionValidationOutcome::Invalid(_, err) => {
                assert!(matches!(
                    err,
                    InvalidPoolTransactionError::Consensus(
                        InvalidTransactionError::TxTypeNotSupported
                    )
                ));
            }
            _ => panic!("Expected Invalid outcome with TxTypeNotSupported error, got: {outcome:?}"),
        }
    }

    #[tokio::test]
    async fn test_invalid_fee_payer_signature_rejected() {
        let tx = TempoTransaction {
            chain_id: MODERATO.chain_id(),
            max_priority_fee_per_gas: 1_000_000_000,
            max_fee_per_gas: 20_000_000_000,
            gas_limit: 1_000_000,
            calls: vec![Call::new(Address::random(), Bytes::new())],
            nonce_key: U256::ZERO,
            nonce: 0,
            fee_token: Some(PATH_USD_ADDRESS),
            fee_payer_signature: Some(Signature::new(U256::ZERO, U256::ZERO, false)),
            ..Default::default()
        };

        let signed = tx.into_signed(Signature::test_signature().into());
        let transaction = TempoPooledTransaction::new(
            TempoTxEnvelope::from(signed).try_into_recovered().unwrap(),
        );
        let validator = setup_validator(&transaction, 0);

        let outcome = validator
            .validate_transaction(TransactionOrigin::External, transaction)
            .await;

        match outcome {
            TransactionValidationOutcome::Invalid(_, ref err) => {
                assert!(matches!(
                    err.downcast_other_ref::<TempoPoolTransactionError>(),
                    Some(TempoPoolTransactionError::Evm(error))
                        if matches!(
                            error.external_ref::<TempoInvalidTransaction>(),
                            Some(TempoInvalidTransaction::InvalidFeePayerSignature)
                        )
                ));
            }
            _ => panic!("Expected Invalid outcome with Evm error, got: {outcome:?}"),
        }
    }

    #[tokio::test]
    async fn test_self_sponsored_fee_payer_rejected() {
        let signer = PrivateKeySigner::random();
        let sender = signer.address();

        let mut tx = TempoTransaction {
            chain_id: MODERATO.chain_id(),
            max_priority_fee_per_gas: 1_000_000_000,
            max_fee_per_gas: 20_000_000_000,
            gas_limit: 1_000_000,
            calls: vec![Call::new(Address::random(), Bytes::new())],
            nonce_key: U256::ZERO,
            nonce: 0,
            fee_token: Some(PATH_USD_ADDRESS),
            fee_payer_signature: Some(Signature::new(U256::ZERO, U256::ZERO, false)),
            ..Default::default()
        };

        let fee_payer_hash = tx.fee_payer_signature_hash(sender);
        tx.fee_payer_signature = Some(
            signer
                .sign_hash_sync(&fee_payer_hash)
                .expect("fee payer signing should succeed"),
        );

        let signed = tx.into_signed(Signature::test_signature().into());

        let envelope: TempoTxEnvelope = signed.into();
        let transaction = TempoPooledTransaction::new(
            reth_primitives_traits::Recovered::new_unchecked(envelope, sender),
        );
        let validator = setup_validator(&transaction, u64::MAX);

        let outcome = validator
            .validate_transaction(TransactionOrigin::External, transaction)
            .await;

        match outcome {
            TransactionValidationOutcome::Invalid(_, ref err) => {
                assert!(matches!(
                    err.downcast_other_ref::<TempoPoolTransactionError>(),
                    Some(TempoPoolTransactionError::Evm(error))
                        if matches!(
                            error.external_ref::<TempoInvalidTransaction>(),
                            Some(TempoInvalidTransaction::SelfSponsoredFeePayer)
                        )
                ));
            }
            _ => panic!("Expected Invalid outcome with Evm error, got: {outcome:?}"),
        }
    }

    #[tokio::test]
    async fn test_aa_valid_before_check() {
        // NOTE: `setup_validator` will turn `tip_timestamp` into `current_time`
        let current_time = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();

        // Test case 1: No `valid_before`
        let tx_no_valid_before = create_aa_transaction(None, None);
        let validator = setup_validator(&tx_no_valid_before, current_time);
        let outcome = validator
            .validate_transaction(TransactionOrigin::External, tx_no_valid_before)
            .await;

        if let TransactionValidationOutcome::Invalid(_, ref err) = outcome {
            assert!(!matches!(
                err.downcast_other_ref::<TempoPoolTransactionError>(),
                Some(TempoPoolTransactionError::InvalidValidBefore(_))
            ));
        }

        // Test case 2: `valid_before` too small (at boundary)
        let tx_too_close =
            create_aa_transaction(None, Some(current_time + AA_VALID_BEFORE_MIN_SECS));
        let validator = setup_validator(&tx_too_close, current_time);
        let outcome = validator
            .validate_transaction(TransactionOrigin::External, tx_too_close)
            .await;

        match outcome {
            TransactionValidationOutcome::Invalid(_, ref err) => {
                let Some(TempoPoolTransactionError::InvalidValidBefore(err)) =
                    err.downcast_other_ref::<TempoPoolTransactionError>()
                else {
                    panic!("Expected InvalidValidBefore error, got: {err:?}");
                };
                assert_eq!(err.valid_before, current_time + AA_VALID_BEFORE_MIN_SECS);
                assert_eq!(err.min_allowed, current_time + AA_VALID_BEFORE_MIN_SECS);
            }
            _ => panic!("Expected Invalid outcome with InvalidValidBefore error, got: {outcome:?}"),
        }

        // Test case 3: `valid_before` sufficiently in the future
        let tx_valid =
            create_aa_transaction(None, Some(current_time + AA_VALID_BEFORE_MIN_SECS + 1));
        let validator = setup_validator(&tx_valid, current_time);
        let outcome = validator
            .validate_transaction(TransactionOrigin::External, tx_valid)
            .await;

        if let TransactionValidationOutcome::Invalid(_, ref err) = outcome {
            assert!(!matches!(
                err.downcast_other_ref::<TempoPoolTransactionError>(),
                Some(TempoPoolTransactionError::InvalidValidBefore(_))
            ));
        }
    }

    #[tokio::test]
    async fn test_aa_valid_after_check() {
        // NOTE: `setup_validator` will turn `tip_timestamp` into `current_time`
        let current_time = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();

        // Test case 1: No `valid_after`
        let tx_no_valid_after = create_aa_transaction(None, None);
        let validator = setup_validator(&tx_no_valid_after, current_time);
        let outcome = validator
            .validate_transaction(TransactionOrigin::External, tx_no_valid_after)
            .await;

        if let TransactionValidationOutcome::Invalid(_, ref err) = outcome {
            assert!(!matches!(
                err.downcast_other_ref::<TempoPoolTransactionError>(),
                Some(TempoPoolTransactionError::InvalidValidAfter(_))
            ));
        }

        // Test case 2: `valid_after` within limit (60 seconds)
        let tx_within_limit = create_aa_transaction(Some(current_time + 60), None);
        let validator = setup_validator(&tx_within_limit, current_time);
        let outcome = validator
            .validate_transaction(TransactionOrigin::External, tx_within_limit)
            .await;

        if let TransactionValidationOutcome::Invalid(_, ref err) = outcome {
            assert!(!matches!(
                err.downcast_other_ref::<TempoPoolTransactionError>(),
                Some(TempoPoolTransactionError::InvalidValidAfter(_))
            ));
        }

        // Test case 3: `valid_after` beyond limit (5 minutes, exceeds 120s max)
        let tx_too_far = create_aa_transaction(Some(current_time + 300), None);
        let validator = setup_validator(&tx_too_far, current_time);
        let outcome = validator
            .validate_transaction(TransactionOrigin::External, tx_too_far)
            .await;

        match outcome {
            TransactionValidationOutcome::Invalid(_, ref err) => {
                let Some(TempoPoolTransactionError::InvalidValidAfter(err)) =
                    err.downcast_other_ref::<TempoPoolTransactionError>()
                else {
                    panic!("Expected InvalidValidAfter error, got: {err:?}");
                };
                assert_eq!(err.valid_after, current_time + 300);
                assert!(err.max_allowed < err.valid_after);
            }
            _ => panic!("Expected Invalid outcome with InvalidValidAfter error, got: {outcome:?}"),
        }
    }

    /// Test AA intrinsic gas validation rejects insufficient gas and accepts sufficient gas.
    /// This is the fix for the audit finding about mempool DoS via gas calculation mismatch.
    #[tokio::test]
    async fn test_aa_intrinsic_gas_validation() {
        let current_time = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();

        // Helper to create AA tx with given gas limit
        let create_aa_tx = |gas_limit: u64| {
            let calls: Vec<Call> = (0..10)
                .map(|i| Call::new(Address::repeat_byte(i as u8), vec![0x00; 100]))
                .collect();

            let tx = TempoTransaction {
                chain_id: MODERATO.chain_id(),
                max_priority_fee_per_gas: 1_000_000_000,
                max_fee_per_gas: 20_000_000_000, // 20 gwei, above T1's minimum
                gas_limit,
                calls,
                nonce_key: U256::ZERO,
                nonce: 0,
                fee_token: Some(Address::with_last_byte(2)),
                ..Default::default()
            };

            let signed = tx.into_signed(Signature::test_signature().into());
            TempoPooledTransaction::new(TempoTxEnvelope::from(signed).try_into_recovered().unwrap())
        };

        // Intrinsic gas for 10 calls: 21k base + 10*2600 cold access + 10*100*4 calldata = ~51k
        // Test 1: 30k gas should be rejected
        let tx_low_gas = create_aa_tx(30_000);
        let validator = setup_validator(&tx_low_gas, current_time);
        let outcome = validator
            .validate_transaction(TransactionOrigin::External, tx_low_gas)
            .await;

        match outcome {
            TransactionValidationOutcome::Invalid(_, ref err) => {
                assert!(matches!(
                    err.downcast_other_ref::<TempoPoolTransactionError>(),
                    Some(TempoPoolTransactionError::Evm(
                        HandlerError::IntrinsicGasTooLow { .. }
                    ))
                ));
            }
            _ => panic!(
                "Expected Invalid outcome with InsufficientGasForAAIntrinsicCost, got: {outcome:?}"
            ),
        }

        // Test 2: 1M gas should pass intrinsic gas check
        let tx_high_gas = create_aa_tx(1_000_000);
        let validator = setup_validator(&tx_high_gas, current_time);
        let outcome = validator
            .validate_transaction(TransactionOrigin::External, tx_high_gas)
            .await;

        if let TransactionValidationOutcome::Invalid(_, ref err) = outcome {
            assert!(!matches!(
                err.downcast_other_ref::<TempoPoolTransactionError>(),
                Some(TempoPoolTransactionError::Evm(
                    HandlerError::IntrinsicGasTooLow { .. }
                ))
            ));
        }
    }

    /// Test that CREATE transactions with 2D nonce (nonce_key != 0) require additional gas
    /// when the sender's account nonce is 0 (account creation cost).
    ///
    /// The new logic adds 250k gas requirement when:
    /// - Transaction has 2D nonce (nonce_key != 0)
    /// - Transaction is CREATE
    /// - Account nonce is 0
    #[tokio::test]
    async fn test_aa_create_tx_with_2d_nonce_intrinsic_gas() {
        use tempo_primitives::transaction::{TempoTransaction, tempo_transaction::Call as TxCall};

        let current_time = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();

        // Helper to create AA transaction
        let create_aa_tx = |gas_limit: u64, nonce_key: U256, is_create: bool| {
            let calls: Vec<TxCall> = if is_create {
                vec![TxCall::new(
                    TxKind::Create,
                    vec![0x60, 0x00, 0x60, 0x00, 0xF3],
                )]
            } else {
                (0..10)
                    .map(|i| TxCall::new(Address::repeat_byte(i as u8), vec![0x00; 100]))
                    .collect()
            };

            let valid_before = if nonce_key == TEMPO_EXPIRING_NONCE_KEY {
                Some(core::num::NonZeroU64::new(current_time + TEST_VALIDITY_WINDOW).unwrap())
            } else {
                None
            };

            let tx = TempoTransaction {
                chain_id: MODERATO.chain_id(),
                max_priority_fee_per_gas: 1_000_000_000,
                max_fee_per_gas: 20_000_000_000,
                gas_limit,
                calls,
                nonce_key,
                nonce: 0,
                valid_before,
                fee_token: Some(Address::with_last_byte(2)),
                ..Default::default()
            };

            let signed = tx.into_signed(Signature::test_signature().into());
            TempoPooledTransaction::new(TempoTxEnvelope::from(signed).try_into_recovered().unwrap())
        };

        // Test 1: Verify 1D nonce (nonce_key=0) with low gas fails intrinsic gas check
        let tx_1d_low_gas = create_aa_tx(30_000, U256::ZERO, false);
        let validator1 = setup_validator(&tx_1d_low_gas, current_time);
        let outcome1 = validator1
            .validate_transaction(TransactionOrigin::External, tx_1d_low_gas)
            .await;

        match outcome1 {
            TransactionValidationOutcome::Invalid(_, ref err) => {
                assert!(
                    matches!(
                        err.downcast_other_ref::<TempoPoolTransactionError>(),
                        Some(TempoPoolTransactionError::Evm(
                            HandlerError::IntrinsicGasTooLow { .. }
                        ))
                    ),
                    "1D nonce with low gas should fail InsufficientGasForAAIntrinsicCost, got: {err:?}"
                );
            }
            _ => panic!("Expected Invalid outcome, got: {outcome1:?}"),
        }

        // Test 2: Verify 2D nonce (nonce_key != 0) with same low gas also fails intrinsic gas check
        // This confirms that 2D nonce adds additional gas requirements (for nonce == 0 case)
        let tx_2d_low_gas = create_aa_tx(30_000, TEMPO_EXPIRING_NONCE_KEY, false);
        let validator2 = setup_validator(&tx_2d_low_gas, current_time);
        let outcome2 = validator2
            .validate_transaction(TransactionOrigin::External, tx_2d_low_gas)
            .await;

        match outcome2 {
            TransactionValidationOutcome::Invalid(_, ref err) => {
                assert!(
                    matches!(
                        err.downcast_other_ref::<TempoPoolTransactionError>(),
                        Some(TempoPoolTransactionError::Evm(
                            HandlerError::IntrinsicGasTooLow { .. }
                        ))
                    ),
                    "2D nonce with low gas should fail InsufficientGasForAAIntrinsicCost, got: {err:?}"
                );
            }
            _ => panic!("Expected Invalid outcome, got: {outcome2:?}"),
        }

        // Test 3: 1D nonce with sufficient gas should NOT fail intrinsic gas check
        let tx_1d_high_gas = create_aa_tx(1_000_000, U256::ZERO, false);
        let validator3 = setup_validator(&tx_1d_high_gas, current_time);
        let outcome3 = validator3
            .validate_transaction(TransactionOrigin::External, tx_1d_high_gas)
            .await;

        // May fail for other reasons (fee token, etc.) but should NOT fail intrinsic gas
        if let TransactionValidationOutcome::Invalid(_, ref err) = outcome3 {
            assert!(
                !matches!(
                    err.downcast_other_ref::<TempoPoolTransactionError>(),
                    Some(TempoPoolTransactionError::Evm(
                        HandlerError::IntrinsicGasTooLow { .. }
                    ))
                ),
                "1D nonce with high gas should NOT fail InsufficientGasForAAIntrinsicCost, got: {err:?}"
            );
        }

        // Test 4: 2D nonce with sufficient gas should NOT fail intrinsic gas check
        let tx_2d_high_gas = create_aa_tx(1_000_000, TEMPO_EXPIRING_NONCE_KEY, false);
        let validator4 = setup_validator(&tx_2d_high_gas, current_time);
        let outcome4 = validator4
            .validate_transaction(TransactionOrigin::External, tx_2d_high_gas)
            .await;

        // May fail for other reasons (fee token, etc.) but should NOT fail intrinsic gas
        if let TransactionValidationOutcome::Invalid(_, ref err) = outcome4 {
            assert!(
                !matches!(
                    err.downcast_other_ref::<TempoPoolTransactionError>(),
                    Some(TempoPoolTransactionError::Evm(
                        HandlerError::IntrinsicGasTooLow { .. }
                    ))
                ),
                "2D nonce with high gas should NOT fail InsufficientGasForAAIntrinsicCost, got: {err:?}"
            );
        }
    }

    #[tokio::test]
    async fn test_expiring_nonce_intrinsic_gas_uses_lower_cost() {
        let current_time = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();

        // Helper to create expiring nonce AA tx with given gas limit
        let create_expiring_nonce_tx = |gas_limit: u64| {
            let tx = TempoTransaction {
                chain_id: 1,
                max_priority_fee_per_gas: 1_000_000_000,
                max_fee_per_gas: 20_000_000_000,
                gas_limit,
                calls: vec![Call::new(
                    Address::repeat_byte(1u8),
                    vec![0xd0, 0x9d, 0xe0, 0x8a], // increment()
                )],
                nonce_key: TEMPO_EXPIRING_NONCE_KEY, // Expiring nonce
                nonce: 0,
                valid_before: Some(core::num::NonZeroU64::new(current_time + 25).unwrap()), // Valid for 25 seconds
                fee_token: Some(Address::with_last_byte(2)),
                ..Default::default()
            };

            let signed = tx.into_signed(Signature::test_signature().into());
            TempoPooledTransaction::new(TempoTxEnvelope::from(signed).try_into_recovered().unwrap())
        };

        // Expiring nonce tx should only need ~35k gas (base + EXPIRING_NONCE_GAS of 13k)
        // NOT 250k+ which would be required for new account creation
        // Test: 50k gas should pass for expiring nonce (would fail if 250k was required)
        let tx = create_expiring_nonce_tx(50_000);
        let validator = setup_validator(&tx, current_time);
        let outcome = validator
            .validate_transaction(TransactionOrigin::External, tx)
            .await;

        // Should NOT fail with InsufficientGasForAAIntrinsicCost or IntrinsicGasTooLow
        if let TransactionValidationOutcome::Invalid(_, ref err) = outcome {
            let is_intrinsic_gas_error = matches!(
                err.downcast_other_ref::<TempoPoolTransactionError>(),
                Some(TempoPoolTransactionError::Evm(
                    HandlerError::IntrinsicGasTooLow { .. }
                ))
            ) || matches!(
                err.downcast_other_ref::<InvalidPoolTransactionError>(),
                Some(InvalidPoolTransactionError::IntrinsicGasTooLow)
            );
            assert!(
                !is_intrinsic_gas_error,
                "Expiring nonce tx with 50k gas should NOT fail intrinsic gas check, got: {err:?}"
            );
        }
    }

    /// Test that existing 2D nonce keys (nonce_key != 0 && nonce > 0) charge
    /// EXISTING_NONCE_KEY_GAS (5,000) during pool admission, matching handler.rs.
    ///
    /// Without this charge, transactions with a gas_limit 5,000 too low could
    /// pass pool validation but fail at execution time.
    #[tokio::test]
    async fn test_existing_2d_nonce_key_intrinsic_gas() {
        let current_time = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();

        // Helper to create AA tx with a specific nonce_key and nonce
        let create_aa_tx = |gas_limit: u64, nonce_key: U256, nonce: u64| {
            let tx = TempoTransaction {
                chain_id: MODERATO.chain_id(),
                max_priority_fee_per_gas: 1_000_000_000,
                max_fee_per_gas: 20_000_000_000,
                gas_limit,
                calls: vec![Call::new(
                    Address::repeat_byte(1u8),
                    vec![0xd0, 0x9d, 0xe0, 0x8a], // increment()
                )],
                nonce_key,
                nonce,
                fee_token: Some(Address::with_last_byte(2)),
                ..Default::default()
            };

            let signed = tx.into_signed(Signature::test_signature().into());
            TempoPooledTransaction::new(TempoTxEnvelope::from(signed).try_into_recovered().unwrap())
        };

        // Test 1: 1D nonce (nonce_key=0) with nonce > 0 has no extra 2D nonce charge.
        // 50k gas should be sufficient (base ~21k + calldata).
        let tx_1d = create_aa_tx(50_000, U256::ZERO, 5);
        let validator = setup_validator(&tx_1d, current_time);
        let outcome = validator
            .validate_transaction(TransactionOrigin::External, tx_1d)
            .await;

        if let TransactionValidationOutcome::Invalid(_, ref err) = outcome {
            let is_gas_error = matches!(
                err.downcast_other_ref::<TempoPoolTransactionError>(),
                Some(TempoPoolTransactionError::Evm(
                    HandlerError::IntrinsicGasTooLow { .. }
                ))
            ) || matches!(
                err.downcast_other_ref::<InvalidPoolTransactionError>(),
                Some(InvalidPoolTransactionError::IntrinsicGasTooLow)
            );
            assert!(
                !is_gas_error,
                "1D nonce with nonce>0 and 50k gas should NOT fail intrinsic gas check, got: {err:?}"
            );
        }

        // Test 2: 2D nonce (nonce_key != 0) with nonce > 0, same 50k gas.
        // This triggers the EXISTING_NONCE_KEY_GAS branch (+5k), but 50k is still enough.
        let tx_2d_ok = create_aa_tx(50_000, U256::ONE, 5);
        let validator = setup_validator(&tx_2d_ok, current_time);
        let outcome = validator
            .validate_transaction(TransactionOrigin::External, tx_2d_ok)
            .await;

        if let TransactionValidationOutcome::Invalid(_, ref err) = outcome {
            let is_gas_error = matches!(
                err.downcast_other_ref::<TempoPoolTransactionError>(),
                Some(TempoPoolTransactionError::Evm(
                    HandlerError::IntrinsicGasTooLow { .. }
                ))
            ) || matches!(
                err.downcast_other_ref::<InvalidPoolTransactionError>(),
                Some(InvalidPoolTransactionError::IntrinsicGasTooLow)
            );
            assert!(
                !is_gas_error,
                "Existing 2D nonce key with 50k gas should NOT fail intrinsic gas check, got: {err:?}"
            );
        }

        // Test 3: 2D nonce (nonce_key != 0), nonce > 0, with gas that is sufficient for
        // base intrinsic gas but NOT sufficient when EXISTING_NONCE_KEY_GAS (5k) is added.
        // Use 22_000 gas: enough for base ~21k + calldata but not when +5k is charged.
        let tx_2d_low = create_aa_tx(22_000, U256::ONE, 5);
        let validator = setup_validator(&tx_2d_low, current_time);
        let outcome = validator
            .validate_transaction(TransactionOrigin::External, tx_2d_low)
            .await;

        match outcome {
            TransactionValidationOutcome::Invalid(_, ref err) => {
                let is_gas_error = matches!(
                    err.downcast_other_ref::<TempoPoolTransactionError>(),
                    Some(TempoPoolTransactionError::Evm(
                        HandlerError::IntrinsicGasTooLow { .. }
                    ))
                ) || matches!(
                    err.downcast_other_ref::<InvalidPoolTransactionError>(),
                    Some(InvalidPoolTransactionError::IntrinsicGasTooLow)
                );
                assert!(
                    is_gas_error,
                    "Existing 2D nonce key with 22k gas should fail intrinsic gas check, got: {err:?}"
                );
            }
            _ => panic!(
                "Expected Invalid outcome for existing 2D nonce with insufficient gas, got: {outcome:?}"
            ),
        }

        // Test 4: Same scenario as test 3, but with 1D nonce (nonce_key=0).
        // Without the 5k charge, 22k should be sufficient.
        let tx_1d_low = create_aa_tx(22_000, U256::ZERO, 5);
        let validator = setup_validator(&tx_1d_low, current_time);
        let outcome = validator
            .validate_transaction(TransactionOrigin::External, tx_1d_low)
            .await;

        if let TransactionValidationOutcome::Invalid(_, ref err) = outcome {
            let is_gas_error = matches!(
                err.downcast_other_ref::<TempoPoolTransactionError>(),
                Some(TempoPoolTransactionError::Evm(
                    HandlerError::IntrinsicGasTooLow { .. }
                ))
            ) || matches!(
                err.downcast_other_ref::<InvalidPoolTransactionError>(),
                Some(InvalidPoolTransactionError::IntrinsicGasTooLow)
            );
            assert!(
                !is_gas_error,
                "1D nonce with nonce>0 and 22k gas should NOT fail intrinsic gas check, got: {err:?}"
            );
        }
    }

    #[tokio::test]
    async fn test_non_zero_value_in_eip1559_rejected() {
        let transaction = TxBuilder::eip1559(Address::random())
            .value(U256::ONE)
            .build_eip1559();

        let current_time = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let validator = setup_validator(&transaction, current_time);

        let outcome = validator
            .validate_transaction(TransactionOrigin::External, transaction)
            .await;

        match outcome {
            TransactionValidationOutcome::Invalid(_, ref err) => {
                assert!(matches!(
                    err.downcast_other_ref::<TempoPoolTransactionError>(),
                    Some(TempoPoolTransactionError::Evm(error))
                        if matches!(
                            error.external_ref::<TempoInvalidTransaction>(),
                            Some(TempoInvalidTransaction::ValueTransferNotAllowed)
                        )
                ));
            }
            _ => panic!("Expected Invalid outcome with Evm error, got: {outcome:?}"),
        }
    }

    #[tokio::test]
    async fn test_zero_value_passes_value_check() {
        // Create a zero-value EIP-1559 transaction (value defaults to 0 in TxBuilder)
        let transaction = TxBuilder::eip1559(Address::random()).build_eip1559();
        assert!(transaction.value().is_zero(), "Test expects zero-value tx");

        let current_time = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let validator = setup_validator(&transaction, current_time);

        let outcome = validator
            .validate_transaction(TransactionOrigin::External, transaction)
            .await;

        assert!(
            outcome.is_valid(),
            "Zero-value tx should pass validation, got: {outcome:?}"
        );
    }

    const UNCREATED_TIP20: Address = address!("0x20c0000000000000000000000000000000001234");

    fn uncreated_tip20_transfer() -> Call {
        let call = ITIP20::transferCall {
            to: Address::random(),
            amount: U256::ONE,
        };
        Call::new(UNCREATED_TIP20, Bytes::from(call.abi_encode()))
    }

    #[test_case(None, uncreated_tip20_transfer() => Some(UNCREATED_TIP20))]
    #[test_case(Some(PATH_USD_ADDRESS), uncreated_tip20_transfer() => None)]
    #[test_case(None, Call::new(UNCREATED_TIP20, Bytes::from(ITIP20::mintCall { to: Address::random(), amount: U256::ONE }.abi_encode())) => None)]
    #[test_case(None, Call::new(STABLECOIN_DEX_ADDRESS, Bytes::from(IStablecoinDEX::swapExactAmountInCall { tokenIn: UNCREATED_TIP20, tokenOut: PATH_USD_ADDRESS, amountIn: 1, minAmountOut: 0 }.abi_encode())) => Some(UNCREATED_TIP20))]
    #[test_case(None, Call::new(STABLECOIN_DEX_ADDRESS, Bytes::from(IStablecoinDEX::swapExactAmountOutCall { tokenIn: UNCREATED_TIP20, tokenOut: PATH_USD_ADDRESS, amountOut: 1, maxAmountIn: u128::MAX }.abi_encode())) => Some(UNCREATED_TIP20))]
    #[test_case(None, Call::new(STABLECOIN_DEX_ADDRESS, Bytes::from(IStablecoinDEX::swapExactAmountInCall { tokenIn: Address::ZERO, tokenOut: PATH_USD_ADDRESS, amountIn: 1, minAmountOut: 0 }.abi_encode())) => None)]
    #[tokio::test]
    async fn rejects_fallback_inferring_from_uncreated_tip20(
        fee_token: Option<Address>,
        call: Call,
    ) -> Option<Address> {
        let mut builder = TxBuilder::aa(Address::random()).calls(vec![call]);
        if let Some(fee_token) = fee_token {
            builder = builder.fee_token(fee_token);
        }
        let transaction = builder.build();
        let validator = setup_validator(&transaction, 1);

        match validator
            .validate_transaction(TransactionOrigin::External, transaction)
            .await
        {
            TransactionValidationOutcome::Valid { .. } => None,
            TransactionValidationOutcome::Invalid(_, err) => match err.downcast_other_ref() {
                Some(TempoPoolTransactionError::UncreatedTip20 { token }) => Some(*token),
                _ => panic!("unexpected rejection: {err:?}"),
            },
            outcome => panic!("unexpected outcome: {outcome:?}"),
        }
    }

    #[tokio::test]
    async fn admits_fallback_when_called_tip20_is_created() {
        let transaction = TxBuilder::aa(Address::random())
            .calls(vec![uncreated_tip20_transfer()])
            .build();
        let validator = setup_validator(&transaction, 1);
        // Code without a USD currency: created, but never a valid fee token.
        validator.client().add_account(
            UNCREATED_TIP20,
            ExtendedAccount::new(0, U256::ZERO).with_bytecode(Bytes::from_static(&[0xef])),
        );

        let outcome = validator
            .validate_transaction(TransactionOrigin::External, transaction)
            .await;
        assert!(outcome.is_valid(), "{outcome:?}");
    }

    #[tokio::test]
    async fn test_invalid_fee_token_rejected() {
        let invalid_fee_token = address!("1234567890123456789012345678901234567890");

        let transaction = TxBuilder::aa(Address::random())
            .fee_token(invalid_fee_token)
            .build();

        let current_time = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let validator = setup_validator(&transaction, current_time);

        let outcome = validator
            .validate_transaction(TransactionOrigin::External, transaction)
            .await;

        match outcome {
            TransactionValidationOutcome::Invalid(_, ref err) => {
                assert!(matches!(
                    err.downcast_other_ref::<TempoPoolTransactionError>(),
                    Some(TempoPoolTransactionError::Evm(error))
                        if matches!(
                            error.external_ref::<TempoInvalidTransaction>(),
                            Some(TempoInvalidTransaction::FeeTokenNotTip20 { .. })
                        )
                ));
            }
            _ => panic!("Expected Invalid outcome with Evm error, got: {outcome:?}"),
        }
    }

    #[tokio::test]
    async fn test_aa_valid_after_and_valid_before_both_valid() {
        let current_time = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();

        let valid_after = current_time + 60;
        let valid_before = current_time + 3600;

        let transaction = create_aa_transaction(Some(valid_after), Some(valid_before));
        let validator = setup_validator(&transaction, current_time);

        let outcome = validator
            .validate_transaction(TransactionOrigin::External, transaction)
            .await;

        if let TransactionValidationOutcome::Invalid(_, ref err) = outcome {
            let tempo_err = err.downcast_other_ref::<TempoPoolTransactionError>();
            assert!(
                !matches!(
                    tempo_err,
                    Some(TempoPoolTransactionError::InvalidValidAfter(_))
                        | Some(TempoPoolTransactionError::InvalidValidBefore(_))
                ),
                "Should not fail with validity window errors"
            );
        }
    }

    #[tokio::test]
    async fn test_access_key_expiring_by_valid_after_rejected() {
        let current_time = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let valid_after = current_time + 60;
        let root = PrivateKeySigner::random();
        let access_key = PrivateKeySigner::random();

        for (expiry, admitted) in [(valid_after, false), (valid_after + 1, true)] {
            let authorization = KeyAuthorization::unrestricted(
                MODERATO.chain_id(),
                SignatureType::Secp256k1,
                access_key.address(),
            )
            .with_expiry(expiry);
            let signature = root
                .sign_hash_sync(&authorization.signature_hash())
                .unwrap();
            let transaction = TxBuilder::aa(root.address())
                .fee_token(PATH_USD_ADDRESS)
                .valid_after(valid_after)
                .key_authorization(
                    authorization.into_signed(PrimitiveSignature::Secp256k1(signature)),
                )
                .build_keychain(root.address(), &access_key);
            let validator = setup_validator(&transaction, current_time);

            let outcome = validator
                .validate_transaction(TransactionOrigin::External, transaction)
                .await;

            if admitted {
                assert!(
                    outcome.is_valid(),
                    "key outliving valid_after should be admitted: {outcome:?}"
                );
            } else {
                let TransactionValidationOutcome::Invalid(_, ref err) = outcome else {
                    panic!("key expiring by valid_after should be rejected: {outcome:?}");
                };
                assert!(
                    matches!(
                        err.downcast_other_ref::<TempoPoolTransactionError>(),
                        Some(TempoPoolTransactionError::AccessKeyExpired {
                            expiry: rejected_expiry,
                            min_allowed,
                        }) if *rejected_expiry == expiry && *min_allowed == valid_after
                    ),
                    "Expected AccessKeyExpired bounded by valid_after, got: {err:?}"
                );
            }
        }
    }

    #[test_case(TxBuilder::aa(Address::random()).max_fee(u128::from(TEMPO_T7_BASE_FEE_FLOOR - 1)).max_priority_fee(0).build())]
    #[test_case(TxBuilder::eip1559(Address::random()).max_fee(u128::from(TEMPO_T7_BASE_FEE_FLOOR - 1)).max_priority_fee(0).build_eip1559())]
    #[tokio::test]
    async fn test_fee_cap_below_floor_rejected(transaction: TempoPooledTransaction) {
        let current_time = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let validator = setup_validator(&transaction, current_time);
        let outcome = validator
            .validate_transaction(TransactionOrigin::External, transaction)
            .await;
        assert!(
            matches!(
                outcome,
                TransactionValidationOutcome::Invalid(_, ref err)
                    if matches!(err.downcast_other_ref::<TempoPoolTransactionError>(),
                        Some(TempoPoolTransactionError::Evm(
                            HandlerError::FeeCapLessThanBaseFee { .. }
                        )))
            ),
            "expected floor rejection, got {outcome:?}"
        );
    }

    #[test_case(TxBuilder::aa(Address::random()).max_fee(0).max_priority_fee(0).build())]
    #[test_case(TxBuilder::eip1559(Address::random()).max_fee(0).max_priority_fee(0).build_eip1559())]
    #[tokio::test]
    async fn test_zero_fee_cap_with_custom_floor(transaction: TempoPooledTransaction) {
        let current_time = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let validator = setup_validator(&transaction, current_time).with_minimum_fee_cap(0);
        let outcome = validator
            .validate_transaction(TransactionOrigin::External, transaction)
            .await;
        assert!(
            outcome.is_valid(),
            "zero fee cap should be admitted with a zero floor: {outcome:?}"
        );
    }

    #[tokio::test]
    async fn test_fee_cap_at_floor_below_tip_base_fee_passes() {
        let current_time = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        for fee in [TEMPO_T7_BASE_FEE_FLOOR, TEMPO_T7_BASE_FEE_FLOOR + 1] {
            for transaction in [
                TxBuilder::aa(Address::random())
                    .max_fee(u128::from(fee))
                    .max_priority_fee(0)
                    .build(),
                TxBuilder::eip1559(Address::random())
                    .max_fee(u128::from(fee))
                    .max_priority_fee(0)
                    .build_eip1559(),
            ] {
                let validator = setup_validator(&transaction, current_time);
                assert!(validator.active_hardfork().is_t7());
                assert!(validator.cached_evm_env.read().block.basefee > fee);
                let outcome = validator
                    .validate_transaction(TransactionOrigin::External, transaction)
                    .await;
                assert!(
                    outcome.is_valid(),
                    "fee cap {fee} should be admitted below the tip base fee: {outcome:?}"
                );
            }
        }
    }

    mod keychain_validation {
        use super::*;
        use reth_transaction_pool::error::PoolTransactionError;

        #[test]
        fn test_legacy_keychain_post_t1c_is_bad_transaction() {
            assert!(
                TempoPoolTransactionError::Evm(HandlerError::external(
                    TempoInvalidTransaction::LegacyKeychainSignature
                ))
                .is_bad_transaction(),
                "Post-T1C V1 rejection should be a bad transaction (permanent)"
            );
        }

        #[test]
        fn test_v2_keychain_pre_t1c_is_not_bad_transaction() {
            assert!(
                !TempoPoolTransactionError::Evm(HandlerError::external(
                    TempoInvalidTransaction::V2KeychainBeforeActivation
                ))
                .is_bad_transaction(),
                "Pre-T1C V2 rejection should NOT be a bad transaction (transient)"
            );
        }

        #[test]
        fn test_expired_access_key_is_not_bad_transaction() {
            assert!(
                !TempoPoolTransactionError::AccessKeyExpired {
                    expiry: 1,
                    min_allowed: 4,
                }
                .is_bad_transaction(),
                "Expired access key rejection should NOT be a bad transaction (timing-sensitive)"
            );
        }

        #[test]
        fn test_expired_key_authorization_is_not_bad_transaction() {
            assert!(
                !TempoPoolTransactionError::KeyAuthorizationExpired {
                    expiry: 1,
                    min_allowed: 4,
                }
                .is_bad_transaction(),
                "Expired key authorization rejection should NOT be a bad transaction (timing-sensitive)"
            );
        }
    }

    // ============================================
    // Authorization list limit tests
    // ============================================

    /// Helper function to create an AA transaction with the given number of authorizations.
    fn create_aa_transaction_with_authorizations(
        authorization_count: usize,
    ) -> TempoPooledTransaction {
        // Create dummy authorizations
        let authorizations: Vec<TempoSignedAuthorization> = (0..authorization_count)
            .map(|i| {
                let auth = Authorization {
                    chain_id: U256::ONE,
                    nonce: i as u64,
                    address: Address::with_last_byte(1),
                };
                TempoSignedAuthorization::new_unchecked(auth, Signature::test_signature().into())
            })
            .collect();

        let tx_aa = TempoTransaction {
            chain_id: 1,
            max_priority_fee_per_gas: 1_000_000_000,
            max_fee_per_gas: 20_000_000_000, // 20 gwei, above T1's minimum
            gas_limit: 1_000_000,
            calls: vec![Call::new(
                Address::with_last_byte(1),
                alloy_primitives::Bytes::new(),
            )],
            nonce_key: U256::ZERO,
            nonce: 0,
            fee_token: Some(Address::with_last_byte(2)),
            fee_payer_signature: None,
            valid_after: None,
            valid_before: None,
            access_list: Default::default(),
            tempo_authorization_list: authorizations,
            key_authorization: None,
        };

        let signed_tx = tx_aa.into_signed(Signature::test_signature().into());
        let envelope: TempoTxEnvelope = signed_tx.into();
        let recovered = envelope.try_into_recovered().unwrap();
        TempoPooledTransaction::new(recovered)
    }

    #[tokio::test]
    async fn test_aa_too_many_authorizations_rejected() {
        let current_time = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();

        // Create transaction with more authorizations than the default limit
        let transaction =
            create_aa_transaction_with_authorizations(DEFAULT_MAX_TEMPO_AUTHORIZATIONS + 1);
        let validator = setup_validator(&transaction, current_time);

        let outcome = validator
            .validate_transaction(TransactionOrigin::External, transaction)
            .await;

        match &outcome {
            TransactionValidationOutcome::Invalid(_, err) => {
                let error_msg = err.to_string();
                assert!(
                    error_msg.contains("Too many authorizations"),
                    "Expected TooManyAuthorizations error, got: {error_msg}"
                );
            }
            other => panic!("Expected Invalid outcome, got: {other:?}"),
        }
    }

    #[tokio::test]
    async fn test_aa_authorization_count_at_limit_accepted() {
        let current_time = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();

        // Create transaction with exactly the limit
        let transaction =
            create_aa_transaction_with_authorizations(DEFAULT_MAX_TEMPO_AUTHORIZATIONS);
        let validator = setup_validator(&transaction, current_time);

        let outcome = validator
            .validate_transaction(TransactionOrigin::External, transaction)
            .await;

        // Should not fail with TooManyAuthorizations (may fail for other reasons)
        if let TransactionValidationOutcome::Invalid(_, err) = &outcome {
            let error_msg = err.to_string();
            assert!(
                !error_msg.contains("Too many authorizations"),
                "Should not fail with TooManyAuthorizations at the limit, got: {error_msg}"
            );
        }
    }

    /// AA transactions must have at least one call.
    #[tokio::test]
    async fn test_aa_no_calls_rejected() {
        let current_time = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();

        // Create an AA transaction with no calls
        let transaction = TxBuilder::aa(Address::random())
            .fee_token(Address::with_last_byte(2))
            .calls(vec![]) // Empty calls
            .build();
        let validator = setup_validator(&transaction, current_time);

        let outcome = validator
            .validate_transaction(TransactionOrigin::External, transaction)
            .await;

        match outcome {
            TransactionValidationOutcome::Invalid(_, ref err) => {
                assert!(
                    matches!(
                        err.downcast_other_ref::<TempoPoolTransactionError>(),
                        Some(TempoPoolTransactionError::Evm(error))
                            if matches!(
                                error.external_ref::<TempoInvalidTransaction>(),
                                Some(TempoInvalidTransaction::CallsValidation(_))
                            )
                    ),
                    "Expected NoCalls error, got: {err:?}"
                );
            }
            _ => panic!("Expected Invalid outcome with NoCalls error, got: {outcome:?}"),
        }
    }

    /// CREATE calls (contract deployments) must be the first call in an AA transaction.
    #[tokio::test]
    async fn test_aa_create_call_not_first_rejected() {
        let current_time = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();

        // Create an AA transaction with a CREATE call as the second call
        let calls = vec![
            // First call is a regular call
            Call::new(Address::random(), Bytes::new()),
            // Second call is a CREATE - should be rejected
            Call::new(TxKind::Create, Bytes::new()),
        ];

        let transaction = TxBuilder::aa(Address::random())
            .fee_token(Address::with_last_byte(2))
            .calls(calls)
            .build();
        let validator = setup_validator(&transaction, current_time);

        let outcome = validator
            .validate_transaction(TransactionOrigin::External, transaction)
            .await;

        match outcome {
            TransactionValidationOutcome::Invalid(_, ref err) => {
                assert!(
                    matches!(
                        err.downcast_other_ref::<TempoPoolTransactionError>(),
                        Some(TempoPoolTransactionError::Evm(error))
                            if matches!(
                                error.external_ref::<TempoInvalidTransaction>(),
                                Some(TempoInvalidTransaction::CallsValidation(_))
                            )
                    ),
                    "Expected CreateCallNotFirst error, got: {err:?}"
                );
            }
            _ => panic!("Expected Invalid outcome with CreateCallNotFirst error, got: {outcome:?}"),
        }
    }

    /// CREATE call as the first call should be accepted.
    #[tokio::test]
    async fn test_aa_create_call_first_accepted() {
        let current_time = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();

        // Create an AA transaction with a CREATE call as the first call
        let calls = vec![
            // First call is a CREATE - should be accepted
            Call::new(TxKind::Create, Bytes::new()),
            // Second call is a regular call
            Call::new(Address::random(), Bytes::new()),
        ];

        let transaction = TxBuilder::aa(Address::random())
            .fee_token(Address::with_last_byte(2))
            .calls(calls)
            .build();
        let validator = setup_validator(&transaction, current_time);

        let outcome = validator
            .validate_transaction(TransactionOrigin::External, transaction)
            .await;

        // Should NOT fail with CreateCallNotFirst (may fail for other reasons)
        if let TransactionValidationOutcome::Invalid(_, ref err) = outcome {
            assert!(
                !matches!(
                    err.downcast_other_ref::<TempoPoolTransactionError>(),
                    Some(TempoPoolTransactionError::Evm(error))
                        if matches!(
                            error.external_ref::<TempoInvalidTransaction>(),
                            Some(TempoInvalidTransaction::CallsValidation(_))
                        )
                ),
                "CREATE call as first call should be accepted, got: {err:?}"
            );
        }
    }

    /// Multiple CREATE calls in the same transaction should be rejected.
    #[tokio::test]
    async fn test_aa_multiple_creates_rejected() {
        let current_time = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();

        // calls = [CREATE, CALL, CREATE] -> should reject with CreateCallNotFirst
        let calls = vec![
            // First call is a CREATE - ok
            Call::new(TxKind::Create, Bytes::new()),
            // Second call is a regular call
            Call::new(Address::random(), Bytes::new()),
            // Third call is a CREATE - should be rejected
            Call::new(TxKind::Create, Bytes::new()),
        ];

        let transaction = TxBuilder::aa(Address::random())
            .fee_token(Address::with_last_byte(2))
            .calls(calls)
            .gas_limit(TEMPO_T1_TX_GAS_LIMIT_CAP)
            .build();
        let validator = setup_validator(&transaction, current_time);

        let outcome = validator
            .validate_transaction(TransactionOrigin::External, transaction)
            .await;

        match outcome {
            TransactionValidationOutcome::Invalid(_, ref err) => {
                assert!(
                    matches!(
                        err.downcast_other_ref::<TempoPoolTransactionError>(),
                        Some(TempoPoolTransactionError::Evm(error))
                            if matches!(
                                error.external_ref::<TempoInvalidTransaction>(),
                                Some(TempoInvalidTransaction::CallsValidation(_))
                            )
                    ),
                    "Expected CreateCallNotFirst error, got: {err:?}"
                );
            }
            _ => panic!("Expected Invalid outcome with CreateCallNotFirst error, got: {outcome:?}"),
        }
    }

    /// CREATE calls must not have any entries in the authorization list.
    #[tokio::test]
    async fn test_aa_create_call_with_authorization_list_rejected() {
        let current_time = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();

        // Create an AA transaction with a CREATE call and a non-empty authorization list
        let calls = vec![
            // CREATE call
            Call::new(TxKind::Create, Bytes::new()),
        ];

        // Create a single authorization entry
        let auth = Authorization {
            chain_id: U256::ONE,
            nonce: 0,
            address: Address::with_last_byte(1),
        };
        let authorization =
            TempoSignedAuthorization::new_unchecked(auth, Signature::test_signature().into());

        let transaction = TxBuilder::aa(Address::random())
            .fee_token(Address::with_last_byte(2))
            .calls(calls)
            .authorization_list(vec![authorization])
            .gas_limit(TEMPO_T1_TX_GAS_LIMIT_CAP)
            .build();
        let validator = setup_validator(&transaction, current_time);

        let outcome = validator
            .validate_transaction(TransactionOrigin::External, transaction)
            .await;

        match outcome {
            TransactionValidationOutcome::Invalid(_, ref err) => {
                assert!(
                    matches!(
                        err.downcast_other_ref::<TempoPoolTransactionError>(),
                        Some(TempoPoolTransactionError::Evm(error))
                            if matches!(
                                error.external_ref::<TempoInvalidTransaction>(),
                                Some(TempoInvalidTransaction::CallsValidation(_))
                            )
                    ),
                    "Expected CreateCallWithAuthorizationList error, got: {err:?}"
                );
            }
            _ => panic!("Expected Invalid outcome, got: {outcome:?}"),
        }
    }

    /// Paused tokens should be rejected as invalid fee tokens.
    #[test]
    fn test_paused_token_is_invalid_fee_token() {
        let fee_token = address!("20C0000000000000000000000000000000000001");

        // "USD" = 0x555344, stored in high bytes with length 6 (3*2) in LSB
        let usd_currency_value =
            uint!(0x5553440000000000000000000000000000000000000000000000000000000006_U256);

        let provider =
            MockEthProvider::default().with_chain_spec(Arc::unwrap_or_clone(MODERATO.clone()));
        provider.add_account(
            fee_token,
            ExtendedAccount::new(0, U256::ZERO).extend_storage([
                (tip20_slots::CURRENCY.into(), usd_currency_value),
                (tip20_slots::PAUSED.into(), U256::ONE),
            ]),
        );

        let mut state = StateProviderDatabase::new(provider.latest().unwrap());
        let spec = provider.chain_spec().tempo_hardfork_at(0);

        // Test that is_fee_token_paused returns true for paused tokens
        let result = state.is_fee_token_paused(spec, fee_token, StorageActions::disabled());
        assert!(result.is_ok());
        assert!(
            result.unwrap(),
            "Paused tokens should be detected as paused"
        );
    }

    /// Non-AA transaction with insufficient gas should be rejected with Invalid outcome
    /// and IntrinsicGasTooLow error.
    #[tokio::test]
    async fn test_non_aa_intrinsic_gas_insufficient_rejected() {
        let current_time = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();

        // Create EIP-1559 transaction with very low gas limit (below intrinsic gas of ~21k)
        let tx = TxBuilder::eip1559(Address::random())
            .gas_limit(1_000) // Way below intrinsic gas
            .build_eip1559();

        let validator = setup_validator(&tx, current_time);
        let outcome = validator
            .validate_transaction(TransactionOrigin::External, tx)
            .await;

        match outcome {
            TransactionValidationOutcome::Invalid(_, ref err) => {
                assert!(matches!(
                    err.downcast_other_ref::<TempoPoolTransactionError>(),
                    Some(TempoPoolTransactionError::Evm(
                        HandlerError::IntrinsicGasTooLow { .. }
                    ))
                ))
            }
            TransactionValidationOutcome::Error(_, _) => {
                panic!("Expected Invalid outcome, got Error - this was the bug we fixed!")
            }
            _ => panic!("Expected Invalid outcome with IntrinsicGasTooLow, got: {outcome:?}"),
        }
    }

    /// Non-AA transaction with sufficient gas should pass intrinsic gas validation.
    #[tokio::test]
    async fn test_non_aa_intrinsic_gas_sufficient_passes() {
        let current_time = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();

        // Create EIP-1559 transaction with plenty of gas
        let tx = TxBuilder::eip1559(Address::random())
            .gas_limit(1_000_000) // Well above intrinsic gas
            .build_eip1559();

        let validator = setup_validator(&tx, current_time);
        let outcome = validator
            .validate_transaction(TransactionOrigin::External, tx)
            .await;

        // Should NOT fail with CallGasCostMoreThanGasLimit (intrinsic gas check)
        if let TransactionValidationOutcome::Invalid(_, ref err) = outcome {
            assert!(
                matches!(err, InvalidPoolTransactionError::IntrinsicGasTooLow),
                "Non-AA tx with 100k gas should NOT fail intrinsic gas check, got: {err:?}"
            );
        }
    }

    /// Verify intrinsic gas error is returned for insufficient gas.
    #[tokio::test]
    async fn test_intrinsic_gas_error_contains_gas_details() {
        let current_time = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();

        let gas_limit = 5_000u64;
        let tx = TxBuilder::eip1559(Address::random())
            .gas_limit(gas_limit)
            .build_eip1559();

        let validator = setup_validator(&tx, current_time);
        let outcome = validator
            .validate_transaction(TransactionOrigin::External, tx)
            .await;

        match outcome {
            TransactionValidationOutcome::Invalid(_, ref err) => {
                assert!(matches!(
                    err.downcast_other_ref::<TempoPoolTransactionError>(),
                    Some(TempoPoolTransactionError::Evm(
                        HandlerError::IntrinsicGasTooLow { .. }
                    ))
                ));
            }
            _ => panic!("Expected Invalid outcome, got: {outcome:?}"),
        }
    }

    /// Paused validator tokens should be rejected even though they would bypass the liquidity check.
    #[test]
    fn test_paused_validator_token_rejected_before_liquidity_bypass() {
        // Use a TIP20-prefixed address for the fee token
        let paused_validator_token = address!("20C0000000000000000000000000000000000001");

        // "USD" = 0x555344, stored in high bytes with length 6 (3*2) in LSB
        let usd_currency_value =
            uint!(0x5553440000000000000000000000000000000000000000000000000000000006_U256);

        let provider =
            MockEthProvider::default().with_chain_spec(Arc::unwrap_or_clone(MODERATO.clone()));

        // Set up the token as a valid USD token but PAUSED
        provider.add_account(
            paused_validator_token,
            ExtendedAccount::new(0, U256::ZERO).extend_storage([
                (tip20_slots::CURRENCY.into(), usd_currency_value),
                (tip20_slots::PAUSED.into(), U256::ONE),
            ]),
        );

        let mut state =
            StateProviderDatabase::new(provider.latest().unwrap().into_evm_state_provider());
        let spec = provider.chain_spec().tempo_hardfork_at(0);

        // Create AMM cache with the paused token in unique_tokens (simulating a validator's
        // preferred token). This would normally cause has_enough_liquidity() to return true
        // immediately at the bypass check.
        let amm_cache = AmmLiquidityCache::with_unique_tokens(vec![paused_validator_token]);

        // Verify the bypass would apply: the token IS in unique_tokens
        assert!(
            amm_cache.is_active_validator_token(&paused_validator_token),
            "Token should be in unique_tokens for this test"
        );

        // Verify has_enough_liquidity would bypass (return true) for this token
        // because it matches a validator token. This confirms the vulnerability we're testing.
        let liquidity_result =
            amm_cache.has_enough_liquidity(paused_validator_token, U256::from(1000), &mut state);
        assert!(
            liquidity_result.is_ok() && liquidity_result.unwrap(),
            "Token in unique_tokens should bypass liquidity check and return true"
        );

        // BUT the pause check in is_fee_token_paused should catch it BEFORE the bypass
        let is_paused =
            state.is_fee_token_paused(spec, paused_validator_token, StorageActions::disabled());
        assert!(is_paused.is_ok());
        assert!(
            is_paused.unwrap(),
            "Paused validator token should be detected by is_fee_token_paused BEFORE reaching has_enough_liquidity"
        );
    }

    #[tokio::test]
    async fn test_aa_exactly_max_calls_accepted() {
        let current_time = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();

        let calls: Vec<Call> = (0..MAX_AA_CALLS)
            .map(|_| Call::new(Address::random(), Bytes::new()))
            .collect();

        let transaction = TxBuilder::aa(Address::random())
            .fee_token(Address::with_last_byte(2))
            .gas_limit(TEMPO_T1_TX_GAS_LIMIT_CAP)
            .calls(calls)
            .build();
        let validator = setup_validator(&transaction, current_time);

        let outcome = validator
            .validate_transaction(TransactionOrigin::External, transaction)
            .await;

        if let TransactionValidationOutcome::Invalid(_, ref err) = outcome {
            assert!(
                !matches!(
                    err.downcast_other_ref::<TempoPoolTransactionError>(),
                    Some(TempoPoolTransactionError::TooManyCalls { .. })
                ),
                "Exactly MAX_AA_CALLS calls should not trigger TooManyCalls, got: {err:?}"
            );
        }
    }

    #[tokio::test]
    async fn test_aa_too_many_calls_rejected() {
        let current_time = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();

        let calls: Vec<Call> = (0..MAX_AA_CALLS + 1)
            .map(|_| Call::new(Address::random(), Bytes::new()))
            .collect();

        let transaction = TxBuilder::aa(Address::random())
            .fee_token(Address::with_last_byte(2))
            .gas_limit(TEMPO_T1_TX_GAS_LIMIT_CAP)
            .calls(calls)
            .build();
        let validator = setup_validator(&transaction, current_time);

        let outcome = validator
            .validate_transaction(TransactionOrigin::External, transaction)
            .await;

        match outcome {
            TransactionValidationOutcome::Invalid(_, ref err) => {
                assert!(
                    matches!(
                        err.downcast_other_ref::<TempoPoolTransactionError>(),
                        Some(TempoPoolTransactionError::TooManyCalls { .. })
                    ),
                    "Expected TooManyCalls error, got: {err:?}"
                );
            }
            _ => panic!("Expected Invalid outcome with TooManyCalls error, got: {outcome:?}"),
        }
    }

    #[tokio::test]
    async fn test_aa_exactly_max_call_input_size_accepted() {
        let current_time = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();

        let transaction = TxBuilder::aa(Address::random())
            .fee_token(Address::with_last_byte(2))
            .gas_limit(TEMPO_T1_TX_GAS_LIMIT_CAP)
            .calls(vec![Call::new(
                Address::random(),
                vec![0u8; MAX_CALL_INPUT_SIZE],
            )])
            .build();
        let validator = setup_validator(&transaction, current_time);

        let outcome = validator
            .validate_transaction(TransactionOrigin::External, transaction)
            .await;

        if let TransactionValidationOutcome::Invalid(_, ref err) = outcome {
            assert!(
                !matches!(
                    err.downcast_other_ref::<TempoPoolTransactionError>(),
                    Some(TempoPoolTransactionError::CallInputTooLarge { .. })
                ),
                "Exactly MAX_CALL_INPUT_SIZE input should not trigger CallInputTooLarge, got: {err:?}"
            );
        }
    }

    #[test_case(MAX_WEBAUTHN_SIGNATURE_LENGTH => None; "at limit")]
    #[test_case(MAX_WEBAUTHN_SIGNATURE_LENGTH + 1 => Some(MAX_WEBAUTHN_SIGNATURE_LENGTH + 1); "over limit")]
    #[tokio::test]
    async fn test_aa_webauthn_signature_size(size: usize) -> Option<usize> {
        let current_time = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();

        // Built in memory, so the size never went through RLP decoding.
        let signature =
            TempoSignature::Primitive(PrimitiveSignature::WebAuthn(WebAuthnSignature {
                r: B256::ZERO,
                s: B256::ZERO,
                pub_key_x: B256::ZERO,
                pub_key_y: B256::ZERO,
                webauthn_data: vec![0u8; size - 4 * B256::len_bytes()].into(),
            }));
        let authorization = Authorization {
            chain_id: U256::ONE,
            nonce: 0,
            address: Address::with_last_byte(1),
        };
        let transaction = TxBuilder::aa(Address::random())
            .fee_token(Address::with_last_byte(2))
            .gas_limit(TEMPO_T1_TX_GAS_LIMIT_CAP)
            .authorization_list(vec![TempoSignedAuthorization::new_unchecked(
                authorization,
                signature,
            )])
            .build();
        let validator = setup_validator(&transaction, current_time);

        let outcome = validator
            .validate_transaction(TransactionOrigin::Local, transaction)
            .await;

        match outcome {
            TransactionValidationOutcome::Invalid(_, ref err) => {
                match err.downcast_other_ref::<TempoPoolTransactionError>() {
                    Some(TempoPoolTransactionError::WebAuthnSignatureTooLarge {
                        size,
                        max_allowed,
                    }) => {
                        assert_eq!(*max_allowed, MAX_WEBAUTHN_SIGNATURE_LENGTH);
                        Some(*size)
                    }
                    _ => None,
                }
            }
            _ => None,
        }
    }

    #[tokio::test]
    async fn test_aa_call_input_too_large_rejected() {
        let current_time = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();

        let transaction = TxBuilder::aa(Address::random())
            .fee_token(Address::with_last_byte(2))
            .gas_limit(TEMPO_T1_TX_GAS_LIMIT_CAP)
            .calls(vec![Call::new(
                Address::random(),
                vec![0u8; MAX_CALL_INPUT_SIZE + 1],
            )])
            .build();
        let validator = setup_validator(&transaction, current_time);

        let outcome = validator
            .validate_transaction(TransactionOrigin::External, transaction)
            .await;

        match outcome {
            TransactionValidationOutcome::Invalid(_, ref err) => {
                let is_oversized = err.is_oversized();
                let is_call_input_too_large = matches!(
                    err.downcast_other_ref::<TempoPoolTransactionError>(),
                    Some(TempoPoolTransactionError::CallInputTooLarge { .. })
                );
                assert!(
                    is_oversized || is_call_input_too_large,
                    "Expected OversizedData or CallInputTooLarge error, got: {err:?}"
                );
            }
            _ => panic!("Expected Invalid outcome, got: {outcome:?}"),
        }
    }

    #[tokio::test]
    async fn test_aa_exactly_max_access_list_accounts_accepted() {
        let current_time = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();

        let items: Vec<AccessListItem> = (0..MAX_ACCESS_LIST_ACCOUNTS)
            .map(|_| AccessListItem {
                address: Address::random(),
                storage_keys: vec![],
            })
            .collect();

        let transaction = TxBuilder::aa(Address::random())
            .fee_token(Address::with_last_byte(2))
            .gas_limit(TEMPO_T1_TX_GAS_LIMIT_CAP)
            .access_list(AccessList(items))
            .build();
        let validator = setup_validator(&transaction, current_time);

        let outcome = validator
            .validate_transaction(TransactionOrigin::External, transaction)
            .await;

        if let TransactionValidationOutcome::Invalid(_, ref err) = outcome {
            assert!(
                !matches!(
                    err.downcast_other_ref::<TempoPoolTransactionError>(),
                    Some(TempoPoolTransactionError::TooManyAccessListAccounts { .. })
                ),
                "Exactly MAX_ACCESS_LIST_ACCOUNTS should not trigger TooManyAccessListAccounts, got: {err:?}"
            );
        }
    }

    #[tokio::test]
    async fn test_aa_too_many_access_list_accounts_rejected() {
        let current_time = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();

        let items: Vec<AccessListItem> = (0..MAX_ACCESS_LIST_ACCOUNTS + 1)
            .map(|_| AccessListItem {
                address: Address::random(),
                storage_keys: vec![],
            })
            .collect();

        let transaction = TxBuilder::aa(Address::random())
            .fee_token(Address::with_last_byte(2))
            .gas_limit(TEMPO_T1_TX_GAS_LIMIT_CAP)
            .access_list(AccessList(items))
            .build();
        let validator = setup_validator(&transaction, current_time);

        let outcome = validator
            .validate_transaction(TransactionOrigin::External, transaction)
            .await;

        match outcome {
            TransactionValidationOutcome::Invalid(_, ref err) => {
                assert!(
                    matches!(
                        err.downcast_other_ref::<TempoPoolTransactionError>(),
                        Some(TempoPoolTransactionError::TooManyAccessListAccounts { .. })
                    ),
                    "Expected TooManyAccessListAccounts error, got: {err:?}"
                );
            }
            _ => panic!(
                "Expected Invalid outcome with TooManyAccessListAccounts error, got: {outcome:?}"
            ),
        }
    }

    #[tokio::test]
    async fn test_aa_exactly_max_storage_keys_per_account_accepted() {
        let current_time = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();

        let items = vec![AccessListItem {
            address: Address::random(),
            storage_keys: (0..MAX_STORAGE_KEYS_PER_ACCOUNT)
                .map(|_| B256::random())
                .collect(),
        }];

        let transaction = TxBuilder::aa(Address::random())
            .fee_token(Address::with_last_byte(2))
            .gas_limit(TEMPO_T1_TX_GAS_LIMIT_CAP)
            .access_list(AccessList(items))
            .build();
        let validator = setup_validator(&transaction, current_time);

        let outcome = validator
            .validate_transaction(TransactionOrigin::External, transaction)
            .await;

        if let TransactionValidationOutcome::Invalid(_, ref err) = outcome {
            assert!(
                !matches!(
                    err.downcast_other_ref::<TempoPoolTransactionError>(),
                    Some(TempoPoolTransactionError::TooManyStorageKeysPerAccount { .. })
                ),
                "Exactly MAX_STORAGE_KEYS_PER_ACCOUNT should not trigger TooManyStorageKeysPerAccount, got: {err:?}"
            );
        }
    }

    #[tokio::test]
    async fn test_aa_too_many_storage_keys_per_account_rejected() {
        let current_time = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();

        let items = vec![AccessListItem {
            address: Address::random(),
            storage_keys: (0..MAX_STORAGE_KEYS_PER_ACCOUNT + 1)
                .map(|_| B256::random())
                .collect(),
        }];

        let transaction = TxBuilder::aa(Address::random())
            .fee_token(Address::with_last_byte(2))
            .gas_limit(TEMPO_T1_TX_GAS_LIMIT_CAP)
            .access_list(AccessList(items))
            .build();
        let validator = setup_validator(&transaction, current_time);

        let outcome = validator
            .validate_transaction(TransactionOrigin::External, transaction)
            .await;

        match outcome {
            TransactionValidationOutcome::Invalid(_, ref err) => {
                assert!(
                    matches!(
                        err.downcast_other_ref::<TempoPoolTransactionError>(),
                        Some(TempoPoolTransactionError::TooManyStorageKeysPerAccount { .. })
                    ),
                    "Expected TooManyStorageKeysPerAccount error, got: {err:?}"
                );
            }
            _ => panic!(
                "Expected Invalid outcome with TooManyStorageKeysPerAccount error, got: {outcome:?}"
            ),
        }
    }

    #[tokio::test]
    async fn test_aa_exactly_max_total_storage_keys_accepted() {
        let current_time = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();

        let keys_per_account = MAX_STORAGE_KEYS_PER_ACCOUNT;
        let num_accounts = MAX_ACCESS_LIST_STORAGE_KEYS_TOTAL / keys_per_account;
        let items: Vec<AccessListItem> = (0..num_accounts)
            .map(|_| AccessListItem {
                address: Address::random(),
                storage_keys: (0..keys_per_account).map(|_| B256::random()).collect(),
            })
            .collect();
        assert_eq!(
            items.iter().map(|i| i.storage_keys.len()).sum::<usize>(),
            MAX_ACCESS_LIST_STORAGE_KEYS_TOTAL
        );

        let transaction = TxBuilder::aa(Address::random())
            .fee_token(Address::with_last_byte(2))
            .gas_limit(TEMPO_T1_TX_GAS_LIMIT_CAP)
            .access_list(AccessList(items))
            .build();
        let validator = setup_validator(&transaction, current_time);

        let outcome = validator
            .validate_transaction(TransactionOrigin::External, transaction)
            .await;

        if let TransactionValidationOutcome::Invalid(_, ref err) = outcome {
            assert!(
                !matches!(
                    err.downcast_other_ref::<TempoPoolTransactionError>(),
                    Some(TempoPoolTransactionError::TooManyTotalStorageKeys { .. })
                ),
                "Exactly MAX_ACCESS_LIST_STORAGE_KEYS_TOTAL should not trigger TooManyTotalStorageKeys, got: {err:?}"
            );
        }
    }

    #[tokio::test]
    async fn test_aa_too_many_total_storage_keys_rejected() {
        let current_time = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();

        let keys_per_account = MAX_STORAGE_KEYS_PER_ACCOUNT;
        let num_accounts = MAX_ACCESS_LIST_STORAGE_KEYS_TOTAL / keys_per_account;
        let mut items: Vec<AccessListItem> = (0..num_accounts)
            .map(|_| AccessListItem {
                address: Address::random(),
                storage_keys: (0..keys_per_account).map(|_| B256::random()).collect(),
            })
            .collect();
        items.push(AccessListItem {
            address: Address::random(),
            storage_keys: vec![B256::random()],
        });
        assert_eq!(
            items.iter().map(|i| i.storage_keys.len()).sum::<usize>(),
            MAX_ACCESS_LIST_STORAGE_KEYS_TOTAL + 1
        );

        let transaction = TxBuilder::aa(Address::random())
            .fee_token(Address::with_last_byte(2))
            .gas_limit(TEMPO_T1_TX_GAS_LIMIT_CAP)
            .access_list(AccessList(items))
            .build();
        let validator = setup_validator(&transaction, current_time);

        let outcome = validator
            .validate_transaction(TransactionOrigin::External, transaction)
            .await;

        match outcome {
            TransactionValidationOutcome::Invalid(_, ref err) => {
                assert!(
                    matches!(
                        err.downcast_other_ref::<TempoPoolTransactionError>(),
                        Some(TempoPoolTransactionError::TooManyTotalStorageKeys { .. })
                    ),
                    "Expected TooManyTotalStorageKeys error, got: {err:?}"
                );
            }
            _ => panic!(
                "Expected Invalid outcome with TooManyTotalStorageKeys error, got: {outcome:?}"
            ),
        }
    }

    #[tokio::test]
    async fn rejected_inline_key_authorization_does_not_poison_next_root_aa_transaction() {
        const TIP_TIMESTAMP: u64 = 1_788_393_600;

        let root = PrivateKeySigner::from_bytes(&B256::with_last_byte(1)).unwrap();
        let access_key = PrivateKeySigner::from_bytes(&B256::with_last_byte(2)).unwrap();
        let chain_id = MODERATO.chain_id();

        let authorization = KeyAuthorization::unrestricted(
            chain_id,
            SignatureType::Secp256k1,
            access_key.address(),
        )
        .with_expiry(TIP_TIMESTAMP);
        let authorization_signature = root
            .sign_hash_sync(&authorization.signature_hash())
            .unwrap();
        let signed_authorization =
            authorization.into_signed(PrimitiveSignature::Secp256k1(authorization_signature));

        let build_root_aa = |target: Address, key_authorization| {
            let tx = TempoTransaction {
                chain_id,
                max_priority_fee_per_gas: 1_000_000_000,
                max_fee_per_gas: 20_000_000_000,
                gas_limit: 1_000_000,
                calls: vec![Call::new(target, Bytes::new())],
                nonce_key: U256::ZERO,
                nonce: 0,
                fee_token: Some(PATH_USD_ADDRESS),
                key_authorization,
                ..Default::default()
            };
            let unsigned = tx.clone().into_signed(Signature::test_signature().into());
            let signature = root.sign_hash_sync(&unsigned.signature_hash()).unwrap();
            let signed = tx.into_signed(signature.into());
            TempoPooledTransaction::new(TempoTxEnvelope::from(signed).try_into_recovered().unwrap())
        };

        let rejected = build_root_aa(Address::repeat_byte(0x44), Some(signed_authorization));
        let valid = build_root_aa(Address::repeat_byte(0x55), None);
        assert!(rejected.is_aa());
        assert!(valid.is_aa());
        assert_eq!(rejected.sender(), root.address());
        assert_eq!(valid.sender(), root.address());

        let validator = setup_validator(&rejected, TIP_TIMESTAMP);
        let outcomes = validator
            .validate_transactions([
                (TransactionOrigin::External, rejected),
                (TransactionOrigin::External, valid.clone()),
                (TransactionOrigin::External, valid),
            ])
            .await;

        let TransactionValidationOutcome::Invalid(_, error) = &outcomes[0] else {
            panic!(
                "the expired inline authorization must be rejected: {:?}",
                outcomes[0]
            );
        };
        let Some(TempoPoolTransactionError::Evm(error)) =
            error.downcast_other_ref::<TempoPoolTransactionError>()
        else {
            panic!("unexpected rejection for the expired inline authorization: {error:?}");
        };
        let Some(TempoInvalidTransaction::KeychainPrecompileError { reason }) =
            error.external_ref::<TempoInvalidTransaction>()
        else {
            panic!("unexpected rejection for the expired inline authorization: {error:?}");
        };
        assert!(
            reason.contains("ExpiryInPast"),
            "unexpected keychain error: {reason}"
        );
        for outcome in &outcomes[1..] {
            let TransactionValidationOutcome::Valid { state_nonce, .. } = outcome else {
                panic!("the valid transaction was rejected after reusing the EVM: {outcome:?}");
            };
            assert_eq!(*state_nonce, 0, "validation must discard nonce writes");
        }
    }

    #[test_case(HandlerError::Fatal("injected fatal error".into()) => true)]
    #[test_case(HandlerError::Database(DatabaseError::new(std::io::Error::other("injected database failure"), true)) => true)]
    #[test_case(HandlerError::Database(DatabaseError::new(std::io::Error::other("injected input failure"), false)) => false)]
    #[test_case(HandlerError::external(TempoInvalidTransaction::CallsValidation("custom policy")) => false)]
    fn registered_handler_errors_keep_pool_classification(error: HandlerError) -> bool {
        let tx = TxBuilder::eip1559(Address::repeat_byte(0x55)).build_eip1559();
        let validator = setup_validator(&tx, 10);
        let mut evm = build_tempo_evm(
            TempoHardfork::T10,
            MODERATO.chain_id(),
            TempoBlockEnv::default(),
            InMemoryDB::default(),
            NoPrecompiles::default(),
            TempoEvmExt::default(),
        );
        let expected = error.clone();
        let mut registry = TxRegistry::new();
        registry.register(2, |tx: &TempoTxEnv| Some(tx), handler(
            move |request: &mut TxRequest<'_, '_, TempoEvmTypes, TempoTxEnv>| -> HandlerResult<()> {
                request.host.ext_mut().resolved_fee_token = Some(tempo_evm::ResolvedFeeToken::Selected(PATH_USD_ADDRESS));
                request.host.ext_mut().key_expiry = Some(123);
                Err(error.clone())
            },
            |_, ()| -> HandlerResult<TxResult<TempoEvmTypes>> { panic!("pool validation must not execute calls") },
        ));
        evm.set_execution_config(
            tempo_evm::tempo_execution_config(TempoHardfork::T10, MODERATO.chain_id()),
            TempoHardfork::T10,
            registry,
            NoPrecompiles::default(),
        );
        let result = validator.validate_one_with_evm(
            TransactionOrigin::External,
            tx,
            &mut evm,
            &StateCache::default(),
        );
        let fatal = match result {
            TransactionValidationOutcome::Error(_, error) => {
                match expected {
                    HandlerError::Fatal(expected) => {
                        assert_eq!(error.downcast_ref::<evm2::AnyError>(), Some(&expected));
                    }
                    HandlerError::Database(expected) => {
                        assert_eq!(error.downcast_ref::<DatabaseError>(), Some(&expected));
                    }
                    _ => unreachable!("only fatal errors are classified as pool errors"),
                }
                true
            }
            TransactionValidationOutcome::Invalid(_, error) => {
                let Some(TempoPoolTransactionError::Evm(error)) =
                    error.downcast_other_ref::<TempoPoolTransactionError>()
                else {
                    panic!("unexpected rejection: {error:?}");
                };
                assert_eq!(error, &expected);
                false
            }
            result => panic!("unexpected classification: {result:?}"),
        };
        assert_eq!(evm.ext().resolved_fee_token, None);
        assert_eq!(evm.ext().key_expiry, None);
        fatal
    }
}
