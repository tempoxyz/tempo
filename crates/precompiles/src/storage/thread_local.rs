use alloy::{
    primitives::{Address, B256, Bytes, LogData, U256},
    sol_types::SolInterface,
};
use evm2::{
    Evm, EvmTypes,
    evm::{AccountInfo, StateCheckpoint, precompile::PrecompileOutput},
    interpreter::GasTracker,
    precompiles::{PrecompileError, PrecompileResult},
    version::GasParams,
};
use std::{
    cell::{Cell, RefCell},
    ptr,
    sync::Arc,
};
use tempo_chainspec::{hardfork::TempoHardfork, zone_verifier::PcrPolicy};
use tempo_primitives::{TempoBlockEnv, TempoBlockExt, TempoEvmKind};

use crate::{
    error::{IntoPrecompileResult, Result, TempoPrecompileError},
    storage::{
        CallOutcome, ConfigCommitmentWriteGas, PrecompileStorageProvider, StorageActions,
        evm::{EvmPrecompileStorageProvider, EvmStorageExt},
    },
};

thread_local! {
    /// The provider of the innermost [`StorageCtx::enter`] running on this thread, or null outside
    /// one.
    static STORAGE: Cell<*const ActiveStorage> = const { Cell::new(ptr::null()) };
}

/// The provider installed by [`StorageCtx::enter`]. The `RefCell` rejects re-entrant borrows, such
/// as storage access from inside a [`StorageCtx::with_account_info`] callback.
type ProviderCell = RefCell<&'static mut dyn PrecompileStorageProvider>;

/// Active thread-local storage context installed by [`StorageCtx::enter`].
/// Caches per-context metadata (`spec` and `is_static`) so hot checks avoid
/// `RefCell` borrow tracking and dynamic provider dispatch.
struct ActiveStorage {
    provider: ProviderCell,
    spec: Cell<TempoHardfork>,
    is_static: bool,
}

/// Thread-local storage accessor that implements `PrecompileStorageProvider` without the trait bound.
///
/// This is the only type that exposes access to the thread-local `STORAGE` static.
///
/// # Important
///
/// Since it provides access to the current thread-local storage context, it MUST be used within
/// a `StorageCtx::enter` closure.
///
/// # Sync with `PrecompileStorageProvider`
///
/// This type mirrors `PrecompileStorageProvider` methods but with split mutability:
/// - Read operations (staticcall) take `&self`
/// - Write operations take `&mut self`
#[derive(Debug, Default, Clone, Copy)]
pub struct StorageCtx;

impl StorageCtx {
    /// Enter storage context. All storage operations must happen within the closure.
    ///
    /// # IMPORTANT
    ///
    /// The caller must ensure that:
    /// 1. Only one `enter` call is active at a time, in the same thread. The exception is a
    ///    callee of [`StorageCtx::call`], which enters its own context while the caller waits.
    /// 2. If multiple storage providers are instantiated in parallel threads,
    ///    they CANNOT point to the same storage addresses.
    pub fn enter<S, R>(storage: &mut S, f: impl FnOnce() -> R) -> R
    where
        S: PrecompileStorageProvider,
    {
        /// Puts back the provider of the enclosing `enter`, also when `f` unwinds.
        struct Restore(*const ActiveStorage);
        impl Drop for Restore {
            fn drop(&mut self) {
                STORAGE.set(self.0);
            }
        }

        // SAFETY: the `'static` lifetime never escapes this call: `cell` is reachable only through
        // `STORAGE`, and `_restore` unlinks it before `cell` is dropped, also on unwind.
        let spec = storage.spec();
        let is_static = storage.is_static();
        let storage: &mut dyn PrecompileStorageProvider = storage;
        let storage_static: &mut (dyn PrecompileStorageProvider + 'static) =
            unsafe { std::mem::transmute(storage) };
        let active = ActiveStorage {
            provider: RefCell::new(storage_static),
            spec: Cell::new(spec),
            is_static,
        };
        let _restore = Restore(STORAGE.replace(&active));
        f()
    }

    /// Returns the provider of the innermost running `enter`, or `None` outside one.
    #[inline]
    fn current<'a>() -> Option<&'a ActiveStorage> {
        // SAFETY: a non-null pointer was set by an `enter` call that is still running on this
        // thread (`Restore` resets it before the cell is dropped), and callers use the reference only
        // within their own call, which ends before that `enter` does.
        unsafe { STORAGE.get().as_ref() }
    }

    /// Execute an infallible function with access to the current thread-local storage provider.
    ///
    /// # Panics
    /// Panics if no storage context is set.
    #[inline]
    fn with_storage<F, R>(f: F) -> R
    where
        F: FnOnce(&mut dyn PrecompileStorageProvider) -> R,
    {
        let active =
            Self::current().expect("No storage context. 'StorageCtx::enter' must be called first");
        // Holding the guard prevents re-entrant borrows.
        let mut guard = active.provider.borrow_mut();
        f(&mut **guard)
    }

    /// Execute a (fallible) function with access to the current thread-local storage provider.
    #[inline]
    fn try_with_storage<F, R>(f: F) -> Result<R>
    where
        F: FnOnce(&mut dyn PrecompileStorageProvider) -> Result<R>,
    {
        let Some(active) = Self::current() else {
            return Err(TempoPrecompileError::Fatal(
                "No storage context. 'StorageCtx::enter' must be called first".to_string(),
            ));
        };
        // Holding the guard prevents re-entrant borrows.
        let mut guard = active.provider.borrow_mut();
        f(&mut **guard)
    }

    // `PrecompileStorageProvider` methods (with modified mutability for read-only methods)

    /// Executes a closure with access to the account info, returning the closure's result.
    ///
    /// This is an ergonomic wrapper that flattens the Result, avoiding double `?`.
    #[inline]
    pub fn with_account_info<T>(
        &self,
        address: Address,
        mut f: impl FnMut(&AccountInfo) -> Result<T>,
    ) -> Result<T> {
        let mut result: Option<Result<T>> = None;
        Self::try_with_storage(|s| {
            s.with_account_info(address, &mut |info| {
                result = Some(f(info));
            })
        })?;
        result.unwrap()
    }

    /// Returns whether the account at `address` has non-empty bytecode, charging normal
    /// account-access gas.
    #[inline]
    pub fn has_code(&self, address: Address) -> Result<bool> {
        Self::try_with_storage(|s| s.has_code(address))
    }

    /// Reads the already-warm execution caller without charging account access twice.
    pub(crate) fn with_warm_caller_info<T>(
        address: Address,
        mut f: impl FnMut(&AccountInfo) -> Result<T>,
    ) -> Result<T> {
        let mut result = None;
        Self::try_with_storage(|s| {
            s.with_warm_caller_info(address, &mut |info| result = Some(f(info)))
        })?;
        result.ok_or_else(|| {
            TempoPrecompileError::Fatal(
                "storage provider did not invoke the account callback".to_string(),
            )
        })?
    }

    /// Returns the chain ID.
    pub fn chain_id(&self) -> u64 {
        Self::with_storage(|s| s.chain_id())
    }

    /// Returns the current block timestamp.
    pub fn timestamp(&self) -> U256 {
        self.with_block_env(|block_env| block_env.timestamp)
    }

    /// Returns the current block beneficiary (coinbase).
    pub fn beneficiary(&self) -> Address {
        self.with_block_env(|block_env| block_env.beneficiary)
    }

    /// Returns the current block number.
    pub fn block_number(&self) -> u64 {
        self.with_block_env(|block_env| block_env.number.saturating_to::<u64>())
    }

    /// Executes a closure with access to the current Tempo block environment.
    pub fn with_block_env<R>(&self, f: impl FnOnce(&TempoBlockEnv) -> R) -> R {
        Self::with_storage(|s| f(s.block_env()))
    }

    /// Returns the epoch containing `height`.
    pub fn epoch(&self, height: u64) -> u64 {
        self.with_block_env(|block_env| block_env.ext.epoch(height))
    }

    /// Sets the bytecode at the given address.
    pub fn set_code(&mut self, address: Address, code: Bytes) -> Result<()> {
        Self::try_with_storage(|s| s.set_code(address, code))
    }

    /// Performs an SLOAD operation (persistent storage read).
    #[inline]
    pub fn sload(&self, address: Address, key: U256) -> Result<U256> {
        Self::try_with_storage(|s| s.sload(address, key))
    }

    /// Performs a TLOAD operation (transient storage read).
    #[inline]
    pub fn tload(&self, address: Address, key: U256) -> Result<U256> {
        Self::try_with_storage(|s| s.tload(address, key))
    }

    /// Performs an SSTORE operation (persistent storage write).
    #[inline]
    pub fn sstore(&mut self, address: Address, key: U256, value: U256) -> Result<()> {
        Self::try_with_storage(|s| s.sstore(address, key, value))
    }

    /// Increments a persistent storage slot by `delta`.
    #[inline]
    pub fn sinc(&mut self, address: Address, key: U256, delta: U256) -> Result<()> {
        Self::try_with_storage(|s| s.sinc(address, key, delta))
    }

    /// Decrements a persistent storage slot by `delta`.
    #[inline]
    pub fn sdec(&mut self, address: Address, key: U256, delta: U256) -> Result<()> {
        Self::try_with_storage(|s| s.sdec(address, key, delta))
    }

    /// Performs a TSTORE operation (transient storage write).
    #[inline]
    pub fn tstore(&mut self, address: Address, key: U256, value: U256) -> Result<()> {
        Self::try_with_storage(|s| s.tstore(address, key, value))
    }

    /// Emits an event from the given contract address.
    #[inline]
    pub fn emit_event(&mut self, address: Address, event: LogData) -> Result<()> {
        Self::try_with_storage(|s| s.emit_event(address, event))
    }

    /// Adds refund to the gas refund counter.
    pub fn refund_gas(&mut self, gas: i64) {
        Self::with_storage(|s| s.refund_gas(gas))
    }

    /// Returns the gas limit for this precompile call.
    pub fn gas_limit(&self) -> u64 {
        Self::with_storage(|s| s.gas_limit())
    }

    /// Returns the gas used so far.
    pub fn gas_used(&self) -> u64 {
        Self::with_storage(|s| s.gas_used())
    }

    /// Returns the net state-creating gas used so far (cold SSTORE zero->non-zero, code deposit).
    pub fn state_gas_used(&self) -> i64 {
        Self::with_storage(|s| s.state_gas_used())
    }

    /// Returns the state gas that was drawn from regular gas because the reservoir was empty
    /// (EIP-8037's `state_gas_from_gas_left`).
    pub fn state_gas_spilled(&self) -> u64 {
        Self::with_storage(|s| s.state_gas_spilled())
    }

    /// Returns the gas refunded so far.
    pub fn gas_refunded(&self) -> i64 {
        Self::with_storage(|s| s.gas_refunded())
    }

    /// Returns the reservoir gas.
    pub fn reservoir(&self) -> u64 {
        Self::with_storage(|s| s.reservoir())
    }

    /// Runs `f` with every SLOAD charged as cold, even for slots already warm, so the gas it uses
    /// does not depend on which slots earlier code touched. With a fixed sequence of reads, the gas
    /// then reveals nothing about which slots were read.
    pub fn with_cold_pricing<R>(&self, f: impl FnOnce() -> R) -> R {
        struct Restore(bool);
        impl Drop for Restore {
            fn drop(&mut self) {
                let previous = self.0;
                StorageCtx::with_storage(|s| s.set_cold_pricing(previous));
            }
        }
        let _restore = Restore(Self::with_storage(|s| s.set_cold_pricing(true)));
        f()
    }

    /// Returns the currently active hardfork.
    #[inline]
    pub fn spec(&self) -> TempoHardfork {
        Self::current()
            .expect("No storage context. 'StorageCtx::enter' must be called first")
            .spec
            .get()
    }

    /// Returns the shared storage-actions recorder for the current storage context.
    pub fn actions(&self) -> StorageActions {
        Self::with_storage(|s| s.storage_actions())
    }

    /// Returns the chain's zone verifier PCRs.
    pub fn zone_verifier_pcrs(&self) -> Arc<PcrPolicy> {
        Self::with_storage(|s| s.zone_verifier_pcrs())
    }

    /// Mirrors `CfgEnv::enable_amsterdam_eip8037`. Used by precompiles to gate the TIP-1016
    /// regular/state gas split independently of the active hardfork.
    pub fn amsterdam_eip8037_enabled(&self) -> bool {
        Self::with_storage(|s| s.amsterdam_eip8037_enabled())
    }

    /// Returns whether the current call context is static.
    #[inline]
    pub fn is_static(&self) -> bool {
        Self::current()
            .expect("No storage context. 'StorageCtx::enter' must be called first")
            .is_static
    }

    /// The precompile this call frame runs, see [`PrecompileStorageProvider::call_frame_address`].
    pub fn call_frame_address(&self) -> Option<Address> {
        Self::with_storage(|s| s.call_frame_address())
    }

    /// Calls `target` from the running precompile, see [`PrecompileStorageProvider::call`].
    ///
    /// A callee that is a Tempo precompile, the caller included, runs in its own storage context
    /// over the same state, so write state before the call and read it again afterwards.
    pub fn call(
        &mut self,
        target: Address,
        input: Bytes,
        gas_limit: u64,
        is_static: bool,
    ) -> Result<CallOutcome> {
        Self::try_with_storage(|s| s.call(target, input, gas_limit, is_static))
    }

    /// Enables or disables TIP-1060 storage-credit accounting for subsequent storage writes.
    pub fn set_tip1060_storage_credits(&mut self, enabled: bool) {
        Self::with_storage(|s| s.set_tip1060_storage_credits(enabled))
    }

    /// Enables or disables minting new TIP-1060 storage credits for subsequent storage clears.
    pub fn set_tip1060_storage_credit_minting(&mut self, enabled: bool) {
        Self::with_storage(|s| s.set_tip1060_storage_credit_minting(enabled))
    }

    /// Returns the kind of EVM this context executes over. See
    /// [`PrecompileStorageProvider::kind`].
    pub fn kind(&self) -> TempoEvmKind {
        Self::with_storage(|s| s.kind())
    }

    /// Creates a journal checkpoint and returns a RAII guard.
    ///
    /// All state mutations after this call will be atomically
    /// reverted if the guard is dropped without calling
    /// [`CheckpointGuard::commit`].
    ///
    /// # Panics
    ///
    /// Panics if no storage context is set.
    pub fn checkpoint(&mut self) -> CheckpointGuard {
        // spec: only available +T1C. Prior to that checkpoints are a no-op.
        let checkpoint = Self::with_storage(|s| {
            if s.spec().is_t1c() {
                Some(s.checkpoint())
            } else {
                None
            }
        });

        CheckpointGuard { checkpoint }
    }

    /// Deducts gas from the remaining gas and returns an error if insufficient.
    ///
    /// Gas accounting is allowed during static execution and does not grant state-write access,
    /// so callers only need a shared storage context.
    #[inline]
    pub fn deduct_gas(&self, gas: u64) -> Result<()> {
        Self::try_with_storage(|s| s.deduct_gas(gas))
    }

    /// Computes keccak256 and charges the appropriate gas.
    ///
    /// Prefer this over naked `keccak256` to ensure gas is accounted for.
    pub fn keccak256(&self, data: &[u8]) -> Result<B256> {
        Self::try_with_storage(|s| s.keccak256(data))
    }

    /// Recovers the signer address from an ECDSA signature and charges ecrecover gas.
    /// As per [TIP-1004], it only accepts `v` values of `27` or `28` (no `0`/`1` normalization).
    ///
    /// Returns `Ok(None)` on invalid signatures; callers map to domain-specific errors.
    ///
    /// [TIP-1004]: <https://github.com/tempoxyz/tempo/blob/main/tips/tip-1004.md#signature-validation>
    pub fn recover_signer(&self, digest: B256, v: u8, r: B256, s: B256) -> Result<Option<Address>> {
        Self::try_with_storage(|storage| storage.recover_signer(digest, v, r, s))
    }

    /// Returns a successful EVM2 precompile output.
    pub fn success_output(&self, output: Bytes) -> PrecompileOutput {
        PrecompileOutput::new(output)
    }

    /// Returns an ABI-encoded success output.
    pub fn abi_success(&self, output: impl SolInterface) -> PrecompileOutput {
        self.success_output(output.abi_encode().into())
    }

    /// Returns an EVM2 precompile revert.
    pub fn revert_result(&self, output: Bytes) -> PrecompileResult {
        Err(PrecompileError::Revert(output))
    }

    /// Reverts with an ABI-encoded error.
    pub fn abi_revert(&self, error: impl SolInterface) -> PrecompileResult {
        self.revert_result(error.abi_encode().into())
    }

    /// Returns a [`PrecompileResult`] constructed from the given error.
    pub fn error_result(&self, error: impl IntoPrecompileResult) -> PrecompileResult {
        error.into_precompile_result()
    }

    /// Reads the account commitment with normal account-access gas.
    pub fn config_commitment(&self, address: Address) -> Result<B256> {
        Self::try_with_storage(|s| s.config_commitment(address))
    }

    /// Writes an authorized commitment using the provider's account journal.
    pub fn set_config_commitment(
        &mut self,
        address: Address,
        commitment: B256,
        gas: ConfigCommitmentWriteGas,
    ) -> Result<()> {
        Self::try_with_storage(|s| s.set_config_commitment(address, commitment, gas))
    }

    /// Returns whether `address` is a retired root key (TIP-1113): from T14, an address with a
    /// nonzero configuration commitment no longer acts through its own key. Reads the commitment
    /// at call time, so a migration earlier in the block counts.
    pub fn is_retired_root(&self, address: Address) -> Result<bool> {
        Ok(self.spec().is_t14() && !self.config_commitment(address)?.is_zero())
    }
}

/// RAII guard for atomic state mutation batching.
///
/// On drop, automatically reverts all state changes made since the checkpoint
/// unless [`commit`](CheckpointGuard::commit) was called.
///
/// # SPEC
/// Only active +T1C, previously it is a no-op (no checkpoint is created).
///
/// # Examples
///
/// ```ignore
/// let guard = self.storage.checkpoint();
/// self.sstore(addr, key, value)?;  // reverted on drop (T1C+)
/// self.emit_event(...)?;
/// guard.commit();  // finalizes all mutations
/// ```
pub struct CheckpointGuard {
    checkpoint: Option<StateCheckpoint>,
}

impl CheckpointGuard {
    /// Commits all state changes since the checkpoint.
    pub fn commit(mut self) {
        if let Some(cp) = self.checkpoint.take() {
            StorageCtx::with_storage(|s| s.checkpoint_commit(cp));
        }
    }
}

impl Drop for CheckpointGuard {
    fn drop(&mut self) {
        if let Some(cp) = self.checkpoint.take() {
            StorageCtx::with_storage(|s| s.checkpoint_revert(cp));
        }
    }
}

impl StorageCtx {
    /// Enters a storage context backed by a live Tempo EVM.
    pub fn enter_evm<T, R>(evm: &mut Evm<'_, T>, f: impl FnOnce() -> R) -> R
    where
        T: EvmTypes<BlockEnvExt = TempoBlockExt, SpecId = TempoHardfork>,
        T::EvmExt: EvmStorageExt,
    {
        let mut gas = GasTracker::new(u64::MAX);
        Self::enter_evm_with_gas_tracker(evm, &mut gas, true, None, f)
    }

    /// Enters EVM-backed storage with TIP-1060 accounting disabled.
    ///
    /// Use when provider gas is not charged, or is charged externally, and the writes must not
    /// mint, consume, or settle storage credits. If those writes create persistent storage, the
    /// external charge must include `STORAGE_CREDIT_VALUE` unless exempt.
    pub fn enter_evm_without_tip1060_accounting<T, R>(
        evm: &mut Evm<'_, T>,
        f: impl FnOnce() -> R,
    ) -> R
    where
        T: EvmTypes<BlockEnvExt = TempoBlockExt, SpecId = TempoHardfork>,
        T::EvmExt: EvmStorageExt,
    {
        let mut gas = GasTracker::new(u64::MAX);
        Self::enter_evm_with_gas_tracker(evm, &mut gas, false, None, f)
    }

    /// Enters EVM-backed storage with bounded regular gas and a state-gas reservoir.
    pub fn enter_evm_with_gas_limit<T, R>(
        evm: &mut Evm<'_, T>,
        gas_limit: u64,
        reservoir: u64,
        f: impl FnOnce() -> R,
    ) -> (R, GasTracker)
    where
        T: EvmTypes<BlockEnvExt = TempoBlockExt, SpecId = TempoHardfork>,
        T::EvmExt: EvmStorageExt,
    {
        let mut gas = GasTracker::new_with_execution_gas_and_reservoir(gas_limit, reservoir);
        let result = Self::enter_evm_with_gas_tracker(evm, &mut gas, true, None, f);
        (result, gas)
    }

    /// Enters EVM-backed storage with TIP-1060 accounting disabled, bounded regular gas, a
    /// state-gas reservoir and an explicit gas parameter table for historical metering
    /// compatibility.
    pub fn enter_evm_without_tip1060_accounting_with_gas_limit_and_gas_params<T, R>(
        evm: &mut Evm<'_, T>,
        gas_limit: u64,
        reservoir: u64,
        gas_params: GasParams,
        f: impl FnOnce() -> R,
    ) -> (R, GasTracker)
    where
        T: EvmTypes<BlockEnvExt = TempoBlockExt, SpecId = TempoHardfork>,
        T::EvmExt: EvmStorageExt,
    {
        let mut gas = GasTracker::new_with_execution_gas_and_reservoir(gas_limit, reservoir);
        let result = Self::enter_evm_with_gas_tracker(evm, &mut gas, false, Some(gas_params), f);
        (result, gas)
    }

    fn enter_evm_with_gas_tracker<T, R>(
        evm: &mut Evm<'_, T>,
        gas: &mut GasTracker,
        tip1060_storage_credits: bool,
        gas_params: Option<GasParams>,
        f: impl FnOnce() -> R,
    ) -> R
    where
        T: EvmTypes<BlockEnvExt = TempoBlockExt, SpecId = TempoHardfork>,
        T::EvmExt: EvmStorageExt,
    {
        let actions = evm.ext().storage_actions();
        let non_creditable_slots = evm.ext().non_creditable_slots();
        let spec = evm.config_spec_id();
        let mut storage = EvmPrecompileStorageProvider::new(evm, gas, spec, false)
            .with_actions(actions)
            .with_non_creditable_slots(non_creditable_slots);
        if let Some(gas_params) = gas_params {
            storage = storage.with_gas_params(gas_params);
        }
        storage.set_tip1060_storage_credits(tip1060_storage_credits);

        // The core logic of setting up thread-local storage is here.
        Self::enter(&mut storage, f)
    }
}

#[cfg(any(test, feature = "test-utils"))]
use crate::storage::hashmap::HashMapStorageProvider;

#[cfg(any(test, feature = "test-utils"))]
impl StorageCtx {
    /// Returns a mutable reference to the underlying `HashMapStorageProvider`.
    ///
    /// NOTE: takes a non-mutable reference because it's internal. The mutability
    /// of the storage operation is determined by the public function.
    #[allow(clippy::mut_from_ref)]
    fn as_hashmap(&self) -> &mut HashMapStorageProvider {
        Self::with_storage(|s| {
            // SAFETY: Test code always uses HashMapStorageProvider.
            // Reference valid for duration of StorageCtx::enter closure.
            unsafe {
                extend_lifetime_mut(
                    &mut *(s as *mut dyn PrecompileStorageProvider as *mut HashMapStorageProvider),
                )
            }
        })
    }

    /// NOTE: assumes storage tests always use the `HashMapStorageProvider`
    pub fn get_account_info(&self, address: Address) -> Option<&AccountInfo> {
        self.as_hashmap().get_account_info(address)
    }

    /// NOTE: assumes storage tests always use the `HashMapStorageProvider`
    pub fn get_events(&self, address: Address) -> &Vec<LogData> {
        self.as_hashmap().get_events(address)
    }

    /// NOTE: assumes storage tests always use the `HashMapStorageProvider`
    pub fn set_nonce(&mut self, address: Address, nonce: u64) {
        self.as_hashmap().set_nonce(address, nonce)
    }

    /// NOTE: assumes storage tests always use the `HashMapStorageProvider`
    pub fn set_timestamp(&mut self, timestamp: U256) {
        self.as_hashmap().set_timestamp(timestamp)
    }

    /// NOTE: assumes storage tests always use the `HashMapStorageProvider`
    pub fn set_beneficiary(&mut self, beneficiary: Address) {
        self.as_hashmap().set_beneficiary(beneficiary)
    }

    /// NOTE: assumes storage tests always use the `HashMapStorageProvider`
    pub fn set_block_number(&mut self, block_number: u64) {
        self.as_hashmap().set_block_number(block_number)
    }

    /// NOTE: assumes storage tests always use the `HashMapStorageProvider`
    pub fn set_spec(&mut self, spec: TempoHardfork) {
        self.as_hashmap().set_spec(spec);
        if let Some(active) = Self::current() {
            active.spec.set(spec);
        }
    }

    /// NOTE: assumes storage tests always use the `HashMapStorageProvider`
    pub fn clear_transient(&mut self) {
        self.as_hashmap().clear_transient()
    }

    /// NOTE: assumes storage tests always use the `HashMapStorageProvider`
    ///
    /// USAGE: `TIP20Setup` clears events of the configured contract when
    /// `apply()` is called only if `clear_events()` was explicitly set.
    pub fn clear_events(&mut self, address: Address) {
        self.as_hashmap().clear_events(address);
    }

    /// NOTE: assumes storage tests always use the `HashMapStorageProvider`
    pub fn counter_sload(&self) -> u64 {
        self.as_hashmap().counter_sload()
    }

    /// NOTE: assumes storage tests always use the `HashMapStorageProvider`
    pub fn counter_sstore(&self) -> u64 {
        self.as_hashmap().counter_sstore()
    }

    /// NOTE: assumes storage tests always use the `HashMapStorageProvider`
    pub fn reset_counters(&mut self) {
        self.as_hashmap().reset_counters()
    }

    /// Checks if a contract at the given address has bytecode deployed.
    pub fn has_bytecode(&self, address: Address) -> Result<bool> {
        self.with_account_info(address, |info| Ok(!info.is_empty_code_hash()))
    }
}

/// Extends the lifetime of a mutable reference: `&'a mut T -> &'b mut T`
///
/// SAFETY: the caller must ensure the reference remains valid for the extended lifetime.
#[cfg(any(test, feature = "test-utils"))]
unsafe fn extend_lifetime_mut<'b, T: ?Sized>(r: &mut T) -> &'b mut T {
    unsafe { &mut *(r as *mut T) }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy::primitives::U256;
    use tempo_chainspec::hardfork::TempoHardfork;

    fn t1c_storage() -> HashMapStorageProvider {
        HashMapStorageProvider::new_with_spec(1, TempoHardfork::T1C)
    }

    #[test]
    #[should_panic(expected = "already borrowed")]
    fn test_reentrant_with_storage_panics() {
        let mut storage = HashMapStorageProvider::new(1);
        StorageCtx::enter(&mut storage, || {
            // first borrow
            StorageCtx::with_storage(|_| {
                // re-entrant call should panic
                StorageCtx::with_storage(|_| ())
            })
        });
    }

    #[test]
    fn test_nested_enter_restores_outer_context() {
        let mut outer = HashMapStorageProvider::new(1);
        let mut inner = HashMapStorageProvider::new(2);
        let ctx = StorageCtx;

        StorageCtx::enter(&mut outer, || {
            assert_eq!(ctx.chain_id(), 1);
            StorageCtx::enter(&mut inner, || assert_eq!(ctx.chain_id(), 2));
            assert_eq!(ctx.chain_id(), 1);
        });

        assert!(matches!(
            ctx.sload(Address::ZERO, U256::ZERO),
            Err(TempoPrecompileError::Fatal(_))
        ));
    }

    #[test]
    fn test_enter_restores_outer_context_after_panic() {
        let mut outer = HashMapStorageProvider::new(1);
        let mut inner = HashMapStorageProvider::new(2);
        let ctx = StorageCtx;

        StorageCtx::enter(&mut outer, || {
            let unwound = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                StorageCtx::enter(&mut inner, || panic!("callee panicked"))
            }));
            assert!(unwound.is_err());
            assert_eq!(ctx.chain_id(), 1);
        });

        let unwound = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            StorageCtx::enter(&mut outer, || panic!("outer panicked"))
        }));
        assert!(unwound.is_err());
        assert!(matches!(
            ctx.sload(Address::ZERO, U256::ZERO),
            Err(TempoPrecompileError::Fatal(_))
        ));
    }

    #[test]
    #[should_panic(expected = "No storage context")]
    fn test_with_storage_outside_enter_panics() {
        StorageCtx.chain_id();
    }

    #[test]
    fn test_checkpoint_commit_and_revert() {
        let mut storage = t1c_storage();
        let addr = Address::ZERO;
        let key = U256::ONE;

        StorageCtx::enter(&mut storage, || {
            let mut ctx = StorageCtx;

            // commit persists state
            ctx.sstore(addr, key, U256::from(42)).unwrap();
            let guard = ctx.checkpoint();
            ctx.sstore(addr, key, U256::from(99)).unwrap();
            guard.commit();
            assert_eq!(ctx.sload(addr, key).unwrap(), U256::from(99));

            // drop reverts state
            {
                let _guard = ctx.checkpoint();
                ctx.sstore(addr, key, U256::ONE).unwrap();
            }
            assert_eq!(ctx.sload(addr, key).unwrap(), U256::from(99));
        });
    }

    #[test]
    fn test_nested_checkpoints_lifo() {
        let mut storage = t1c_storage();
        let addr = Address::ZERO;
        let key = U256::ONE;

        StorageCtx::enter(&mut storage, || {
            let mut ctx = StorageCtx;
            ctx.sstore(addr, key, U256::from(10)).unwrap();

            // both committed in LIFO order
            let outer = ctx.checkpoint();
            ctx.sstore(addr, key, U256::from(20)).unwrap();
            let inner = ctx.checkpoint();
            ctx.sstore(addr, key, U256::from(30)).unwrap();
            inner.commit();
            outer.commit();
            assert_eq!(ctx.sload(addr, key).unwrap(), U256::from(30));

            // inner reverts, outer commits
            let outer = ctx.checkpoint();
            ctx.sstore(addr, key, U256::from(40)).unwrap();
            {
                let _inner = ctx.checkpoint();
                ctx.sstore(addr, key, U256::from(50)).unwrap();
            }
            outer.commit();
            assert_eq!(ctx.sload(addr, key).unwrap(), U256::from(40));
        });
    }

    #[test]
    #[should_panic(expected = "out-of-order")]
    fn test_nested_checkpoints_out_of_order_commit_panics() {
        let mut storage = t1c_storage();

        StorageCtx::enter(&mut storage, || {
            let mut ctx = StorageCtx;

            let outer = ctx.checkpoint();
            let _inner = ctx.checkpoint();

            // Wrong order: committing outer while inner is still active
            outer.commit();
        });
    }

    #[test]
    fn test_checkpoint_noop_pre_t1c() {
        let mut storage = HashMapStorageProvider::new(1); // default = T0
        let addr = Address::ZERO;
        let key = U256::ONE;

        StorageCtx::enter(&mut storage, || {
            let mut ctx = StorageCtx;

            ctx.sstore(addr, key, U256::from(42)).unwrap();
            {
                let _guard = ctx.checkpoint(); // no-op pre-T1C
                ctx.sstore(addr, key, U256::from(99)).unwrap();
                // drop does nothing — no checkpoint was created
            }
            // state is NOT reverted because checkpoints are disabled pre-T1C
            assert_eq!(ctx.sload(addr, key).unwrap(), U256::from(99));
        });
    }
}
