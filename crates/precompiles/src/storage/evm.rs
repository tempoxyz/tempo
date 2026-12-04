use crate::{
    configurable_account::CONFIGURABLE_ACCOUNT_CODE,
    error::TempoPrecompileError,
    storage::{
        CallOutcome, ConfigCommitmentWriteGas, PrecompileStorageProvider, StorageActions,
        account_config_commitment, actions::StorageAction,
    },
    storage_credits::{NonCreditableSlots, StorageCreditsBackend, sstore_storage_credits},
};
use alloy::primitives::{Address, B256, Bytes, Log, LogData, U256};
use bitflags::bitflags;
use evm2::{
    Evm, EvmFeatures, EvmTypes, ExecutionError, HostError, Version,
    bytecode::Bytecode,
    evm::{
        AccountExtension, AccountInfo, SLoad, SStore, State, StateCheckpoint, StorageSlotHandle,
    },
    interpreter::{GasTracker, Host, InstrStop, MessageExt, MessageKind, gas},
    version::{GasId, GasParams},
};
use std::{
    cell::{Cell, RefCell},
    ops::{Deref, DerefMut},
    rc::Rc,
    sync::Arc,
};
use tempo_chainspec::{hardfork::TempoHardfork, zone_verifier::PcrPolicy};
use tempo_primitives::{
    TempoBlockEnv, TempoBlockExt, TempoEvmKind, account::encode_config_commitment,
};

/// Limit on the nested calls ([`PrecompileStorageProvider::call`]) running at once, each of which
/// recurses on the native stack. Only a hardfork may change it once a precompile makes them.
pub const MAX_NESTED_CALLS: u16 = 8;

/// Production [`PrecompileStorageProvider`] backed by EVM2's live transaction state.
///
/// Wraps [`evm2::evm::State`] and tracks gas consumption for storage operations.
pub struct EvmPrecompileStorageProvider<'evm, 'gas, 'db, T: EvmTypes> {
    evm: &'evm mut Evm<'db, T>,
    version: Version,
    gas_tracker: GasTrackerStorage<'gas>,
    spec: TempoHardfork,
    is_static: bool,
    tip1060_storage_credits_enabled: bool,
    tip1060_storage_credit_minting_enabled: bool,
    non_creditable_slots: Option<Rc<RefCell<NonCreditableSlots>>>,
    /// Recorded storage actions.
    actions: StorageActions,
    /// Charge every SLOAD as cold, so gas does not reveal which slots were already warm.
    cold_pricing: bool,
    /// The precompile call frame that nested calls start from, if the provider serves one.
    frame: Option<Frame>,
    /// Checkpoints taken and not yet committed or reverted, during which nested calls are refused.
    open_checkpoints: u32,
}

impl<'evm, 'gas, 'db, T> EvmPrecompileStorageProvider<'evm, 'gas, 'db, T>
where
    T: EvmTypes<BlockEnvExt = TempoBlockExt>,
    T::EvmExt: EvmStorageExt,
{
    /// Creates a storage provider over EVM2's live state and gas tracker.
    pub fn new(
        evm: &'evm mut Evm<'db, T>,
        gas_tracker: &'gas mut GasTracker,
        spec: TempoHardfork,
        is_static: bool,
    ) -> Self {
        Self::with_gas_tracker(
            evm,
            GasTrackerStorage::Borrowed(gas_tracker),
            spec,
            is_static,
        )
    }

    /// Creates a non-static storage provider with the maximum gas limit.
    pub fn new_max_gas(evm: &'evm mut Evm<'db, T>, spec: TempoHardfork) -> Self {
        Self::with_gas_tracker(
            evm,
            GasTrackerStorage::Owned(GasTracker::new(u64::MAX)),
            spec,
            false,
        )
    }

    fn with_gas_tracker(
        evm: &'evm mut Evm<'db, T>,
        gas_tracker: GasTrackerStorage<'gas>,
        spec: TempoHardfork,
        is_static: bool,
    ) -> Self {
        Self {
            version: *evm.version(),
            evm,
            gas_tracker,
            spec,
            is_static,
            tip1060_storage_credits_enabled: spec.is_t7(),
            tip1060_storage_credit_minting_enabled: true,
            non_creditable_slots: None,
            actions: StorageActions::disabled(),
            cold_pricing: false,
            frame: None,
            open_checkpoints: 0,
        }
    }

    /// Sets the precompile call frame, without which [`PrecompileStorageProvider::call`] fails.
    pub(crate) fn with_frame(mut self, frame: Frame) -> Self {
        self.frame = Some(frame);
        self
    }

    /// Sets the storage actions for this provider.
    pub fn with_actions(mut self, actions: StorageActions) -> Self {
        self.actions = actions;
        self
    }

    /// Overrides the gas parameter table used by this storage provider.
    pub fn with_gas_params(mut self, gas_params: GasParams) -> Self {
        self.version.gas_params = gas_params;
        self
    }

    /// Sets the transaction-local non-creditable clear-slot context for this provider.
    pub fn with_non_creditable_slots(mut self, slots: Rc<RefCell<NonCreditableSlots>>) -> Self {
        self.non_creditable_slots = Some(slots);
        self
    }

    /// Counts a checkpoint as closed by a commit or revert.
    fn close_checkpoint(&mut self) {
        self.open_checkpoints = self
            .open_checkpoints
            .checked_sub(1)
            .expect("every checkpoint commit or revert closes a checkpoint taken earlier");
    }

    /// Replaces the recorded storage actions with an empty buffer, returning the previous actions.
    pub fn take_actions(&self) -> Option<Vec<StorageAction>> {
        self.actions.take()
    }

    /// Replaces the recorded storage actions with the given ones, returning the previous actions.
    pub fn replace_actions(&self, actions: Vec<StorageAction>) -> Option<Vec<StorageAction>> {
        self.actions.replace(actions)
    }

    #[inline]
    fn ensure_not_static(&self) -> Result<(), TempoPrecompileError> {
        match self.is_static {
            false => Ok(()),
            true => Err(TempoPrecompileError::StaticCallNotAllowed),
        }
    }

    #[inline]
    fn deduct_state_gas(&mut self, gas: u64) -> Result<(), TempoPrecompileError> {
        self.gas_tracker.deduct_state_gas(gas)
    }

    /// Performs a raw journaled SLOAD without metering gas or recording a storage action.
    #[inline]
    fn sload_journal(
        &mut self,
        address: Address,
        key: U256,
        skip_cold_load: bool,
    ) -> Result<SLoad, TempoPrecompileError> {
        with_storage_slot(
            self.evm.state_mut(),
            &self.version,
            self.spec,
            address,
            key,
            skip_cold_load,
            |slot, is_cold| {
                Ok(SLoad {
                    value: slot.current(),
                    is_cold,
                    _non_exhaustive: (),
                })
            },
        )
    }

    /// Performs a raw journaled SSTORE without metering gas or recording a storage action.
    #[inline]
    fn sstore_journal(
        &mut self,
        address: Address,
        key: U256,
        value: U256,
        skip_cold_load: bool,
    ) -> Result<SStore, TempoPrecompileError> {
        self.ensure_not_static()?;
        with_storage_slot(
            self.evm.state_mut(),
            &self.version,
            self.spec,
            address,
            key,
            skip_cold_load,
            |mut slot, is_cold| {
                let (original_value, present_value) = slot.write(value);
                Ok(SStore {
                    original_value,
                    present_value,
                    new_value: value,
                    is_cold,
                    _non_exhaustive: (),
                })
            },
        )
    }

    /// Performs a metered precompile SLOAD, optionally recording the storage action.
    #[inline]
    fn sload_inner(
        &mut self,
        address: Address,
        key: U256,
        record: bool,
    ) -> Result<U256, TempoPrecompileError> {
        let skip_cold_load = self
            .gas_tracker
            .charge_sload_before_load(&self.version.gas_params, self.spec)?;

        let result = self.sload_journal(address, key, skip_cold_load)?;
        if record {
            self.actions
                .record(StorageAction::Sload(address, key, result.value));
        }

        self.gas_tracker.charge_sload_after_load(
            &self.version.gas_params,
            self.spec,
            result.is_cold || self.cold_pricing,
        )?;

        Ok(result.value)
    }

    /// Performs a metered precompile SSTORE and records `action` before storage-credit bookkeeping.
    #[inline]
    fn sstore_inner(
        &mut self,
        address: Address,
        key: U256,
        value: U256,
        action: impl FnOnce(&SStore) -> StorageAction,
    ) -> Result<(), TempoPrecompileError> {
        let skip_cold_load = self
            .gas_tracker
            .charge_sstore_before_load(&self.version.gas_params, self.spec)?;

        let result = self.sstore_journal(address, key, value, skip_cold_load)?;
        self.actions.record(action(&result));

        self.charge_sstore_after_write(address, key, &result)
    }

    /// Performs a metered precompile read-modify-write of one slot, writing the value `apply`
    /// computes from the current one, with a single account and slot lookup.
    ///
    /// Charges gas, fails, records storage actions and runs TIP-1060 accounting at the same points
    /// as an unrecorded [`Self::sload_inner`] followed by [`Self::sstore_inner`]. `delta_action`
    /// builds the action recorded for a write that keeps the slot on the same side of zero.
    #[inline]
    fn sdelta_inner(
        &mut self,
        address: Address,
        key: U256,
        apply: impl FnOnce(U256) -> Result<U256, TempoPrecompileError>,
        delta_action: impl FnOnce(U256) -> StorageAction,
    ) -> Result<(), TempoPrecompileError> {
        self.ensure_not_static()?;

        let skip_cold_load = self
            .gas_tracker
            .charge_sload_before_load(&self.version.gas_params, self.spec)?;

        let (result, action) = with_storage_slot(
            self.evm.state_mut(),
            &self.version,
            self.spec,
            address,
            key,
            skip_cold_load,
            |mut slot, is_cold| {
                let current = slot.current();
                self.gas_tracker.charge_sload_after_load(
                    &self.version.gas_params,
                    self.spec,
                    is_cold || self.cold_pricing,
                )?;
                let value = apply(current)?;

                // A write that crosses zero is not recorded as `delta_action`, because it requires
                // special TIP-1060 gas credits accounting.
                let action = if current.is_zero() != value.is_zero() {
                    self.actions
                        .record(StorageAction::Sload(address, key, current));
                    StorageAction::Sstore(address, key, current, value)
                } else {
                    delta_action(current)
                };

                // The slot is already loaded and warm (every Tempo hardfork enables EIP-2929), so
                // no cold load is left to skip.
                self.gas_tracker
                    .charge_sstore_before_load(&self.version.gas_params, self.spec)?;
                let (original_value, present_value) = slot.write(value);
                Ok((
                    SStore {
                        original_value,
                        present_value,
                        new_value: value,
                        is_cold: false,
                        _non_exhaustive: (),
                    },
                    action,
                ))
            },
        )?;
        self.actions.record(action);

        self.charge_sstore_after_write(address, key, &result)
    }

    /// Charges the SSTORE gas due after the slot is written and runs TIP-1060 storage-credit
    /// accounting for the write.
    #[inline]
    fn charge_sstore_after_write(
        &mut self,
        address: Address,
        key: U256,
        result: &SStore,
    ) -> Result<(), TempoPrecompileError> {
        if !self.spec.is_t4() {
            self.deduct_gas(self.version.gas_params.get(GasId::SstoreStatic))?;
        }

        // TIP-1060 (T7+): run the storage credits policy so precompile-driven storage
        // writes honor the same accounting as the opcode-level SSTORE hook.
        if self.tip1060_storage_credits_enabled {
            sstore_storage_credits(self, address, Some(key), result)?
        }

        // dynamic gas
        self.deduct_gas(self.version.gas_params.sstore_dynamic_gas(true, result))?;

        // Track state gas (cold SSTORE zero->non-zero only)
        self.deduct_state_gas(self.version.gas_params.sstore_state_gas(result))?;

        // Native precompile storage did not surface SSTORE refunds before TIP-1016.
        if self.spec.is_t4() {
            self.refund_gas(self.version.gas_params.sstore_refund(true, result));
        }

        Ok(())
    }

    #[inline]
    fn with_loaded_account<R>(
        &mut self,
        address: Address,
        f: impl FnOnce(&AccountInfo, Bytecode) -> R,
    ) -> Result<R, TempoPrecompileError> {
        let additional_cost = self.version.gas_params.cold_account_additional_cost();

        // T4+: pre-charge static gas to avoid cheap useless work.
        let warm_storage_read_cost = self.version.gas_params.get(GasId::WarmStorageReadCost);
        let insufficient_gas_for_cold_load = if self.spec.is_t4() {
            self.deduct_gas(warm_storage_read_cost)?;
            self.gas_tracker.remaining() < additional_cost
        } else {
            false
        };

        let mut account = self
            .evm
            .state_mut()
            .account_with_skip(&address, insufficient_gas_for_cold_load)?;
        let is_cold = self.version.feature(EvmFeatures::EIP2929) && account.warm();

        if !self.spec.is_t4() {
            self.gas_tracker.deduct_gas(warm_storage_read_cost)?;
        }

        if is_cold {
            self.gas_tracker.deduct_gas(additional_cost)?;
        }

        let code = account.load_code()?;

        let default = AccountInfo::default();
        Ok(f(account.get().unwrap_or(&default), code))
    }
}

impl<T> StorageCreditsBackend for EvmPrecompileStorageProvider<'_, '_, '_, T>
where
    T: EvmTypes<BlockEnvExt = TempoBlockExt>,
    T::EvmExt: EvmStorageExt,
{
    type Error = TempoPrecompileError;

    #[inline]
    fn gas_params(&self) -> &GasParams {
        &self.version.gas_params
    }

    #[inline]
    fn gas_tracker(&mut self) -> &mut GasTracker {
        &mut self.gas_tracker
    }

    #[inline]
    fn sload(
        &mut self,
        address: Address,
        key: U256,
        skip_cold_load: bool,
    ) -> Result<SLoad, Self::Error> {
        let value = self.sload_journal(address, key, skip_cold_load)?;
        self.actions
            .record_always(StorageAction::Sload(address, key, value.value));
        Ok(value)
    }

    #[inline]
    fn sstore(
        &mut self,
        address: Address,
        key: U256,
        value: U256,
        skip_cold_load: bool,
    ) -> Result<SstoreTransitionFlags, Self::Error> {
        let result = self.sstore_journal(address, key, value, skip_cold_load)?;
        self.actions.record_always(StorageAction::Sstore(
            address,
            key,
            result.present_value,
            value,
        ));
        Ok(result.into())
    }

    #[inline]
    fn tload(&mut self, address: Address, key: U256) -> U256 {
        self.evm.state_mut().tload(&address, &key)
    }

    #[inline]
    fn tstore(&mut self, address: Address, key: U256, value: U256) -> Result<(), Self::Error> {
        self.ensure_not_static()?;
        self.evm.state_mut().tstore(&address, &key, &value);
        Ok(())
    }

    #[inline]
    fn is_non_creditable_slot(&mut self, owner: Address, key: U256) -> bool {
        self.non_creditable_slots
            .as_ref()
            .is_some_and(|slots| slots.borrow().is_non_creditable_slot(owner, key))
    }

    #[inline]
    fn tip1060_storage_credit_minting_enabled(&self) -> bool {
        self.tip1060_storage_credit_minting_enabled
    }
}

impl<T> PrecompileStorageProvider for EvmPrecompileStorageProvider<'_, '_, '_, T>
where
    T: EvmTypes<BlockEnvExt = TempoBlockExt>,
    T::EvmExt: EvmStorageExt,
{
    fn chain_id(&self) -> u64 {
        self.version.chain_id
    }

    fn block_env(&self) -> &TempoBlockEnv {
        self.evm.block()
    }

    #[inline]
    fn set_code(&mut self, address: Address, code: Bytes) -> Result<(), TempoPrecompileError> {
        self.ensure_not_static()?;
        let code = Bytecode::new_raw(code);
        let code_len = code.len();
        self.deduct_gas(
            self.version
                .gas_params
                .get(GasId::CodeDepositCost)
                .saturating_mul(code_len as u64),
        )?;

        // Track state gas for code deposit
        self.deduct_state_gas(self.version.gas_params.code_deposit_state_gas(code_len))?;

        let was_empty = {
            let mut account = self.evm.state_mut().account(&address)?;
            account.warm();
            let was_empty = account.get().is_none_or(AccountInfo::is_empty);
            account.set_code_slow(code);
            was_empty
        };

        // TIP-1016: charge TIP20 deployments as CREATE.
        if self.version.feature(EvmFeatures::EIP8037) && was_empty {
            self.deduct_gas(self.version.gas_params.get(GasId::Create))?;
            self.deduct_state_gas(self.version.gas_params.create_state_gas())?;
            self.deduct_gas(
                self.version
                    .gas_params
                    .keccak256_word_cost(code_len.div_ceil(32)),
            )?;
        }

        Ok(())
    }

    #[inline]
    fn with_account_info(
        &mut self,
        address: Address,
        f: &mut dyn FnMut(&AccountInfo),
    ) -> Result<(), TempoPrecompileError> {
        self.with_loaded_account(address, |info, _| f(info))
    }

    fn with_warm_caller_info(
        &mut self,
        address: Address,
        f: &mut dyn FnMut(&AccountInfo),
    ) -> Result<(), TempoPrecompileError> {
        // The provider has no transaction origin; the caller check is the call site's.
        let account = self
            .evm
            .state_mut()
            .account_with_skip(&address, true)
            .map_err(|error| {
                TempoPrecompileError::Fatal(format!(
                    "caller account must already be warm: {error:?}"
                ))
            })?;
        let default = AccountInfo::default();
        f(account.get().unwrap_or(&default));
        Ok(())
    }

    #[inline]
    fn sstore(
        &mut self,
        address: Address,
        key: U256,
        value: U256,
    ) -> Result<(), TempoPrecompileError> {
        self.ensure_not_static()?;

        self.sstore_inner(address, key, value, |result| {
            StorageAction::Sstore(address, key, result.present_value, value)
        })
    }

    #[inline]
    fn sinc(
        &mut self,
        address: Address,
        key: U256,
        delta: U256,
    ) -> Result<(), TempoPrecompileError> {
        self.sdelta_inner(
            address,
            key,
            |current| {
                current
                    .checked_add(delta)
                    .ok_or_else(TempoPrecompileError::under_overflow)
            },
            |current| StorageAction::Sinc(address, key, current, delta),
        )
    }

    #[inline]
    fn sdec(
        &mut self,
        address: Address,
        key: U256,
        delta: U256,
    ) -> Result<(), TempoPrecompileError> {
        self.sdelta_inner(
            address,
            key,
            |current| {
                current
                    .checked_sub(delta)
                    .ok_or_else(|| TempoPrecompileError::storage_delta_underflow(current))
            },
            |current| StorageAction::Sdec(address, key, current, delta),
        )
    }

    #[inline]
    fn tstore(
        &mut self,
        address: Address,
        key: U256,
        value: U256,
    ) -> Result<(), TempoPrecompileError> {
        self.ensure_not_static()?;

        self.deduct_gas(self.version.gas_params.get(GasId::WarmStorageReadCost))?;
        self.evm.state_mut().tstore(&address, &key, &value);
        Ok(())
    }

    #[inline]
    fn emit_event(&mut self, address: Address, event: LogData) -> Result<(), TempoPrecompileError> {
        self.ensure_not_static()?;

        self.deduct_gas(
            u64::from(gas::LOG).saturating_add(
                self.version
                    .gas_params
                    .log_cost(event.topics().len() as u8, event.data.len()),
            ),
        )?;

        self.evm.log(Log {
            address,
            data: event,
        });
        Ok(())
    }

    #[inline]
    fn sload(&mut self, address: Address, key: U256) -> Result<U256, TempoPrecompileError> {
        self.sload_inner(address, key, true)
    }

    #[inline]
    fn tload(&mut self, address: Address, key: U256) -> Result<U256, TempoPrecompileError> {
        self.deduct_gas(self.version.gas_params.get(GasId::WarmStorageReadCost))?;
        Ok(self.evm.state_mut().tload(&address, &key))
    }

    #[inline]
    fn deduct_gas(&mut self, gas: u64) -> Result<(), TempoPrecompileError> {
        self.gas_tracker.deduct_gas(gas)
    }

    #[inline]
    fn refund_gas(&mut self, gas: i64) {
        self.gas_tracker.record_refund(gas);
    }

    #[inline]
    fn gas_limit(&self) -> u64 {
        self.gas_tracker.limit()
    }

    #[inline]
    fn gas_used(&self) -> u64 {
        self.gas_tracker.spent()
    }

    #[inline]
    fn state_gas_used(&self) -> i64 {
        self.gas_tracker.state_gas_spent()
    }

    #[inline]
    fn state_gas_spilled(&self) -> u64 {
        self.gas_tracker.state_gas_spilled()
    }

    #[inline]
    fn gas_refunded(&self) -> i64 {
        self.gas_tracker.refunded()
    }

    #[inline]
    fn reservoir(&self) -> u64 {
        self.gas_tracker.reservoir()
    }

    #[inline]
    fn spec(&self) -> TempoHardfork {
        self.spec
    }

    #[inline]
    fn storage_actions(&self) -> StorageActions {
        self.actions.clone()
    }

    #[inline]
    fn amsterdam_eip8037_enabled(&self) -> bool {
        self.version.feature(EvmFeatures::EIP8037)
    }

    #[inline]
    fn is_static(&self) -> bool {
        self.is_static
    }

    fn set_cold_pricing(&mut self, enabled: bool) -> bool {
        core::mem::replace(&mut self.cold_pricing, enabled)
    }

    fn call_frame_address(&self) -> Option<Address> {
        self.frame.as_ref().map(|frame| frame.address)
    }

    fn call(
        &mut self,
        target: Address,
        input: Bytes,
        gas_limit: u64,
        is_static: bool,
    ) -> Result<CallOutcome, TempoPrecompileError> {
        // A refusal fails the precompile call: as a failed callee, it would let whoever nests the
        // calls pick the path the precompile takes. Inside a checkpoint, a revert would roll back a
        // successful callee's state but not the gas and refund it merged, so calls are refused
        // there: like the EVM, only a whole frame reverts after a call.
        let frame = match &self.frame {
            Some(frame)
                if self.open_checkpoints == 0 && frame.nested_calls.get() < MAX_NESTED_CALLS =>
            {
                frame.clone()
            }
            _ => return Err(TempoPrecompileError::NestedCallUnavailable),
        };
        // The callee's storage accesses are not recorded as storage actions.
        self.actions.mark_unreplayable();

        let mut message = MessageExt {
            kind: if is_static {
                MessageKind::StaticCall
            } else {
                MessageKind::Call
            },
            // The EVM runs no frame past its call depth limit, so this cannot overflow.
            depth: frame.depth + 1,
            gas_limit,
            destination: target,
            call_target: target,
            caller: frame.address,
            input: input.into(),
            caller_is_static: self.is_static,
            ..Default::default()
        };
        frame.nested_calls.set(frame.nested_calls.get() + 1);
        let running = RunningNestedCall(frame.nested_calls);
        // Charges and forwards gas as `CALL` does, and rolls back a failed callee.
        let result = self.evm.execute_call(&mut self.gas_tracker, &mut message);
        drop(running);
        let result = result.map_err(|error| match error {
            HostError::Halt(stop) if stop.is_fatal() => {
                TempoPrecompileError::Fatal(format!("nested call stopped fatally: {stop:?}"))
            }
            HostError::Halt(stop) if stop.is_out_of_gas() => TempoPrecompileError::OutOfGas,
            HostError::Halt(
                InstrStop::StateChangeDuringStaticCall | InstrStop::CallNotAllowedInsideStatic,
            ) => TempoPrecompileError::StaticCallNotAllowed,
            HostError::Halt(stop) => TempoPrecompileError::NestedCallHalted(stop),
            HostError::Execution(ExecutionError::Database(error)) => {
                TempoPrecompileError::Database(error)
            }
            HostError::Execution(ExecutionError::Fatal(error)) => {
                TempoPrecompileError::Fatal(error.to_string())
            }
        })?;
        if !result.is_success() {
            return Ok(CallOutcome::Failure(result.output));
        }
        Ok(CallOutcome::Success(result.output))
    }

    #[inline]
    fn checkpoint(&mut self) -> StateCheckpoint {
        self.open_checkpoints += 1;
        self.evm.state_mut().checkpoint()
    }

    #[inline]
    fn checkpoint_commit(&mut self, _checkpoint: StateCheckpoint) {
        self.close_checkpoint();
    }

    #[inline]
    fn checkpoint_revert(&mut self, checkpoint: StateCheckpoint) {
        self.close_checkpoint();
        self.evm
            .state_mut()
            .rollback(checkpoint, self.version.features);
    }

    #[inline]
    fn set_tip1060_storage_credits(&mut self, enabled: bool) {
        self.tip1060_storage_credits_enabled = enabled && self.spec.is_t7();
    }

    #[inline]
    fn set_tip1060_storage_credit_minting(&mut self, enabled: bool) {
        self.tip1060_storage_credit_minting_enabled = enabled;
    }

    #[inline]
    fn kind(&self) -> TempoEvmKind {
        self.evm.ext().kind()
    }

    #[inline]
    fn zone_verifier_pcrs(&self) -> Arc<PcrPolicy> {
        self.evm.ext().zone_verifier_pcrs()
    }

    #[inline]
    fn config_commitment(&mut self, address: Address) -> Result<B256, TempoPrecompileError> {
        let spec = self.spec;
        self.with_loaded_account(address, |info, _| account_config_commitment(info, spec))?
    }

    fn set_config_commitment(
        &mut self,
        address: Address,
        commitment: B256,
        gas: ConfigCommitmentWriteGas,
    ) -> Result<(), TempoPrecompileError> {
        // Reject before any read or gas charge, so a rejected write is never charged.
        if !self.spec.is_t14() || self.is_static || commitment.is_zero() {
            return Err(TempoPrecompileError::InvalidConfigCommitmentWrite);
        }
        self.deduct_gas(gas.static_cost())?;
        // The authorization read already charged account access (or was intrinsic).
        let spec = self.spec;
        let (previous, creates_account) = {
            let account = self.evm.state_mut().account(&address)?;
            match account.get() {
                Some(info) => (account_config_commitment(info, spec)?, info.is_empty()),
                None => (B256::ZERO, true),
            }
        };
        self.deduct_gas(gas.dynamic_cost(previous, &self.version.gas_params)?)?;
        self.deduct_state_gas(gas.state_cost(previous, &self.version.gas_params))?;
        // The write makes an empty account permanent; an intrinsic write was priced with the
        // transaction, creation included.
        if creates_account && gas == ConfigCommitmentWriteGas::Precompile {
            self.deduct_gas(self.version.gas_params.get(GasId::NewAccountCost))?;
            self.deduct_state_gas(self.version.gas_params.new_account_state_gas())?;
        }
        let mut account = self.evm.state_mut().account(&address)?;
        if previous.is_zero() {
            // Registration and migration pay for the commitment write, including this marker.
            account.set_code_slow(Bytecode::new_raw(CONFIGURABLE_ACCOUNT_CODE));
        }
        account.set_extension(AccountExtension::from(encode_config_commitment(commitment)));
        self.actions.record_always(StorageAction::ConfigCommitment(
            address, previous, commitment,
        ));
        Ok(())
    }
}

/// Extension state required by an EVM-backed precompile storage context.
pub trait EvmStorageExt {
    /// Returns the storage action recorder.
    fn storage_actions(&self) -> StorageActions;

    /// Returns the transaction-local non-creditable slots.
    fn non_creditable_slots(&self) -> Rc<RefCell<NonCreditableSlots>>;

    /// Returns the kind of the EVM, whose rules every storage context over it follows.
    fn kind(&self) -> TempoEvmKind;

    /// Returns the chain's zone verifier PCRs.
    fn zone_verifier_pcrs(&self) -> Arc<PcrPolicy>;
}

bitflags! {
    /// SSTORE transition flags that drive gas/refund accounting.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct SstoreTransitionFlags: u8 {
        /// The slot's transaction-start value is zero.
        const ORIGINAL_ZERO = 1 << 0;
        /// The slot's pre-SSTORE value is zero.
        const PRESENT_ZERO = 1 << 1;
        /// The slot's post-SSTORE value is zero.
        const NEW_ZERO = 1 << 2;
        /// The slot's transaction-start value equals its pre-SSTORE value.
        const ORIGINAL_EQ_PRESENT = 1 << 3;
        /// The slot's transaction-start value equals its post-SSTORE value.
        const ORIGINAL_EQ_NEW = 1 << 4;
        /// The slot's pre-SSTORE current value equals its post-SSTORE value.
        const PRESENT_EQ_NEW = 1 << 5;
    }
}

impl SstoreTransitionFlags {
    /// Computes the SSTORE transition flags from the values that drive gas/refund accounting.
    pub fn from_values(original: U256, present: U256, new: U256) -> Self {
        let mut flags = Self::empty();

        if original.is_zero() {
            flags |= Self::ORIGINAL_ZERO;
        }
        if present.is_zero() {
            flags |= Self::PRESENT_ZERO;
        }
        if new.is_zero() {
            flags |= Self::NEW_ZERO;
        }
        if original == present {
            flags |= Self::ORIGINAL_EQ_PRESENT;
        }
        if original == new {
            flags |= Self::ORIGINAL_EQ_NEW;
        }
        if present == new {
            flags |= Self::PRESENT_EQ_NEW;
        }

        flags
    }

    /// Returns whether the write changes slot occupancy.
    pub fn crosses_zero_boundary(&self) -> bool {
        self.contains(Self::PRESENT_ZERO) != self.contains(Self::NEW_ZERO)
    }

    /// Returns whether the write creates an occupied slot.
    pub fn is_zero_to_nonzero(&self) -> bool {
        self.contains(Self::PRESENT_ZERO) && !self.contains(Self::NEW_ZERO)
    }

    /// Returns whether the write clears an occupied slot.
    pub fn is_nonzero_to_zero(&self) -> bool {
        !self.contains(Self::PRESENT_ZERO) && self.contains(Self::NEW_ZERO)
    }

    /// Returns whether the write changes the present value.
    pub fn changes_present(&self) -> bool {
        !self.contains(Self::PRESENT_EQ_NEW)
    }

    /// Returns whether this slot is still clean before the write.
    ///
    /// In EVM SSTORE terminology, "clean" means the transaction has not changed
    /// the slot yet, so the transaction-start value (`original`) still equals
    /// the current pre-write value (`present`).
    pub fn is_original_eq_present(&self) -> bool {
        self.contains(Self::ORIGINAL_EQ_PRESENT)
    }

    /// Returns whether the warm clean-update SSTORE cost applies.
    ///
    /// This is the `present != new && original == present` case: the write
    /// changes a slot for the first time in the transaction. Dirty writes
    /// (`original != present`) use different SSTORE accounting and do not pay
    /// this clean-update charge again.
    pub fn charges_clean_update(&self) -> bool {
        self.changes_present() && self.is_original_eq_present()
    }
}

impl From<&SStore> for SstoreTransitionFlags {
    fn from(result: &SStore) -> Self {
        Self::from_values(
            result.original_value,
            result.present_value,
            result.new_value,
        )
    }
}

impl From<SStore> for SstoreTransitionFlags {
    fn from(result: SStore) -> Self {
        Self::from(&result)
    }
}

/// The precompile call frame an [`EvmPrecompileStorageProvider`] serves.
#[derive(Debug, Clone)]
pub(crate) struct Frame {
    /// The precompile's address, which its callees see as their caller.
    pub(crate) address: Address,
    /// The precompile's call depth.
    pub(crate) depth: u16,
    /// Count of the running nested calls, shared by the frames of a precompile provider.
    pub(crate) nested_calls: Rc<Cell<u16>>,
}

/// Counts a nested call as running until dropped, also when the callee unwinds.
struct RunningNestedCall(Rc<Cell<u16>>);

impl Drop for RunningNestedCall {
    fn drop(&mut self) {
        self.0.set(self.0.get() - 1);
    }
}

enum GasTrackerStorage<'a> {
    Borrowed(&'a mut GasTracker),
    Owned(GasTracker),
}

impl GasTrackerStorage<'_> {
    #[inline]
    fn deduct_gas(&mut self, gas: u64) -> Result<(), TempoPrecompileError> {
        if self.remaining() < gas {
            Err(TempoPrecompileError::OutOfGas)
        } else {
            self.spend(gas).map_err(|_| TempoPrecompileError::OutOfGas)
        }
    }

    #[inline]
    fn deduct_state_gas(&mut self, gas: u64) -> Result<(), TempoPrecompileError> {
        let spill = gas.saturating_sub(self.reservoir());
        if self.remaining() < spill {
            Err(TempoPrecompileError::OutOfGas)
        } else {
            self.spend_state(gas)
                .map_err(|_| TempoPrecompileError::OutOfGas)
        }
    }

    /// Charges the precompile SLOAD gas due before the slot is loaded: from T4 on, the warm read
    /// cost, to avoid cheap useless work.
    ///
    /// Returns whether the gas left can't pay for a cold access, so a cold load must be skipped.
    #[inline]
    fn charge_sload_before_load(
        &mut self,
        gas_params: &GasParams,
        spec: TempoHardfork,
    ) -> Result<bool, TempoPrecompileError> {
        if !spec.is_t4() {
            return Ok(false);
        }
        self.deduct_gas(gas_params.get(GasId::WarmStorageReadCost))?;
        Ok(self.remaining() < gas_params.get(GasId::ColdStorageAdditionalCost))
    }

    /// Charges the precompile SLOAD gas due after the slot is loaded: before T4, the warm read
    /// cost, then the cold access cost when `charge_cold` is set.
    #[inline]
    fn charge_sload_after_load(
        &mut self,
        gas_params: &GasParams,
        spec: TempoHardfork,
        charge_cold: bool,
    ) -> Result<(), TempoPrecompileError> {
        if !spec.is_t4() {
            self.deduct_gas(gas_params.get(GasId::WarmStorageReadCost))?;
        }

        // dynamic gas
        if charge_cold {
            self.deduct_gas(gas_params.get(GasId::ColdStorageAdditionalCost))?;
        }
        Ok(())
    }

    /// Charges the precompile SSTORE gas due before the slot is loaded: from T12 on, the EIP-2200
    /// sentry, and from T4 on, the static cost, to avoid cheap useless work.
    ///
    /// Returns whether the gas left can't pay for a cold access, so a cold load must be skipped.
    #[inline]
    fn charge_sstore_before_load(
        &mut self,
        gas_params: &GasParams,
        spec: TempoHardfork,
    ) -> Result<bool, TempoPrecompileError> {
        // T12+: EIP-2200 sentry. SSTORE fails if the frame only has the call stipend remaining.
        if spec.is_t12() && self.remaining() <= gas_params.get(GasId::CallStipend) {
            return Err(TempoPrecompileError::OutOfGas);
        }

        if !spec.is_t4() {
            return Ok(false);
        }
        self.deduct_gas(gas_params.get(GasId::SstoreStatic))?;
        Ok(self.remaining() < gas_params.get(GasId::ColdStorageAdditionalCost))
    }
}

impl Deref for GasTrackerStorage<'_> {
    type Target = GasTracker;

    #[inline]
    fn deref(&self) -> &Self::Target {
        match self {
            Self::Borrowed(gas_tracker) => gas_tracker,
            Self::Owned(gas_tracker) => gas_tracker,
        }
    }
}

impl DerefMut for GasTrackerStorage<'_> {
    #[inline]
    fn deref_mut(&mut self) -> &mut Self::Target {
        match self {
            Self::Borrowed(gas_tracker) => gas_tracker,
            Self::Owned(gas_tracker) => gas_tracker,
        }
    }
}

/// Loads `key` of `address`'s storage and runs `f` on its slot handle with whether the slot was
/// cold, warming the account and, with EIP-2929, the slot.
///
/// With `skip_cold_load`, a cold slot, and from T15 on a cold account, fails without being loaded.
#[inline(always)]
fn with_storage_slot<R>(
    state: &mut State<'_>,
    version: &Version,
    spec: TempoHardfork,
    address: Address,
    key: U256,
    skip_cold_load: bool,
    f: impl FnOnce(StorageSlotHandle<'_, '_>, bool) -> Result<R, TempoPrecompileError>,
) -> Result<R, TempoPrecompileError> {
    let mut account = state.account_with_skip(&address, skip_cold_load && spec.is_t15())?;
    account.warm();
    let storage = account.storage();
    let (slot, is_cold) = if version.feature(EvmFeatures::EIP2929) {
        storage.into_slot_with_skip_and_warm(key, skip_cold_load)?
    } else {
        (storage.into_slot_with_skip(key, skip_cold_load)?, false)
    };
    f(slot, is_cold)
}

#[cfg(test)]
mod tests {
    use super::{
        EvmPrecompileStorageProvider, EvmStorageExt, Frame, GasTrackerStorage, MAX_NESTED_CALLS,
    };
    use crate::{
        STORAGE_CREDITS_ADDRESS,
        error::TempoPrecompileError,
        storage::{CallOutcome, PrecompileStorageProvider, StorageActions, actions::StorageAction},
        storage_credits::{CreditMode, NonCreditableSlots, StorageCredits, TransientState},
    };
    use alloy::primitives::{
        Address, B256, Bytes, KECCAK256_EMPTY, LogData, U256, bytes, keccak256,
    };
    use alloy_signer::SignerSync;
    use alloy_signer_local::PrivateKeySigner;
    use evm2::{
        BaseEvmConfigSelector, Evm, EvmTypesHost, ExecutionConfig, SpecId, Version,
        bytecode::Bytecode,
        evm::{AccountInfo, InMemoryDB, State, precompile::NoPrecompiles},
        interpreter::GasTracker,
        registry::TxRegistry,
        utils::b256_to_word,
        version::{GasId, GasParams},
    };
    use std::{
        cell::{Cell, RefCell},
        rc::Rc,
        sync::Arc,
    };
    use tempo_chainspec::{
        hardfork::TempoHardfork,
        zone_verifier::{APPROVED_PCRS, PcrPolicy},
    };
    use tempo_primitives::{TempoBlockEnv, TempoBlockExt, TempoEvmKind};
    use test_case::test_case;

    /// The precompile whose call frame the nested-call tests run in.
    const CALLING_PRECOMPILE: Address = Address::repeat_byte(0x7e);
    /// The contract the nested-call tests call.
    const CALLEE: Address = Address::repeat_byte(0xc0);

    struct TestTypes;

    /// Unit-test EVMs without extension state record no storage actions and execute Tempo L1.
    impl EvmStorageExt for () {
        fn storage_actions(&self) -> StorageActions {
            StorageActions::disabled()
        }

        fn non_creditable_slots(&self) -> Rc<RefCell<NonCreditableSlots>> {
            Rc::new(RefCell::new(NonCreditableSlots::empty()))
        }

        fn kind(&self) -> TempoEvmKind {
            TempoEvmKind::L1
        }

        fn zone_verifier_pcrs(&self) -> Arc<PcrPolicy> {
            APPROVED_PCRS.clone()
        }
    }

    impl EvmTypesHost for TestTypes {
        type ConfigSelector = BaseEvmConfigSelector;
        type SpecId = SpecId;
        type Tx = ();
        type EvmExt = ();
        type MessageExt = ();
        type MessageResultExt = ();
        type TxEnvExt = ();
        type TxResultExt = ();
        type BlockEnvExt = TempoBlockExt;
        type Host<'a> = Evm<'a, Self>;
    }

    struct TestEvm {
        evm: Evm<'static, TestTypes>,
        gas_tracker: GasTracker,
        version: Version,
        spec: TempoHardfork,
    }

    impl TestEvm {
        fn new(spec: TempoHardfork) -> Self {
            Self::with_amsterdam(spec, false)
        }

        /// Constructs a [`TestEvm`] with TIP-1016 (EIP-8037) manually enabled.
        ///
        /// Used by tests that exercise TIP-1016 behavior (state gas split, reservoir
        /// accounting). TIP-1016 is otherwise opt-in through EVM2's feature set and
        /// defaults to `false` in production.
        fn new_with_tip1016(spec: TempoHardfork) -> Self {
            Self::with_amsterdam(spec, true)
        }

        fn with_amsterdam(spec: TempoHardfork, amsterdam_eip8037_enabled: bool) -> Self {
            Self::with_database(spec, amsterdam_eip8037_enabled, InMemoryDB::default())
        }

        fn with_storage(spec: TempoHardfork, address: Address, key: U256, value: U256) -> Self {
            let mut database = InMemoryDB::default();
            database.insert_account_info(&address, Default::default());
            database.insert_account_storage(&address, &key, &value);
            Self::with_database(spec, false, database)
        }

        fn with_database(
            spec: TempoHardfork,
            amsterdam_eip8037_enabled: bool,
            database: InMemoryDB,
        ) -> Self {
            let version = tempo_chainspec::gas_params::version(
                SpecId::OSAKA,
                spec,
                amsterdam_eip8037_enabled,
            );
            Self {
                evm: Evm::new_with_execution_config(
                    ExecutionConfig::for_spec_and_version(SpecId::OSAKA, version),
                    SpecId::OSAKA,
                    TempoBlockEnv::default(),
                    TxRegistry::new(),
                    database,
                    NoPrecompiles::default(),
                ),
                gas_tracker: GasTracker::new(u64::MAX),
                version,
                spec,
            }
        }

        fn provider_with_gas_limit(
            &mut self,
            gas_limit: u64,
            reservoir: u64,
        ) -> EvmPrecompileStorageProvider<'_, '_, 'static, TestTypes> {
            self.gas_tracker =
                GasTracker::new_with_execution_gas_and_reservoir(gas_limit, reservoir);
            EvmPrecompileStorageProvider::with_gas_tracker(
                &mut self.evm,
                GasTrackerStorage::Borrowed(&mut self.gas_tracker),
                self.spec,
                false,
            )
        }

        fn provider_with_reservoir(
            &mut self,
            reservoir: u64,
        ) -> EvmPrecompileStorageProvider<'_, '_, 'static, TestTypes> {
            self.provider_with_gas_limit(u64::MAX, reservoir)
        }

        fn provider_max_gas(&mut self) -> EvmPrecompileStorageProvider<'_, '_, 'static, TestTypes> {
            EvmPrecompileStorageProvider::with_gas_tracker(
                &mut self.evm,
                GasTrackerStorage::Owned(GasTracker::new(u64::MAX)),
                self.spec,
                false,
            )
        }

        fn static_provider(&mut self) -> EvmPrecompileStorageProvider<'_, '_, 'static, TestTypes> {
            EvmPrecompileStorageProvider::with_gas_tracker(
                &mut self.evm,
                GasTrackerStorage::Owned(GasTracker::new(u64::MAX)),
                self.spec,
                true,
            )
        }

        fn gas_params(&self) -> GasParams {
            self.version.gas_params
        }

        fn load_account_code(&mut self, address: Address) -> eyre::Result<Bytes> {
            let mut account = self
                .evm
                .state_mut()
                .account(&address)
                .map_err(|code| eyre::eyre!("failed to load account: {code:?}"))?;
            Ok(account
                .load_code()
                .map_err(|code| eyre::eyre!("failed to load account code: {code:?}"))?
                .original_bytes())
        }
    }

    impl Default for TestEvm {
        fn default() -> Self {
            Self::new(TempoHardfork::default())
        }
    }

    #[test]
    fn test_static_provider_mutation_guards() {
        use crate::storage_credits::StorageCreditsBackend;

        let mut evm = TestEvm::default();
        let mut provider = evm.static_provider();

        let (address, key, value) = (Address::ZERO, U256::ZERO, U256::ZERO);
        let results = [
            provider.set_code(address, Bytes::new()),
            PrecompileStorageProvider::sstore(&mut provider, address, key, value),
            PrecompileStorageProvider::tstore(&mut provider, address, key, value),
            StorageCreditsBackend::sstore(&mut provider, address, key, value, false).map(|_| ()),
            StorageCreditsBackend::tstore(&mut provider, address, key, value),
            provider.sinc(address, key, value),
            provider.sdec(address, key, value),
            provider.emit_event(address, LogData::new_unchecked(vec![], bytes!())),
        ];

        assert!(
            results
                .into_iter()
                .all(|result| { result == Err(TempoPrecompileError::StaticCallNotAllowed) })
        );
    }

    #[test]
    fn test_sstore_sload_actions_recording() -> eyre::Result<()> {
        let mut evm = TestEvm::default();
        let addr = Address::random();

        let mut provider = evm
            .provider_max_gas()
            .with_actions(StorageActions::enabled());

        let (k1, v1) = (U256::ONE, U256::from(10));
        let (k2, v2) = (U256::from(2), U256::from(20));
        let v1_new = U256::from(11);

        provider.sstore(addr, k1, v1)?;
        provider.sstore(addr, k2, v2)?;
        let _ = provider.sload(addr, k1)?;
        provider.sstore(addr, k1, v1_new)?;
        let _ = provider.sload(addr, k2)?;
        provider.sinc(addr, k1, U256::from(4))?;
        provider.sdec(addr, k2, U256::from(5))?;

        assert_eq!(
            provider.take_actions(),
            Some(vec![
                StorageAction::Sstore(addr, k1, U256::ZERO, v1),
                StorageAction::Sstore(addr, k2, U256::ZERO, v2),
                StorageAction::Sload(addr, k1, v1),
                StorageAction::Sstore(addr, k1, v1, v1_new),
                StorageAction::Sload(addr, k2, v2),
                StorageAction::Sinc(addr, k1, v1_new, U256::from(4)),
                StorageAction::Sdec(addr, k2, v2, U256::from(5)),
            ])
        );

        Ok(())
    }

    #[test]
    fn test_sstore_sload_actions_recording_disabled_by_default() -> eyre::Result<()> {
        let mut evm = TestEvm::default();
        let mut provider = evm.provider_max_gas();
        let addr = Address::random();
        provider.sstore(addr, U256::ONE, U256::from(100))?;
        let _ = provider.sload(addr, U256::ONE)?;

        assert_eq!(provider.take_actions(), None);

        Ok(())
    }

    #[test]
    fn test_sstore_sload() -> eyre::Result<()> {
        let mut evm = TestEvm::default();
        let mut provider = evm.provider_max_gas();

        let addr = Address::random();
        let key = U256::random();
        let value = U256::random();

        provider.sstore(addr, key, value)?;
        let sload_val = provider.sload(addr, key)?;
        assert_eq!(sload_val, value);
        Ok(())
    }

    #[test]
    fn test_set_code() -> eyre::Result<()> {
        let mut evm = TestEvm::default();
        let mut provider = evm.provider_max_gas();

        let addr = Address::random();
        let code = Bytes::from(vec![0xff]);

        provider.set_code(addr, code.clone())?;
        std::mem::drop(provider);

        let data = evm.load_account_code(addr)?;

        assert_eq!(data, code);
        Ok(())
    }

    #[test]
    fn test_get_account_info() -> eyre::Result<()> {
        let mut evm = TestEvm::default();
        let mut provider = evm.provider_max_gas();

        // Get account info for a new account
        provider.with_account_info(Address::random(), &mut |info| {
            // Should be an empty account
            assert!(info.balance.is_zero());
            assert_eq!(info.nonce, 0);
            assert_eq!(info.code_hash, KECCAK256_EMPTY);
        })?;

        Ok(())
    }

    #[test]
    fn test_failed_account_info_charge_preserves_remaining_gas_before_t4() -> eyre::Result<()> {
        let mut evm = TestEvm::new(TempoHardfork::T1);
        let address = Address::random();
        evm.evm.state_mut().prewarm(&address);

        let warm_storage_read_cost = evm.gas_params().get(GasId::WarmStorageReadCost);
        let mut provider =
            evm.provider_with_gas_limit(warm_storage_read_cost.saturating_sub(10), 0);

        assert_eq!(
            provider.with_account_info(address, &mut |_| {}),
            Err(TempoPrecompileError::OutOfGas)
        );
        assert_eq!(provider.gas_used(), 0);

        Ok(())
    }

    #[test]
    fn test_emit_event() -> eyre::Result<()> {
        let mut evm = TestEvm::default();
        let mut provider = evm.provider_max_gas();

        let topic = B256::with_last_byte(1);
        let data = bytes!(
            "00000000000000000000000000000000000000000000000000000000000000200000000000000000000000000000000000000000000000000000000000000001"
        );

        let log_data = LogData::new_unchecked(vec![topic], data);

        // Should not error even though events can't be emitted from handlers
        provider.emit_event(Address::random(), log_data)?;

        Ok(())
    }

    #[test]
    fn test_multiple_storage_operations() -> eyre::Result<()> {
        let mut evm = TestEvm::default();
        let mut provider = evm.provider_max_gas();
        let address = Address::random();

        // Store multiple values
        for i in 0..10 {
            let key = U256::from(i);
            let value = U256::from(i * 100);
            provider.sstore(address, key, value)?;
        }

        // Verify all values
        for i in 0..10 {
            let key = U256::from(i);
            let expected_value = U256::from(i * 100);
            let loaded_value = provider.sload(address, key)?;
            assert_eq!(loaded_value, expected_value);
        }

        Ok(())
    }

    #[test]
    fn test_sstore_reentrancy_sentry_blocks_dirty_write() -> eyre::Result<()> {
        for spec in [TempoHardfork::T11, TempoHardfork::T12] {
            let mut evm = TestEvm::new(spec);
            let gas_params = evm.version.gas_params;
            let address = Address::random();
            let key = U256::from(42);

            evm.provider_max_gas().sstore(address, key, U256::ONE)?;

            let result = evm
                .provider_with_gas_limit(gas_params.get(GasId::CallStipend), 0)
                .sstore(address, key, U256::from(2));

            let expected = if spec.is_t12() {
                assert_eq!(result, Err(TempoPrecompileError::OutOfGas));
                U256::ONE
            } else {
                result.expect("pre-T12 SSTORE at stipend should preserve historical behavior");
                U256::from(2)
            };

            assert_eq!(
                evm.provider_max_gas().sload(address, key)?,
                expected,
                "failed SSTORE must not mutate storage"
            );
        }

        Ok(())
    }

    #[test]
    fn test_overwrite_storage() -> eyre::Result<()> {
        let mut evm = TestEvm::default();
        let mut provider = evm.provider_max_gas();
        let address = Address::random();
        let key = U256::from(99);

        // Store initial value
        let initial_value = U256::from(111);
        provider.sstore(address, key, initial_value)?;
        assert_eq!(provider.sload(address, key)?, initial_value);

        // Overwrite with new value
        let new_value = U256::from(999);
        provider.sstore(address, key, new_value)?;
        assert_eq!(provider.sload(address, key)?, new_value);

        Ok(())
    }

    #[test]
    fn test_different_addresses() -> eyre::Result<()> {
        let mut evm = TestEvm::default();
        let mut provider = evm.provider_max_gas();
        let (address1, address2) = (Address::random(), Address::random());
        let key = U256::from(42);

        // Store different values at the same key for different addresses
        let value1 = U256::from(100);
        let value2 = U256::from(200);

        provider.sstore(address1, key, value1)?;
        provider.sstore(address2, key, value2)?;

        // Verify values are independent
        assert_eq!(provider.sload(address1, key)?, value1);
        assert_eq!(provider.sload(address2, key)?, value2);

        Ok(())
    }

    #[test]
    fn test_multiple_transient_storage_operations() -> eyre::Result<()> {
        let mut evm = TestEvm::default();
        let mut provider = evm.provider_max_gas();
        let address = Address::random();

        // Store multiple values
        for i in 0..10 {
            let key = U256::from(i);
            let value = U256::from(i * 100);
            provider.tstore(address, key, value)?;
        }

        // Verify all values
        for i in 0..10 {
            let key = U256::from(i);
            let expected_value = U256::from(i * 100);
            let loaded_value = provider.tload(address, key)?;
            assert_eq!(loaded_value, expected_value);
        }

        Ok(())
    }

    #[test]
    fn test_overwrite_transient_storage() -> eyre::Result<()> {
        let mut evm = TestEvm::default();
        let mut provider = evm.provider_max_gas();
        let address = Address::random();
        let key = U256::from(99);

        // Store initial value
        let initial_value = U256::from(111);
        provider.tstore(address, key, initial_value)?;
        assert_eq!(provider.tload(address, key)?, initial_value);

        // Overwrite with new value
        let new_value = U256::from(999);
        provider.tstore(address, key, new_value)?;
        assert_eq!(provider.tload(address, key)?, new_value);

        Ok(())
    }

    #[test]
    fn test_transient_storage_different_addresses() -> eyre::Result<()> {
        let mut evm = TestEvm::default();
        let mut provider = evm.provider_max_gas();
        let (address1, address2) = (Address::random(), Address::random());
        let key = U256::ONE;

        // Store different values at the same key for different addresses
        let value1 = U256::from(100);
        let value2 = U256::from(200);

        provider.tstore(address1, key, value1)?;
        provider.tstore(address2, key, value2)?;

        // Verify values are independent
        assert_eq!(provider.tload(address1, key)?, value1);
        assert_eq!(provider.tload(address2, key)?, value2);

        Ok(())
    }

    #[test]
    fn test_transient_storage_isolation_from_persistent() -> eyre::Result<()> {
        let mut evm = TestEvm::default();
        let mut provider = evm.provider_max_gas();
        let address = Address::random();
        let key = U256::from(123);
        let persistent_value = U256::from(456);
        let transient_value = U256::from(789);

        // Store in persistent storage
        provider.sstore(address, key, persistent_value)?;

        // Store in transient storage with same key
        provider.tstore(address, key, transient_value)?;

        // Verify they are independent
        assert_eq!(provider.sload(address, key)?, persistent_value);
        assert_eq!(provider.tload(address, key)?, transient_value);

        Ok(())
    }

    #[test]
    fn test_keccak256_gas() -> eyre::Result<()> {
        let mut evm = TestEvm::default();
        let mut provider = evm.provider_max_gas();

        // 1 word: KECCAK256(30) + KECCAK256WORD(6) * ceil(11/32) = 36
        assert_eq!(
            provider.keccak256(b"hello world")?,
            keccak256(b"hello world")
        );
        assert_eq!(provider.gas_used(), 36);
        // 2 words: 30 + 6*2 = 42, cumulative = 78
        provider.keccak256(&[0u8; 64])?;
        assert_eq!(provider.gas_used(), 78);
        std::mem::drop(provider);

        // OOG: 30 gas is not enough (needs 36 for 1 word)
        let mut provider = evm.provider_with_gas_limit(30, 0);
        assert!(matches!(
            provider.keccak256(b"hello"),
            Err(TempoPrecompileError::OutOfGas)
        ));

        Ok(())
    }

    #[test]
    fn test_failed_gas_charges_preserve_remaining_gas() -> eyre::Result<()> {
        let mut evm = TestEvm::default();
        let mut provider = evm.provider_with_gas_limit(100, 0);

        assert_eq!(
            provider.deduct_gas(101),
            Err(TempoPrecompileError::OutOfGas)
        );
        assert_eq!(provider.gas_used(), 0);

        provider.deduct_gas(100)?;
        assert_eq!(provider.gas_used(), 100);
        std::mem::drop(provider);

        let mut provider = evm.provider_with_gas_limit(100, 50);
        assert_eq!(
            provider.deduct_state_gas(151),
            Err(TempoPrecompileError::OutOfGas)
        );
        assert_eq!(provider.gas_used(), 0);
        assert_eq!(provider.state_gas_used(), 0);
        assert_eq!(provider.reservoir(), 50);

        provider.deduct_state_gas(150)?;
        assert_eq!(provider.gas_used(), 100);
        assert_eq!(provider.state_gas_used(), 150);
        assert_eq!(provider.reservoir(), 0);
        std::mem::drop(provider);

        let mut provider = evm.provider_with_gas_limit(100, 0);
        assert_eq!(
            crate::storage_credits::StorageCreditsBackend::charge_gas(&mut provider, 101),
            Err(TempoPrecompileError::OutOfGas)
        );
        assert_eq!(provider.gas_used(), 0);

        crate::storage_credits::StorageCreditsBackend::charge_gas(&mut provider, 100)?;
        assert_eq!(provider.gas_used(), 100);

        Ok(())
    }

    #[test]
    fn test_recover_signer_gas() -> eyre::Result<()> {
        let mut evm = TestEvm::default();
        let mut provider = evm.provider_max_gas();

        let signer = PrivateKeySigner::random();
        let digest = keccak256(b"test message");
        let sig = signer.sign_hash_sync(&digest).unwrap();
        let v = u8::from(sig.v()) + 27;
        let r: B256 = sig.r().into();
        let s: B256 = sig.s().into();

        // Invalid v → None, gas still charged
        assert!(
            provider
                .recover_signer(B256::ZERO, 0, B256::ZERO, B256::ZERO)?
                .is_none()
        );
        assert_eq!(provider.gas_used(), crate::ECRECOVER_GAS);

        // Valid signature → correct recovery
        assert_eq!(
            provider.recover_signer(digest, v, r, s)?,
            Some(signer.address())
        );
        assert_eq!(provider.gas_used(), crate::ECRECOVER_GAS * 2);
        std::mem::drop(provider);

        // OOG: 100 gas is not enough (needs 3000)
        let mut provider = evm.provider_with_gas_limit(100, 0);
        assert!(matches!(
            provider.recover_signer(digest, v, r, s),
            Err(TempoPrecompileError::OutOfGas)
        ));

        Ok(())
    }

    #[test]
    fn test_state_gas_used_only_counts_state_creating_ops() -> eyre::Result<()> {
        let mut evm = TestEvm::new_with_tip1016(TempoHardfork::T4);
        let gas_params = evm.gas_params();
        let mut provider = evm.provider_with_reservoir(0);

        let (address, code_address, slot) = (Address::random(), Address::random(), U256::ONE);

        // SLOADs should not add state gas
        provider.sload(address, slot)?;
        assert_eq!(
            provider.state_gas_used(),
            0,
            "SLOAD should not add state gas"
        );
        assert!(provider.gas_used() > 0, "SLOAD should consume regular gas");

        // SSTORE zero->non-zero should add state gas
        let gas_before = provider.gas_used();
        provider.sstore(address, slot, U256::ONE)?;
        let state_gas_after_set = provider.state_gas_used();
        assert_eq!(
            state_gas_after_set, 230_000,
            "SSTORE zero->non-zero should add 230k state gas"
        );
        assert!(
            provider.gas_used() > gas_before,
            "SSTORE should consume gas"
        );

        // SSTORE non-zero->non-zero should NOT add more state gas
        provider.sstore(address, slot, U256::from(2))?;
        assert_eq!(
            provider.state_gas_used(),
            state_gas_after_set,
            "SSTORE non-zero->non-zero should not add state gas"
        );

        // Code deposit should add state gas (2,300 per byte)
        let state_gas_before_code = provider.state_gas_used();
        provider.set_code(code_address, Bytes::from(vec![0xef]))?;
        assert_eq!(
            provider.state_gas_used(),
            state_gas_before_code
                + (gas_params.create_state_gas() + gas_params.code_deposit_state_gas(1)) as i64,
            "set_code(new account, 1 byte) should add CREATE state gas plus 2,300 code deposit state gas"
        );

        Ok(())
    }

    /// Tests that state gas (EIP-8037) is deducted from the reservoir first and
    /// spills into regular gas once the reservoir is exhausted.
    #[test]
    fn test_state_gas_spills_from_reservoir_to_regular_gas() -> eyre::Result<()> {
        let mut evm = TestEvm::new_with_tip1016(TempoHardfork::T4);

        // Reservoir = 500k: enough for 2 full SSTOREs (2 × 230k = 460k)
        // but the 3rd SSTORE (230k) must spill 190k into regular gas.
        let gas_limit = 1_000_000u64;
        let reservoir = 500_000u64;
        let state_gas_per_sstore = 230_000u64;
        let mut provider = evm.provider_with_gas_limit(gas_limit, reservoir);
        let address = Address::random();

        // --- First SSTORE (zero→non-zero): fully covered by reservoir ---
        provider.sstore(address, U256::ONE, U256::from(42))?;

        let regular_gas_per_sstore = provider.gas_used(); // static + dynamic (regular)
        assert_eq!(
            provider.state_gas_used(),
            state_gas_per_sstore as i64,
            "first SSTORE should consume 230k state gas"
        );
        assert_eq!(
            provider.reservoir(),
            reservoir - state_gas_per_sstore,
            "reservoir should decrease by state gas cost"
        );

        // --- Second SSTORE: still fits in remaining reservoir (270k left, need 230k) ---
        provider.sstore(address, U256::from(2), U256::from(43))?;

        assert_eq!(
            provider.state_gas_used(),
            2 * state_gas_per_sstore as i64,
            "two SSTOREs should consume 460k state gas"
        );
        assert_eq!(
            provider.reservoir(),
            reservoir - 2 * state_gas_per_sstore,
            "reservoir should have 40k left after 2 SSTOREs"
        );
        let remaining_reservoir = provider.reservoir(); // 40k
        let regular_gas_before_spill = provider.gas_used();

        // --- Third SSTORE: reservoir insufficient, 190k spills to regular gas ---
        provider.sstore(address, U256::from(3), U256::from(44))?;

        assert_eq!(
            provider.state_gas_used(),
            3 * state_gas_per_sstore as i64,
            "three SSTOREs should consume 690k state gas total"
        );
        assert_eq!(
            provider.reservoir(),
            0,
            "reservoir should be fully exhausted"
        );

        // Regular gas increase = normal sstore cost + spill from reservoir
        let spill = state_gas_per_sstore - remaining_reservoir; // 230k - 40k = 190k
        let expected_regular_after = regular_gas_before_spill + regular_gas_per_sstore + spill;
        assert_eq!(
            provider.gas_used(),
            expected_regular_after,
            "regular gas should include spill of {spill} from exhausted reservoir"
        );

        Ok(())
    }

    #[test]
    fn test_t4_cold_sstore_matches_tip1016_spec() -> eyre::Result<()> {
        let mut evm = TestEvm::new_with_tip1016(TempoHardfork::T4);
        let mut provider = evm.provider_with_reservoir(460_000);

        let (address, cold_slot, warm_slot) = (Address::random(), U256::ONE, U256::from(2));

        provider.sstore(address, cold_slot, U256::ONE)?;
        assert_eq!(
            provider.gas_used(),
            22_200,
            "TIP-1016 cold SSTORE should consume 22,200 regular gas including the retained Berlin cold-slot access charge"
        );
        assert_eq!(
            provider.state_gas_used(),
            230_000,
            "TIP-1016 cold SSTORE should consume 230,000 state gas"
        );

        provider.sload(address, warm_slot)?;
        let gas_before_warm_sstore = provider.gas_used();
        let state_gas_before_warm_sstore = provider.state_gas_used();

        provider.sstore(address, warm_slot, U256::ONE)?;
        assert_eq!(
            provider.gas_used() - gas_before_warm_sstore,
            20_100,
            "TIP-1016 warm zero-to-non-zero SSTORE should consume 20,100 regular gas after the slot is warmed by SLOAD"
        );
        assert_eq!(
            provider.state_gas_used() - state_gas_before_warm_sstore,
            230_000,
            "TIP-1016 warm zero-to-non-zero SSTORE should still consume 230,000 state gas"
        );

        Ok(())
    }

    #[test]
    fn test_t4_set_code_new_account_matches_tip1016_success_path() -> eyre::Result<()> {
        let mut evm = TestEvm::new_with_tip1016(TempoHardfork::T4);
        let gas_params = evm.gas_params();

        let code = Bytes::from(vec![0xef]);
        let expected_state_gas =
            gas_params.create_state_gas() + gas_params.code_deposit_state_gas(code.len());
        let expected_regular_gas = gas_params.get(GasId::Create)
            + gas_params.get(GasId::CodeDepositCost) * code.len() as u64
            + gas_params.keccak256_word_cost(code.len().div_ceil(32));
        let mut provider = evm.provider_with_reservoir(expected_state_gas);

        provider.set_code(Address::random(), code)?;
        assert_eq!(
            provider.gas_used(),
            expected_regular_gas,
            "TIP-1016 CREATE success path should charge CREATE + code deposit"
        );
        assert_eq!(
            provider.state_gas_used(),
            expected_state_gas as i64,
            "set_code on a new account should charge CREATE state gas plus code deposit state gas"
        );

        Ok(())
    }

    #[test]
    fn test_sstore_t4_fork_sufficient_gas() -> eyre::Result<()> {
        // T4 fork sstore/sload with abundant gas: round-trip the value.
        let mut evm = TestEvm::new(TempoHardfork::T4);
        let mut provider = evm.provider_max_gas();

        let address = Address::random();
        let key = U256::from(42);
        let value = U256::from(999);

        provider.sstore(address, key, value)?;
        assert_eq!(provider.sload(address, key)?, value);
        Ok(())
    }

    #[test]
    fn test_sload_t4_fork_sufficient_gas() -> eyre::Result<()> {
        // T4 fork sload with abundant gas: cold then warm reads return the stored value.
        let mut evm = TestEvm::new(TempoHardfork::T4);
        let mut provider = evm.provider_max_gas();

        let address = Address::random();
        let key = U256::from(100);
        let value = U256::from(12345);

        provider.sstore(address, key, value)?;
        assert_eq!(provider.sload(address, key)?, value);
        // second access should hit the warm path
        assert_eq!(provider.sload(address, key)?, value);
        Ok(())
    }

    #[test]
    fn test_with_account_info_t4_fork() -> eyre::Result<()> {
        // T4 fork with_account_info on a fresh account: zero balance/nonce.
        let mut evm = TestEvm::new(TempoHardfork::T4);
        let mut provider = evm.provider_max_gas();

        let mut account_nonce = u64::MAX;
        provider.with_account_info(Address::random(), &mut |info| {
            account_nonce = info.nonce;
            assert!(info.balance.is_zero());
        })?;

        assert_eq!(account_nonce, 0);
        Ok(())
    }

    #[test]
    fn test_sstore_sload_cold_storage_t4() -> eyre::Result<()> {
        // T4 fork cold/warm handling across multiple addresses.
        let mut evm = TestEvm::new(TempoHardfork::T4);
        let mut provider = evm.provider_max_gas();

        let addr1 = Address::random();
        let addr2 = Address::random();
        let key1 = U256::ONE;
        let key2 = U256::from(2);

        // Cold writes
        provider.sstore(addr1, key1, U256::from(100))?;
        provider.sstore(addr2, key2, U256::from(200))?;

        // Warm overwrites
        provider.sstore(addr1, key1, U256::from(110))?;
        provider.sstore(addr2, key2, U256::from(210))?;

        assert_eq!(provider.sload(addr1, key1)?, U256::from(110));
        assert_eq!(provider.sload(addr2, key2)?, U256::from(210));
        Ok(())
    }

    #[test]
    fn test_sstore_insufficient_gas_for_cold_load_t4() -> eyre::Result<()> {
        // T4 fork sstore with a tight gas budget: cold-load cost is skipped when the
        // pre-charged static gas leaves the remaining gas below the cold additional cost.
        let mut evm = TestEvm::new_with_tip1016(TempoHardfork::T4);
        let gas_params = evm.gas_params();

        let static_gas = gas_params.get(GasId::SstoreStatic);
        let dynamic_gas = 25_000u64;
        let gas_limit = static_gas + dynamic_gas;

        // Generous reservoir so T4 state-gas (zero->non-zero) doesn't spill into regular gas.
        let mut provider = evm.provider_with_gas_limit(gas_limit, u64::MAX);

        let initial_gas = provider.gas_used();
        let address = Address::random();
        let key = U256::from(42);
        let value = U256::from(999);

        provider.sstore(address, key, value)?;
        let gas_after_sstore = provider.gas_used();
        assert!(gas_after_sstore > initial_gas, "sstore should consume gas");

        assert_eq!(provider.sload(address, key)?, value);
        assert!(
            provider.gas_used() > gas_after_sstore,
            "sload should consume additional gas"
        );
        Ok(())
    }

    #[test]
    fn test_sload_insufficient_gas_for_cold_load_t4() -> eyre::Result<()> {
        // T4 fork sload succeeds even when remaining gas can't cover the cold-load cost.
        let mut evm = TestEvm::new(TempoHardfork::T4);
        let address = Address::random();
        let key = U256::from(100);
        let value = U256::from(555);

        // Seed storage with abundant gas first.
        {
            let mut provider = evm.provider_max_gas();
            provider.sstore(address, key, value)?;
        }

        let gas_params = evm.gas_params();
        let warm_read_gas = gas_params.get(GasId::WarmStorageReadCost);
        let dynamic_gas = 2_100u64;
        let gas_limit = warm_read_gas + dynamic_gas;

        let mut provider = evm.provider_with_gas_limit(gas_limit, 0);
        let initial_gas = provider.gas_used();

        assert_eq!(provider.sload(address, key)?, value);
        assert!(
            provider.gas_used() > initial_gas,
            "sload should consume gas"
        );
        Ok(())
    }

    #[test]
    fn test_with_account_info_insufficient_gas_for_cold_load_t4() -> eyre::Result<()> {
        // T4 fork with_account_info under a tight gas budget.
        let mut evm = TestEvm::new(TempoHardfork::T4);
        let gas_params = evm.gas_params();

        let static_gas = gas_params.get(GasId::SstoreStatic);
        let gas_limit = static_gas + 10_000u64;

        let mut provider = evm.provider_with_gas_limit(gas_limit, 0);
        let initial_gas = provider.gas_used();

        let mut retrieved_nonce = u64::MAX;
        provider.with_account_info(Address::random(), &mut |info| {
            retrieved_nonce = info.nonce;
        })?;

        assert_eq!(retrieved_nonce, 0);
        assert!(
            provider.gas_used() > initial_gas,
            "with_account_info should consume gas"
        );
        Ok(())
    }

    #[test]
    fn test_multiple_sstore_insufficient_gas_scenarios_t4() -> eyre::Result<()> {
        // T4 fork multiple sstores under a constrained gas budget.
        let mut evm = TestEvm::new_with_tip1016(TempoHardfork::T4);
        let gas_params = evm.gas_params();

        let static_gas = gas_params.get(GasId::SstoreStatic);
        let dynamic_gas = 20_000u64;
        let gas_per_sstore = static_gas + dynamic_gas;
        let gas_limit = gas_per_sstore * 3;

        let mut provider = evm.provider_with_gas_limit(gas_limit, u64::MAX);
        let address = Address::random();
        let mut prev_gas = provider.gas_used();

        for i in 0..3 {
            provider.sstore(address, U256::from(i), U256::from(i * 1000))?;
            let current_gas = provider.gas_used();
            assert!(
                current_gas > prev_gas,
                "each sstore should increase gas usage"
            );
            prev_gas = current_gas;
        }

        for i in 0..3 {
            assert_eq!(
                provider.sload(address, U256::from(i))?,
                U256::from(i * 1000)
            );
        }
        Ok(())
    }

    #[test]
    fn test_checkpoints_commit_and_revert_storage() -> eyre::Result<()> {
        let mut evm = TestEvm::new(TempoHardfork::T4);
        let mut provider = evm.provider_max_gas();
        let address = Address::repeat_byte(0x22);
        let key = U256::from(1);

        provider.sstore(address, key, U256::from(1))?;
        let checkpoint = provider.checkpoint();
        provider.sstore(address, key, U256::from(2))?;
        provider.checkpoint_revert(checkpoint);
        assert_eq!(provider.sload(address, key)?, U256::from(1));

        let checkpoint = provider.checkpoint();
        provider.sstore(address, key, U256::from(3))?;
        provider.checkpoint_commit(checkpoint);
        assert_eq!(provider.sload(address, key)?, U256::from(3));
        Ok(())
    }

    #[test]
    fn test_clearing_storage_mints_a_tip1060_credit() -> eyre::Result<()> {
        let owner = Address::repeat_byte(0x33);
        let key = U256::from(1);
        let mut evm = TestEvm::with_storage(TempoHardfork::T7, owner, key, U256::ONE);
        let mut provider = evm.provider_max_gas();

        assert_eq!(provider.sload(owner, key)?, U256::ONE);
        provider.sstore(owner, key, U256::ZERO)?;
        assert_eq!(
            provider.sload(STORAGE_CREDITS_ADDRESS, StorageCredits::slot(owner))?,
            U256::ONE
        );
        Ok(())
    }

    #[test]
    fn test_tip1060_accounting_can_be_disabled() -> eyre::Result<()> {
        let owner = Address::repeat_byte(0x44);
        let key = U256::from(1);
        let mut evm = TestEvm::with_storage(TempoHardfork::T7, owner, key, U256::ONE);
        let mut provider = evm.provider_max_gas();
        provider.set_tip1060_storage_credits(false);

        provider.sstore(owner, key, U256::ZERO)?;
        assert_eq!(
            provider.sload(STORAGE_CREDITS_ADDRESS, StorageCredits::slot(owner))?,
            U256::ZERO
        );
        Ok(())
    }

    #[test]
    #[ignore = "TIP-1016 mismatch: 0->X->0 refund math does not net to GAS_WARM_ACCESS (100 gas) yet"]
    fn test_t4_sstore_restore_refund_matches_tip1016_spec() -> eyre::Result<()> {
        let mut evm = TestEvm::new(TempoHardfork::T4);
        let mut provider = evm.provider_with_reservoir(230_000);

        let (address, slot) = (Address::random(), U256::ONE);
        provider.sstore(address, slot, U256::ONE)?;
        provider.sstore(address, slot, U256::ZERO)?;
        assert_eq!(provider.gas_refunded(), 247_800);
        let net_gas_after_refund =
            provider.gas_used() as i64 + provider.state_gas_used() - provider.gas_refunded();
        assert_eq!(
            net_gas_after_refund, 100,
            "TIP-1016 says 0->X->0 should net to GAS_WARM_ACCESS (100)"
        );

        Ok(())
    }

    /// The frame of [`CALLING_PRECOMPILE`] as a top-level call, with no nested call running.
    fn frame() -> Frame {
        Frame {
            address: CALLING_PRECOMPILE,
            depth: 0,
            nested_calls: Rc::default(),
        }
    }

    fn evm_with_callee(code: Bytes) -> TestEvm {
        let mut database = InMemoryDB::default();
        database.insert_account_info(
            &CALLEE,
            AccountInfo::default().with_code(Bytecode::new_raw(code)),
        );
        TestEvm::with_database(TempoHardfork::default(), false, database)
    }

    #[test]
    fn test_call_frame_address_reports_the_running_precompile() {
        let mut evm = evm_with_callee(Bytes::new());
        let provider = evm.provider_with_gas_limit(1_000_000, 0);
        assert_eq!(provider.call_frame_address(), None);
        let provider = provider.with_frame(frame());
        assert_eq!(provider.call_frame_address(), Some(CALLING_PRECOMPILE));
    }

    #[test]
    fn test_call_reports_callee_outcome_and_rolls_back_failed_callee() -> eyre::Result<()> {
        let caller = CALLING_PRECOMPILE.into_word();
        // sstore(0, caller); mstore(0, caller); then return(0, 32) | revert(0, 32)
        for (ending, succeeds) in [(0xf3, true), (0xfd, false)] {
            let code = [bytes!("335f55335f5260205f").as_ref(), &[ending]].concat();
            let mut evm = evm_with_callee(code.into());
            let mut provider = evm
                .provider_with_gas_limit(10_000_000, 0)
                .with_frame(frame());

            // The callee sees the precompile as its caller, and keeps its write if it returns.
            let outcome = provider.call(CALLEE, Bytes::new(), u64::MAX, false)?;
            let stored = provider.sload(CALLEE, U256::ZERO)?;
            if succeeds {
                assert_eq!(outcome, CallOutcome::Success(caller.into()));
                assert_eq!(stored, b256_to_word(caller));
            } else {
                assert_eq!(outcome, CallOutcome::Failure(caller.into()));
                assert_eq!(stored, U256::ZERO);
            }
            // Either way the callee returns the gas it did not use.
            assert!(provider.gas_used() < 5_000_000);
        }
        Ok(())
    }

    #[test]
    fn test_call_forwards_capped_gas_that_halting_callee_burns() -> eyre::Result<()> {
        // invalid
        let mut evm = evm_with_callee(bytes!("fe"));
        let gas_params = evm.gas_params();
        let warm_cost = gas_params.get(GasId::WarmStorageReadCost);
        let cold_cost = gas_params.cold_account_additional_cost();
        let gas_limit = 1_000_000;
        let mut provider = evm
            .provider_with_gas_limit(gas_limit, 0)
            .with_frame(frame());

        // Uncapped, the callee gets all but one 64th of what is left after the cold access.
        let outcome = provider.call(CALLEE, Bytes::new(), u64::MAX, false)?;
        assert_eq!(outcome, CallOutcome::Failure(Bytes::new()));
        let kept = (gas_limit - warm_cost - cold_cost) / 64;
        assert_eq!(provider.gas_used(), gas_limit - kept);

        // Capped, it gets `gas_limit`, on top of the now warm access.
        let outcome = provider.call(CALLEE, Bytes::new(), 1_000, false)?;
        assert_eq!(outcome, CallOutcome::Failure(Bytes::new()));
        assert_eq!(provider.gas_used(), gas_limit - kept + warm_cost + 1_000);
        Ok(())
    }

    #[test]
    fn test_call_fails_precompile_when_refused_or_out_of_gas() {
        let mut evm = evm_with_callee(bytes!("00"));
        let gas_params = evm.gas_params();
        let access_cost =
            gas_params.get(GasId::WarmStorageReadCost) + gas_params.cold_account_additional_cost();

        // Without a frame, or with the limit of nested calls running, nothing is charged.
        let limited = Frame {
            nested_calls: Rc::new(Cell::new(MAX_NESTED_CALLS)),
            ..frame()
        };
        for refusing in [None, Some(limited)] {
            let mut provider = evm.provider_with_gas_limit(1_000_000, 0);
            provider.frame = refusing;
            assert_eq!(
                provider.call(CALLEE, Bytes::new(), u64::MAX, false),
                Err(TempoPrecompileError::NestedCallUnavailable)
            );
            assert_eq!(provider.gas_used(), 0);
        }

        // The frame's own charge is an error too, not a callee failure the precompile could ignore.
        let mut provider = evm
            .provider_with_gas_limit(access_cost - 1, 0)
            .with_frame(frame());
        assert_eq!(
            provider.call(CALLEE, Bytes::new(), u64::MAX, false),
            Err(TempoPrecompileError::OutOfGas)
        );
    }

    #[test]
    fn test_call_keeps_static_context() -> eyre::Result<()> {
        // sstore(0, 1); stop
        let mut evm = evm_with_callee(bytes!("60015f5500"));

        // A static frame makes every callee static, whatever the call kind.
        let mut provider = evm.static_provider().with_frame(frame());
        let outcome = provider.call(CALLEE, Bytes::new(), 1_000_000, false)?;
        assert_eq!(outcome, CallOutcome::Failure(Bytes::new()));

        let mut provider = evm
            .provider_with_gas_limit(10_000_000, 0)
            .with_frame(frame());
        let outcome = provider.call(CALLEE, Bytes::new(), 1_000_000, true)?;
        assert_eq!(outcome, CallOutcome::Failure(Bytes::new()));

        let outcome = provider.call(CALLEE, Bytes::new(), 1_000_000, false)?;
        assert_eq!(outcome, CallOutcome::Success(Bytes::new()));
        assert_eq!(provider.sload(CALLEE, U256::ZERO)?, U256::ONE);
        Ok(())
    }

    #[test]
    fn test_call_runs_eip7702_delegate_in_target_context() -> eyre::Result<()> {
        let delegator = Address::repeat_byte(0xde);
        // sstore(0, caller); stop
        let mut database = InMemoryDB::default();
        database.insert_account_info(
            &CALLEE,
            AccountInfo::default().with_code(Bytecode::new_raw(bytes!("335f5500"))),
        );
        database.insert_account_info(
            &delegator,
            AccountInfo::default().with_code(Bytecode::new_eip7702(CALLEE)),
        );
        let mut evm = TestEvm::with_database(TempoHardfork::default(), false, database);
        let gas_params = evm.gas_params();
        let access_cost =
            gas_params.get(GasId::WarmStorageReadCost) + gas_params.cold_account_additional_cost();
        let mut provider = evm
            .provider_with_gas_limit(10_000_000, 0)
            .with_frame(frame());

        // Without gas the delegate's code halts, after both account accesses were charged.
        let outcome = provider.call(delegator, Bytes::new(), 0, false)?;
        assert_eq!(outcome, CallOutcome::Failure(Bytes::new()));
        assert_eq!(provider.gas_used(), 2 * access_cost);

        let outcome = provider.call(delegator, Bytes::new(), u64::MAX, false)?;
        assert_eq!(outcome, CallOutcome::Success(Bytes::new()));
        let caller = b256_to_word(CALLING_PRECOMPILE.into_word());
        assert_eq!(provider.sload(delegator, U256::ZERO)?, caller);
        assert_eq!(provider.sload(CALLEE, U256::ZERO)?, U256::ZERO);
        Ok(())
    }

    #[test]
    fn test_call_refused_inside_checkpoint() -> eyre::Result<()> {
        let mut evm = evm_with_callee(bytes!("00"));
        let mut provider = evm
            .provider_with_gas_limit(1_000_000, 0)
            .with_frame(frame());

        // Refused while any checkpoint is open, before anything is charged.
        let outer = provider.checkpoint();
        let inner = provider.checkpoint();
        assert_eq!(
            provider.call(CALLEE, Bytes::new(), u64::MAX, false),
            Err(TempoPrecompileError::NestedCallUnavailable)
        );
        provider.checkpoint_commit(inner);
        assert_eq!(
            provider.call(CALLEE, Bytes::new(), u64::MAX, false),
            Err(TempoPrecompileError::NestedCallUnavailable)
        );
        assert_eq!(provider.gas_used(), 0);

        // Allowed again once every checkpoint is committed or reverted.
        provider.checkpoint_revert(outer);
        let outcome = provider.call(CALLEE, Bytes::new(), u64::MAX, false)?;
        assert_eq!(outcome, CallOutcome::Success(Bytes::new()));
        Ok(())
    }

    #[test]
    fn test_call_marks_storage_actions_unreplayable() -> eyre::Result<()> {
        let actions = StorageActions::enabled();
        let mut evm = evm_with_callee(bytes!("00"));
        let mut provider = evm
            .provider_with_gas_limit(1_000_000, 0)
            .with_actions(actions.clone())
            .with_frame(frame());

        // The callee's storage accesses are not recorded.
        provider.sload(CALLING_PRECOMPILE, U256::ZERO)?;
        let outcome = provider.call(CALLEE, Bytes::new(), u64::MAX, false)?;
        assert_eq!(outcome, CallOutcome::Success(Bytes::new()));
        assert_eq!(actions.take_replay(), None);
        Ok(())
    }

    /// The account whose slot the differential sinc/sdec tests update.
    const RMW_OWNER: Address = Address::repeat_byte(0x55);
    /// The slot the differential sinc/sdec tests update.
    const RMW_KEY: U256 = U256::from_limbs([7, 0, 0, 0]);
    /// Gas above the last charge that can still fail a call: the T12+ EIP-2200 sentry fails with up
    /// to the call stipend left.
    const RMW_GAS_MARGIN: u64 = 2_400;
    /// Every gas limit up to this one is run on the latest hardfork, which has every cold-load skip,
    /// to cover each charge made before the write without relying on the bisection.
    const RMW_EXHAUSTIVE_GAS: u64 = 5_000;

    /// How warm the account and slot are before a differential sinc/sdec call.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum RmwWarmth {
        /// Neither the account nor the slot is loaded.
        Unloaded,
        /// Both are loaded and cold, as after a reverted access.
        LoadedCold,
        /// The account is warm and the slot is loaded and cold.
        AccountWarm,
        /// Both are warm.
        Warm,
    }

    /// The state a differential sinc/sdec call starts from.
    #[derive(Clone, Copy, Debug)]
    struct RmwSetup {
        spec: TempoHardfork,
        tip1016: bool,
        reservoir: u64,
        warmth: RmwWarmth,
        cold_pricing: bool,
        /// The owner's persistent storage credits.
        credits: u64,
        /// The owner's transaction-local storage credit state.
        credit_state: TransientState,
    }

    /// Everything a sinc/sdec call can affect.
    #[derive(Clone, Debug, PartialEq)]
    struct RmwOutcome {
        result: Result<(), TempoPrecompileError>,
        gas_spent: u64,
        gas_used: u64,
        gas_refunded: i64,
        state_gas_used: i64,
        state_gas_spilled: u64,
        reservoir: u64,
        actions: Option<Vec<StorageAction>>,
        /// The journal entries the call added, sorted: the fused call journals the account
        /// warming when its account handle drops, after the slot write, and rollback does not
        /// depend on the order of entries for different targets.
        journal: Vec<String>,
        state: Vec<LoadedAccount>,
        transient_credit_state: U256,
        /// The state after rolling the call back.
        reverted_state: Vec<LoadedAccount>,
    }

    /// A loaded account's address and warmth, with each loaded slot's key, current value,
    /// original value and warmth.
    type LoadedAccount = (Address, bool, Vec<(U256, U256, U256, bool)>);

    /// [`PrecompileStorageProvider::sinc`] as an unrecorded
    /// [`EvmPrecompileStorageProvider::sload_inner`] followed by
    /// [`EvmPrecompileStorageProvider::sstore_inner`], which the fused read-modify-write must match.
    fn reference_sinc(
        provider: &mut EvmPrecompileStorageProvider<'_, '_, '_, TestTypes>,
        address: Address,
        key: U256,
        delta: U256,
    ) -> Result<(), TempoPrecompileError> {
        provider.ensure_not_static()?;

        let current = provider.sload_inner(address, key, false)?;
        let value = current
            .checked_add(delta)
            .ok_or_else(TempoPrecompileError::under_overflow)?;

        let sstore_action = if current.is_zero() && !value.is_zero() {
            provider
                .actions
                .record(StorageAction::Sload(address, key, current));
            StorageAction::Sstore(address, key, current, value)
        } else {
            StorageAction::Sinc(address, key, current, delta)
        };

        provider.sstore_inner(address, key, value, |_| sstore_action)
    }

    /// [`PrecompileStorageProvider::sdec`] as an unrecorded
    /// [`EvmPrecompileStorageProvider::sload_inner`] followed by
    /// [`EvmPrecompileStorageProvider::sstore_inner`], which the fused read-modify-write must match.
    fn reference_sdec(
        provider: &mut EvmPrecompileStorageProvider<'_, '_, '_, TestTypes>,
        address: Address,
        key: U256,
        delta: U256,
    ) -> Result<(), TempoPrecompileError> {
        provider.ensure_not_static()?;

        let current = provider.sload_inner(address, key, false)?;
        let value = current
            .checked_sub(delta)
            .ok_or_else(|| TempoPrecompileError::storage_delta_underflow(current))?;

        let sstore_action = if !current.is_zero() && value.is_zero() {
            provider
                .actions
                .record(StorageAction::Sload(address, key, current));
            StorageAction::Sstore(address, key, current, value)
        } else {
            StorageAction::Sdec(address, key, current, delta)
        };

        provider.sstore_inner(address, key, value, |_| sstore_action)
    }

    /// Returns every loaded account and slot, sorted, without loading or journaling anything.
    fn loaded_state(state: &mut State<'_>) -> Vec<LoadedAccount> {
        let mut loaded: Vec<(Address, Vec<U256>)> = state
            .loaded_accounts()
            .map(|(address, keys)| (*address, keys.copied().collect()))
            .collect();
        loaded.sort();
        loaded
            .into_iter()
            .map(|(address, mut keys)| {
                keys.sort();
                let account_warm = state.account(&address).unwrap().is_warm();
                let slots = keys
                    .into_iter()
                    .map(|key| {
                        let slot = state.storage_slot(&address, key).unwrap();
                        (key, slot.current(), slot.original(), slot.is_warm())
                    })
                    .collect();
                (address, account_warm, slots)
            })
            .collect()
    }

    /// Runs one sinc (`increment`) or sdec of [`RMW_KEY`] from `original`, set to `present` earlier
    /// in the transaction, through the fused provider method or the reference.
    fn run_rmw(
        setup: &RmwSetup,
        increment: bool,
        original: U256,
        present: U256,
        delta: U256,
        gas_limit: u64,
        fused: bool,
    ) -> RmwOutcome {
        let credit_slot = StorageCredits::slot(RMW_OWNER);
        let mut database = InMemoryDB::default();
        database.insert_account_info(&RMW_OWNER, Default::default());
        database.insert_account_storage(&RMW_OWNER, &RMW_KEY, &original);
        database.insert_account_info(&STORAGE_CREDITS_ADDRESS, Default::default());
        database.insert_account_storage(
            &STORAGE_CREDITS_ADDRESS,
            &credit_slot,
            &U256::from(setup.credits),
        );
        let mut evm = TestEvm::with_database(setup.spec, setup.tip1016, database);

        {
            let mut provider = evm.provider_max_gas();
            if present != original {
                provider.sstore(RMW_OWNER, RMW_KEY, present).unwrap();
            }
            if setup.warmth != RmwWarmth::Unloaded {
                provider.sload(RMW_OWNER, RMW_KEY).unwrap();
            }
            crate::storage_credits::StorageCreditsBackend::tstore(
                &mut provider,
                STORAGE_CREDITS_ADDRESS,
                credit_slot,
                setup.credit_state.into(),
            )
            .unwrap();
        }
        let state = evm.evm.state_mut();
        let (account_warm, slot_warm) = match setup.warmth {
            RmwWarmth::Unloaded | RmwWarmth::LoadedCold => (false, false),
            RmwWarmth::AccountWarm => (true, false),
            RmwWarmth::Warm => (true, true),
        };
        state.set_account_warm(&RMW_OWNER, account_warm);
        state.set_storage_warm(&RMW_OWNER, RMW_KEY, slot_warm);
        let checkpoint = state.checkpoint();

        let mut provider = evm
            .provider_with_gas_limit(gas_limit, setup.reservoir)
            .with_actions(StorageActions::enabled());
        provider.set_cold_pricing(setup.cold_pricing);
        let result = match (increment, fused) {
            (true, true) => provider.sinc(RMW_OWNER, RMW_KEY, delta),
            (true, false) => reference_sinc(&mut provider, RMW_OWNER, RMW_KEY, delta),
            (false, true) => provider.sdec(RMW_OWNER, RMW_KEY, delta),
            (false, false) => reference_sdec(&mut provider, RMW_OWNER, RMW_KEY, delta),
        };
        let gas_spent = provider.gas_limit() - provider.gas_tracker.remaining();
        let (gas_used, gas_refunded, state_gas_used, state_gas_spilled, reservoir) = (
            provider.gas_used(),
            provider.gas_refunded(),
            provider.state_gas_used(),
            provider.state_gas_spilled(),
            provider.reservoir(),
        );
        let actions = provider.take_actions();
        drop(provider);

        let state = evm.evm.state_mut();
        let mut journal: Vec<String> = state.journal()[checkpoint.journal_len()..]
            .iter()
            .map(|entry| format!("{entry:?}"))
            .collect();
        journal.sort();
        let loaded = loaded_state(state);
        let transient_credit_state = state.tload(&STORAGE_CREDITS_ADDRESS, &credit_slot);
        state.rollback(checkpoint, evm.version.features);

        RmwOutcome {
            result,
            gas_spent,
            gas_used,
            gas_refunded,
            state_gas_used,
            state_gas_spilled,
            reservoir,
            actions,
            journal,
            state: loaded,
            transient_credit_state,
            reverted_state: loaded_state(evm.evm.state_mut()),
        }
    }

    /// Appends the first gas limit and outcome of every change in `run`'s outcome over
    /// `(lo, hi]`, given its outcomes at both ends.
    ///
    /// A call's charges and checks come in an order the gas limit doesn't change, and a higher
    /// limit only gets further, so an outcome that is the same at both ends is the same between.
    fn rmw_outcome_changes(
        run: &impl Fn(u64) -> RmwOutcome,
        (lo, lo_outcome): (u64, &RmwOutcome),
        (hi, hi_outcome): (u64, &RmwOutcome),
        changes: &mut Vec<(u64, RmwOutcome)>,
    ) {
        if lo_outcome == hi_outcome {
            return;
        }
        if hi == lo + 1 {
            changes.push((hi, hi_outcome.clone()));
            return;
        }
        let mid = lo + (hi - lo) / 2;
        let mid_outcome = run(mid);
        rmw_outcome_changes(run, (lo, lo_outcome), (mid, &mid_outcome), changes);
        rmw_outcome_changes(run, (mid, &mid_outcome), (hi, hi_outcome), changes);
    }

    /// Asserts that the fused sinc/sdec matches the reference at every gas limit, for every
    /// hardfork, warmth, TIP-1016 reservoir, cold pricing and TIP-1060 credit state.
    #[test_case(true, U256::ZERO, U256::ZERO, U256::from(5))]
    #[test_case(true, U256::from(5), U256::ZERO, U256::from(5))]
    #[test_case(false, U256::from(5), U256::from(5), U256::from(5))]
    #[test_case(false, U256::ZERO, U256::from(5), U256::from(5))]
    #[test_case(true, U256::from(5), U256::from(5), U256::from(3))]
    #[test_case(false, U256::from(5), U256::from(5), U256::from(2))]
    #[test_case(true, U256::from(5), U256::from(7), U256::from(3))]
    #[test_case(false, U256::from(5), U256::from(7), U256::from(2))]
    #[test_case(true, U256::MAX, U256::MAX, U256::ONE)]
    #[test_case(true, U256::from(5), U256::MAX, U256::ONE)]
    #[test_case(false, U256::from(5), U256::from(5), U256::from(6))]
    #[test_case(false, U256::ZERO, U256::ZERO, U256::ONE)]
    #[test_case(true, U256::ZERO, U256::ZERO, U256::ZERO)]
    #[test_case(false, U256::from(5), U256::from(5), U256::ZERO)]
    fn test_fused_sinc_sdec_matches_sload_then_sstore(
        increment: bool,
        original: U256,
        present: U256,
        delta: U256,
    ) {
        let warmths = [
            RmwWarmth::Unloaded,
            RmwWarmth::LoadedCold,
            RmwWarmth::AccountWarm,
            RmwWarmth::Warm,
        ];
        let default_credit_state = TransientState::default();
        for &spec in TempoHardfork::VARIANTS {
            let credit_states: &[(u64, TransientState)] = if spec.is_t7() {
                &[
                    (0, default_credit_state),
                    (
                        2,
                        TransientState {
                            mode: CreditMode::Direct,
                            budget: 1,
                            pending_refunds: 0,
                        },
                    ),
                    (
                        2,
                        TransientState {
                            mode: CreditMode::Preserve,
                            budget: 0,
                            pending_refunds: 0,
                        },
                    ),
                ]
            } else {
                &[(0, default_credit_state)]
            };
            for warmth in warmths {
                // A slot written earlier in the transaction is loaded.
                if present != original && warmth == RmwWarmth::Unloaded {
                    continue;
                }
                // TIP-1016 has no gas schedule combined with TIP-1060 (T7) yet.
                let tip1016_reservoirs: &[(bool, u64)] = if spec.is_t7() {
                    &[(false, 0)]
                } else {
                    &[(false, 0), (true, 0), (true, 1_000_000)]
                };
                for &(tip1016, reservoir) in tip1016_reservoirs {
                    for cold_pricing in [false, true] {
                        for &(credits, credit_state) in credit_states {
                            let setup = RmwSetup {
                                spec,
                                tip1016,
                                reservoir,
                                warmth,
                                cold_pricing,
                                credits,
                                credit_state,
                            };
                            let fused = |gas_limit| {
                                run_rmw(
                                    &setup, increment, original, present, delta, gas_limit, true,
                                )
                            };
                            let reference = |gas_limit| {
                                run_rmw(
                                    &setup, increment, original, present, delta, gas_limit, false,
                                )
                            };

                            let unlimited = reference(u64::MAX);
                            assert_eq!(fused(u64::MAX), unlimited, "{setup:?}");
                            let hi = unlimited.gas_spent + RMW_GAS_MARGIN;
                            let (lo_fused, lo_reference) = (fused(0), reference(0));
                            assert_eq!(lo_fused, lo_reference, "{setup:?}");
                            let (hi_fused, hi_reference) = (fused(hi), reference(hi));
                            assert_eq!(hi_fused, hi_reference, "{setup:?}");

                            let mut fused_changes = Vec::new();
                            rmw_outcome_changes(
                                &fused,
                                (0, &lo_fused),
                                (hi, &hi_fused),
                                &mut fused_changes,
                            );
                            let mut reference_changes = Vec::new();
                            rmw_outcome_changes(
                                &reference,
                                (0, &lo_reference),
                                (hi, &hi_reference),
                                &mut reference_changes,
                            );
                            // Every run fails out of gas without any gas, so each crosses at least
                            // one out-of-gas point.
                            assert!(!reference_changes.is_empty(), "{setup:?}");
                            assert_eq!(fused_changes, reference_changes, "{setup:?}");
                            // Pin the gas limit just below each change too.
                            for &(gas_limit, _) in &reference_changes {
                                assert_eq!(
                                    fused(gas_limit - 1),
                                    reference(gas_limit - 1),
                                    "{setup:?} {gas_limit}"
                                );
                            }

                            if spec == TempoHardfork::latest()
                                && !cold_pricing
                                && !tip1016
                                && credits == 0
                            {
                                for gas_limit in 0..=RMW_EXHAUSTIVE_GAS.min(hi) {
                                    assert_eq!(
                                        fused(gas_limit),
                                        reference(gas_limit),
                                        "{setup:?} {gas_limit}"
                                    );
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}
