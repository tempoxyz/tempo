use crate::{TempoBlockExecutor, TempoEvmTypes, TempoHardfork, TempoTxResult};
use alloy_consensus::transaction::TxHashRef;
use alloy_primitives::{
    Address, B256, KECCAK256_EMPTY, U256,
    map::{AddressMap, U256Map, hash_map::Entry},
};
use evm2::{
    TxResult, TxResultWithState,
    bytecode::Bytecode,
    evm::{AccountInfo, CacheDB, DynDatabase, PendingState},
};
use reth_evm::{
    BlockExecutionError, BlockExecutor, ExecutorTx, InternalBlockExecutionError, RecoveredTx,
    execute::map_database_error,
};
use tempo_precompiles::{
    NONCE_PRECOMPILE_ADDRESS,
    configurable_account::CONFIGURABLE_ACCOUNT_CODE,
    nonce::{NonceManager, expiring_nonce_ring_slot},
    storage::{StorageAction, account_config_commitment},
    tip_fee_manager::amm::{Pool, compute_amount_out},
};
use tempo_primitives::account::encode_config_commitment;

impl TempoBlockExecutor<'_> {
    /// Commits a precomputed transaction by replaying recorded storage actions.
    ///
    /// `result_closure` observes the synthesized result before the replayed state is committed.
    pub fn execute_transaction_with_actions(
        &mut self,
        tx: impl ExecutorTx<Self>,
        replay: StorageActionReplay,
        result_closure: impl FnOnce(&TempoTxResult),
    ) -> Result<(), BlockExecutionError> {
        let (_, recovered) = tx.into_parts();
        let original = recovered.tx();

        let StorageActionReplay {
            result,
            accounts,
            mut actions,
            expiring_nonce,
        } = replay;
        self.replay_state.reset_tx_changes();

        // TODO: handle reverted transactions
        if !result.status {
            return Err(StorageActionReplayError::TransactionExecutionFailed.into());
        }

        let is_system_tx = self.validate_tx_pre_execution(original)?;

        let state = self
            .replay_actions(&accounts, actions.drain(..), expiring_nonce)
            .inspect_err(|_| {
                self.replay_state.reset_tx_changes();
            })?;

        let cfg = self.evm().version();
        let gas = &result;
        let block_gas_used = if cfg.feature(evm2::EvmFeatures::EIP8037) {
            gas.execution_gas_spent()
        } else {
            gas.tx_gas_used()
        };
        self.validate_tx(
            *original.tx_hash(),
            is_system_tx,
            self.is_payment(original),
            block_gas_used,
        )
        .inspect_err(|_| self.replay_state.reset_tx_changes())?;

        let result = TempoTxResult::new_precomputed(
            original,
            result,
            state,
            is_system_tx,
            self.is_payment(original),
            block_gas_used,
        );
        result_closure(&result);

        self.commit_transaction(result)
            .inspect_err(|_| self.replay_state.reset_tx_changes())?;

        Ok(())
    }

    fn replay_actions(
        &mut self,
        accounts: &[AccountRead],
        actions: impl IntoIterator<Item = StorageAction>,
        expiring_nonce: Option<ExpiringNonceReplay>,
    ) -> Result<PendingState, BlockExecutionError> {
        let block_timestamp = self.evm().block().timestamp.to::<u64>();
        let is_expiring_nonce = expiring_nonce.is_some();

        let spec = self.evm().config_spec_id();
        for read in accounts {
            if AccountRead::new(
                read.address,
                self.inner
                    .evm_mut()
                    .overlay_db_mut()
                    .get_account(&read.address)
                    .map_err(map_database_error)?
                    .as_ref(),
                spec,
            )? != *read
            {
                return Err(StorageActionReplayError::ActionConflict.into());
            }
        }

        if let Some(expiring_nonce) = expiring_nonce {
            self.apply_expiring_nonce_replay(expiring_nonce, block_timestamp)?;
        }

        let db = self.inner.evm_mut().overlay_db_mut();
        // Config commitments per account, as (before the tx, current).
        let mut commitments = AddressMap::<(B256, B256)>::default();
        for action in actions {
            // Expiring nonces are handled above
            if is_expiring_nonce && action.address() == NONCE_PRECOMPILE_ADDRESS {
                continue;
            }

            match action {
                StorageAction::Sload(address, key, value) => {
                    let _ = self.replay_state.sload_exact(db, address, key, value)?;
                }
                StorageAction::FeeTokenBalanceCheck(
                    address,
                    key,
                    sload_value,
                    required,
                    sufficient,
                ) => {
                    let balance =
                        self.replay_state
                            .sload_current_or(db, address, key, sload_value)?;
                    if (balance >= required) != sufficient {
                        return Err(StorageActionReplayError::ActionConflict.into());
                    }
                }
                StorageAction::Sstore(address, key, sload_value, value) => {
                    self.replay_state
                        .sstore_exact(db, address, key, sload_value, value)?;
                }
                StorageAction::Sinc(address, key, sload_value, delta) => {
                    let current =
                        self.replay_state
                            .sload_current_or(db, address, key, sload_value)?;
                    let value = current
                        .checked_add(delta)
                        .ok_or(StorageActionReplayError::Overflow)?;
                    self.replay_state.sstore(address, key, value)?;
                }
                StorageAction::Sdec(address, key, sload_value, delta) => {
                    let current =
                        self.replay_state
                            .sload_current_or(db, address, key, sload_value)?;
                    let value = current
                        .checked_sub(delta)
                        .ok_or(StorageActionReplayError::Underflow)?;
                    self.replay_state.sstore(address, key, value)?;
                }
                StorageAction::FeeAmmSwap(key, sload_value, amount_in) => {
                    let pool_slot = self.replay_state.sload_current_or(
                        db,
                        action.address(),
                        key,
                        sload_value,
                    )?;
                    let mut pool = Pool::decode_from_slot(pool_slot);
                    pool.apply_swap(
                        amount_in,
                        compute_amount_out(amount_in)
                            .map_err(|_| StorageActionReplayError::ActionConflict)?,
                    )
                    .map_err(|_| StorageActionReplayError::ActionConflict)?;
                    let value = pool
                        .encode_to_slot()
                        .map_err(|_| StorageActionReplayError::ActionConflict)?;
                    self.replay_state.sstore(action.address(), key, value)?;
                }
                StorageAction::Marker(_) => {}
                StorageAction::FeeAmmLiquidityCheck(
                    key,
                    sload_value,
                    amount_out,
                    has_enough_liquidity,
                ) => {
                    let pool_slot = self.replay_state.sload_current_or(
                        db,
                        action.address(),
                        key,
                        sload_value,
                    )?;
                    let pool = Pool::decode_from_slot(pool_slot);
                    if pool.has_enough_reserve_validator_token(amount_out) != has_enough_liquidity {
                        return Err(StorageActionReplayError::ActionConflict.into());
                    }
                }
                StorageAction::ConfigCommitment(address, before, after) => {
                    let (_, current) = match commitments.entry(address) {
                        Entry::Occupied(entry) => entry.into_mut(),
                        Entry::Vacant(entry) => {
                            let initial = Self::config_commitment(db, address, spec)?;
                            entry.insert((initial, initial))
                        }
                    };
                    if *current != before {
                        return Err(StorageActionReplayError::ActionConflict.into());
                    }
                    *current = after;
                }
            }
        }

        let mut state = PendingState::default();

        for (address, slots) in self.replay_state.tx_changes.iter() {
            let mut inserted_account = false;
            for (slot, change) in slots {
                if !change.written {
                    continue;
                }

                if !inserted_account {
                    let original = db.get_account(address).map_err(map_database_error)?;
                    state.insert_account(*address, original.clone(), original);
                    inserted_account = true;
                }
                state.insert_storage(*address, *slot, change.original, change.current);
            }
        }

        // Mirrors set_config_commitment: the first commitment also installs the marker code.
        for (address, (initial, commitment)) in commitments {
            if initial == commitment {
                continue;
            }
            let original = db.get_account(&address).map_err(map_database_error)?;
            let mut current = original.clone().unwrap_or_default();
            if initial.is_zero() {
                current = current.with_code(Bytecode::new_raw(CONFIGURABLE_ACCOUNT_CODE));
            }
            current.extension = encode_config_commitment(commitment).into();
            state.insert_account(address, original, Some(current));
        }

        Ok(state)
    }

    fn config_commitment<DB: DynDatabase>(
        db: &mut CacheDB<DB>,
        address: Address,
        spec: TempoHardfork,
    ) -> Result<B256, BlockExecutionError> {
        db.get_account(&address)
            .map_err(map_database_error)?
            .map_or(Ok(B256::ZERO), |info| {
                account_config_commitment(&info, spec)
            })
            .map_err(BlockExecutionError::other)
    }

    fn resolve_nonce_slot<TDb: DynDatabase>(
        db: &mut CacheDB<TDb>,
        slot: U256,
        parent_hint: Option<U256>,
    ) -> Result<U256, BlockExecutionError> {
        if let Some(cached_account) = db.cache.accounts.get(&NONCE_PRECOMPILE_ADDRESS)
            && cached_account.is_none()
        {
            return Ok(U256::ZERO);
        }
        if let Some(cached_storage) = db.cache.storage.get(&NONCE_PRECOMPILE_ADDRESS) {
            if let Some(&val) = cached_storage.slots.get(&slot) {
                return Ok(val);
            }
            if cached_storage.wiped {
                return Ok(U256::ZERO);
            }
        }
        if let Some(parent_val) = parent_hint {
            return Ok(parent_val);
        }
        db.get_storage(&NONCE_PRECOMPILE_ADDRESS, &slot)
            .map_err(map_database_error)
    }

    fn apply_expiring_nonce_replay(
        &mut self,
        expiring_nonce: ExpiringNonceReplay,
        block_timestamp: u64,
    ) -> Result<(), BlockExecutionError> {
        let spec = self.inner.evm().config_spec_id();
        let max_expiry_secs = spec.expiring_nonce_max_expiry_secs();
        let capacity = spec.expiring_nonce_set_capacity();
        if expiring_nonce.valid_before <= block_timestamp
            || expiring_nonce.valid_before > block_timestamp.saturating_add(max_expiry_secs)
        {
            return Err(StorageActionReplayError::ActionConflict.into());
        }

        let db = self.inner.evm_mut().overlay_db_mut();

        let now = U256::from(block_timestamp);
        let ptr = self.replay_state.expiring_nonce.ring_ptr(db)?;

        let seen_slot = expiring_nonce.seen_slot;
        let seen_expiry =
            Self::resolve_nonce_slot(db, seen_slot, expiring_nonce.parent_seen_expiry)?;
        if !seen_expiry.is_zero() && seen_expiry > now {
            return Err(StorageActionReplayError::ActionConflict.into());
        }

        let ptr_u32 = ptr
            .try_into()
            .map_err(|_| StorageActionReplayError::ActionConflict)?;
        let ring_slot = expiring_nonce_ring_slot(ptr_u32);
        let matching_ring_read = expiring_nonce
            .parent_ring_read
            .filter(|read| read.ring_ptr == ptr_u32);
        let old_hash =
            Self::resolve_nonce_slot(db, ring_slot, matching_ring_read.map(|read| read.old_hash))?;
        if !old_hash.is_zero() {
            let matching_eviction = matching_ring_read.filter(|read| read.old_hash == old_hash);
            let old_seen_slot = matching_eviction
                .and_then(|read| read.old_seen_slot)
                .unwrap_or_else(|| {
                    NonceManager::new().expiring_nonce_seen[B256::from(old_hash)].slot()
                });
            let old_expiry = Self::resolve_nonce_slot(
                db,
                old_seen_slot,
                matching_eviction.and_then(|read| read.old_seen_expiry),
            )?;
            if !old_expiry.is_zero() && old_expiry > now {
                return Err(StorageActionReplayError::ActionConflict.into());
            }
            self.replay_state.record_sstore(
                NONCE_PRECOMPILE_ADDRESS,
                old_seen_slot,
                old_expiry,
                U256::ZERO,
            );
        }

        self.replay_state.record_sstore(
            NONCE_PRECOMPILE_ADDRESS,
            ring_slot,
            old_hash,
            expiring_nonce.hash.into(),
        );
        self.replay_state.record_sstore(
            NONCE_PRECOMPILE_ADDRESS,
            seen_slot,
            seen_expiry,
            U256::from(expiring_nonce.valid_before),
        );

        let next = ptr
            .checked_add(U256::ONE)
            .filter(|next| *next < capacity)
            .unwrap_or(U256::ZERO);
        self.replay_state.record_sstore(
            NONCE_PRECOMPILE_ADDRESS,
            *EXPIRING_NONCE_RING_PTR_SLOT,
            ptr,
            next,
        );
        self.replay_state.expiring_nonce.set_next_ring_ptr(next);

        Ok(())
    }

    /// Invalidates the expiring nonce cache after execution that did not go through action replay.
    pub fn invalidate_expiring_nonce_cache(&mut self) {
        self.replay_state.invalidate_expiring_nonce_cache();
    }
}

/// Result of replaying storage actions.
#[derive(Debug)]
pub struct StorageActionReplayOutcome {
    /// Empty actions buffer that can be reused for future executions.
    pub actions: Vec<StorageAction>,
    /// Result of the replay execution.
    pub result: Result<(), BlockExecutionError>,
}

/// Precomputed transaction execution result plus semantic precompile storage actions.
#[derive(Debug)]
pub struct StorageActionReplay {
    /// Precomputed transaction execution result that can be reused if actions are applied without conflicts.
    pub result: TxResult<TempoEvmTypes>,
    /// Accounts the execution loaded, as of the start of the transaction. Replay conflicts when
    /// one of them differs in the block state.
    pub accounts: Vec<AccountRead>,
    /// Actions to replay in order to get to the state after the transaction execution.
    pub actions: Vec<StorageAction>,
    /// Semantic replay data for expiring nonce transactions.
    pub expiring_nonce: Option<ExpiringNonceReplay>,
}

impl StorageActionReplay {
    /// Builds the replay of a prewarmed execution, capturing every account it loaded.
    ///
    /// Fails when a loaded account's extension is malformed under `spec`.
    pub fn new(
        executed: TxResultWithState<TempoEvmTypes>,
        actions: Vec<StorageAction>,
        expiring_nonce: Option<ExpiringNonceReplay>,
        spec: TempoHardfork,
    ) -> Result<Self, BlockExecutionError> {
        let accounts = executed
            .pending_state
            .account_changes()
            .map(|changes| AccountRead::new(changes.address, changes.original, spec))
            .collect::<Result<_, _>>()?;
        Ok(Self {
            result: executed.result,
            accounts,
            actions,
            expiring_nonce,
        })
    }
}

/// Transaction-start view of an account that a prewarmed transaction loaded.
///
/// Holds what replay compares with the block state. Nonce and balance are not compared.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AccountRead {
    address: Address,
    code_hash: B256,
    /// TIP-1108 config commitment, zero when the account has none.
    commitment: B256,
    /// Whether the account is absent or empty.
    empty: bool,
}

impl AccountRead {
    /// Reads `info`, where `None` is an absent account.
    fn new(
        address: Address,
        info: Option<&AccountInfo>,
        spec: TempoHardfork,
    ) -> Result<Self, BlockExecutionError> {
        let Some(info) = info else {
            return Ok(Self {
                address,
                code_hash: KECCAK256_EMPTY,
                commitment: B256::ZERO,
                empty: true,
            });
        };
        Ok(Self {
            address,
            code_hash: info.code_hash,
            commitment: account_config_commitment(info, spec)
                .map_err(BlockExecutionError::other)?,
            empty: info.is_empty(),
        })
    }
}

/// Cached storage slot for `NonceManager::expiring_nonce_ring_ptr`.
static EXPIRING_NONCE_RING_PTR_SLOT: std::sync::LazyLock<U256> =
    std::sync::LazyLock::new(|| NonceManager::new().expiring_nonce_ring_ptr.slot());

/// Parent-state expiring-nonce ring slot values observed by a prewarm worker.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExpiringNonceRingRead {
    /// Ring buffer index read by the prewarm worker.
    pub ring_ptr: u32,
    /// Existing hash stored at `expiring_nonce_ring[ring_ptr]` in parent state.
    pub old_hash: U256,
    /// Precomputed `expiring_nonce_seen[old_hash]` storage slot when `old_hash` is non-zero.
    pub old_seen_slot: Option<U256>,
    /// Existing expiry stored at `old_seen_slot` in parent state when `old_hash` is non-zero.
    pub old_seen_expiry: Option<U256>,
}

/// Replay data for expiring nonce transactions.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExpiringNonceReplay {
    /// Expiring nonce replay hash (`unique_tx_identifier` in T1B+, else `tx_hash`).
    pub hash: B256,
    /// Precomputed `expiring_nonce_seen[hash]` storage slot.
    pub seen_slot: U256,
    /// Transaction `valid_before` timestamp.
    pub valid_before: u64,
    /// Parent-state expiry value at `seen_slot` observed by a prewarm worker, if known.
    pub parent_seen_expiry: Option<U256>,
    /// Parent-state ring-slot values observed by a prewarm worker, if known.
    pub parent_ring_read: Option<ExpiringNonceRingRead>,
}

impl ExpiringNonceReplay {
    /// Creates replay data without parent-state slot hints.
    pub fn new(hash: B256, valid_before: u64) -> Self {
        let seen_slot = NonceManager::new().expiring_nonce_seen[hash].slot();
        Self {
            hash,
            seen_slot,
            valid_before,
            parent_seen_expiry: None,
            parent_ring_read: None,
        }
    }

    /// Creates replay data populated with parent-state slot values captured in `pending_state`
    /// during prewarm execution.
    pub fn from_pending_state(
        hash: B256,
        valid_before: u64,
        pending_state: &PendingState,
        expiring_nonce_idx: Option<usize>,
        spec: TempoHardfork,
    ) -> Self {
        let nonce_manager = NonceManager::new();
        let seen_slot = nonce_manager.expiring_nonce_seen[hash].slot();
        let Some(nonce_changes) = pending_state.account_changes_for(&NONCE_PRECOMPILE_ADDRESS)
        else {
            return Self {
                hash,
                seen_slot,
                valid_before,
                parent_seen_expiry: None,
                parent_ring_read: None,
            };
        };

        let slots = &nonce_changes.storage.slots;
        let parent_seen_expiry = slots.get(&seen_slot).map(|slot| slot.value.original);
        let parent_ring_read = slots
            .get(&EXPIRING_NONCE_RING_PTR_SLOT)
            .and_then(|slot| u32::try_from(slot.value.original).ok())
            .and_then(|parent_ptr| {
                let capacity = u64::from(spec.expiring_nonce_set_capacity());
                if capacity == 0 {
                    return None;
                }
                let effective_ptr = ((u64::from(parent_ptr)
                    + expiring_nonce_idx.unwrap_or(0) as u64)
                    % capacity) as u32;
                let ring_slot = expiring_nonce_ring_slot(effective_ptr);
                let old_hash = slots.get(&ring_slot)?.value.original;
                let (old_seen_slot, old_seen_expiry) = if old_hash.is_zero() {
                    (None, None)
                } else {
                    let evicted_slot =
                        nonce_manager.expiring_nonce_seen[B256::from(old_hash)].slot();
                    let evicted_expiry = slots.get(&evicted_slot).map(|slot| slot.value.original);
                    (Some(evicted_slot), evicted_expiry)
                };
                Some(ExpiringNonceRingRead {
                    ring_ptr: effective_ptr,
                    old_hash,
                    old_seen_slot,
                    old_seen_expiry,
                })
            });

        Self {
            hash,
            seen_slot,
            valid_before,
            parent_seen_expiry,
            parent_ring_read,
        }
    }
}

/// Reason a precomputed storage-action replay cannot be used.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum StorageActionReplayError {
    #[error("transaction execution failed")]
    TransactionExecutionFailed,
    #[error("storage action conflict")]
    ActionConflict,
    #[error("storage action overflow")]
    Overflow,
    #[error("storage action underflow")]
    Underflow,
}

impl StorageActionReplayError {
    /// Returns the replay fallback reason carried by a [`BlockExecutionError`], if any.
    pub fn from_block_execution_error(error: &BlockExecutionError) -> Option<Self> {
        match error {
            BlockExecutionError::Internal(error) => {
                Self::from_internal_block_execution_error(error)
            }
            _ => None,
        }
    }

    /// Returns the replay fallback reason carried by an [`InternalBlockExecutionError`], if any.
    pub fn from_internal_block_execution_error(
        error: &InternalBlockExecutionError,
    ) -> Option<Self> {
        error.downcast_other::<Self>().copied()
    }
}

impl From<StorageActionReplayError> for BlockExecutionError {
    fn from(reason: StorageActionReplayError) -> Self {
        Self::other(reason)
    }
}

#[derive(Debug, Default)]
pub struct StorageActionReplayState {
    /// Changes for the current transaction.
    tx_changes: AddressMap<U256Map<SlotChange>>,
    /// Expiring nonce replay state.
    expiring_nonce: ExpiringNonceReplayState,
}

impl StorageActionReplayState {
    /// Clears cached expiring-nonce state after execution that did not go through action replay.
    pub fn invalidate_expiring_nonce_cache(&mut self) {
        self.expiring_nonce.invalidate_cache();
    }

    /// Stores the value of a slot that has already been loaded for this transaction.
    fn sstore(
        &mut self,
        address: Address,
        slot: U256,
        value: U256,
    ) -> Result<(), BlockExecutionError> {
        // This helper only updates an already loaded tx-local slot value. First-touch
        // absolute stores must go through `sstore_exact` with the action's recorded
        // pre-store value; otherwise replay would invent `original` and reuse
        // gas/refund data from a different storage transition.
        let change = self
            .tx_changes
            .get_mut(&address)
            .and_then(|slots| slots.get_mut(&slot))
            .ok_or(StorageActionReplayError::ActionConflict)?;
        change.current = value;
        change.written = true;

        Ok(())
    }

    /// Stores the value of a slot after establishing its exact replay view.
    ///
    /// Uses [`Self::sload_exact`] to validate the recorded pre-store value against
    /// the tx-local/cache view when available, then records the store.
    fn sstore_exact<DB>(
        &mut self,
        db: &CacheDB<DB>,
        address: Address,
        slot: U256,
        expected: U256,
        value: U256,
    ) -> Result<(), BlockExecutionError> {
        // TODO: we can save on `self.tx_changes` lookup here
        // by returning an entry from `self.sload_exact`
        self.sload_exact(db, address, slot, expected)?;
        self.sstore(address, slot, value)
    }

    /// Records a storage slot write with a known transaction-start value.
    fn record_sstore(&mut self, address: Address, slot: U256, original: U256, current: U256) {
        self.tx_changes
            .entry(address)
            .or_default()
            .entry(slot)
            .and_modify(|change| {
                change.current = current;
                change.written = true;
            })
            .or_insert(SlotChange {
                original,
                current,
                written: true,
            });
    }

    fn cached_storage_value<DB>(db: &CacheDB<DB>, address: Address, slot: U256) -> Option<U256> {
        db.cache.accounts.get(&address).and_then(|cached_account| {
            let Some(_account) = cached_account.as_ref() else {
                // Account is in cache and known to not exist, so all its storage is zero.
                return Some(U256::ZERO);
            };

            let cached_storage = db.cache.storage.get(&address)?;
            if let Some(slot) = cached_storage.slots.get(&slot).copied() {
                // Account and slot are in cache.
                Some(slot)
            } else {
                // Account is in cache, but the slot is not. If the storage is reported to be fully known,
                // it means the slot doesn't exist, and its value is zero.
                cached_storage.wiped.then_some(U256::ZERO)
            }
        })
    }

    /// Returns the current slot value for exact replay.
    ///
    /// If the tx has already touched the slot, validates that the current value matches `expected`.
    /// On first touch, uses the EVM state cache when available and requires it to match `expected`.
    /// When the slot is not cached, records `expected` as the current value.
    fn sload_exact<DB>(
        &mut self,
        db: &CacheDB<DB>,
        address: Address,
        slot: U256,
        expected: U256,
    ) -> Result<U256, BlockExecutionError> {
        match self.tx_changes.entry(address).or_default().entry(slot) {
            Entry::Occupied(change) => {
                if change.get().current != expected {
                    return Err(StorageActionReplayError::ActionConflict.into());
                }
                Ok(change.get().current)
            }
            Entry::Vacant(change) => {
                // We can avoid querying the database at all here, and instead rely on
                // the EVM cache and expected value to determine the current value
                let current = Self::cached_storage_value(db, address, slot)
                    // If the slot was not found in cache, it means it's the first access,
                    // and we can just use the expected value.
                    .unwrap_or(expected);
                if current != expected {
                    return Err(StorageActionReplayError::ActionConflict.into());
                }

                change.insert(SlotChange {
                    original: current,
                    current,
                    written: false,
                });
                Ok(current)
            }
        }
    }

    /// Returns the current slot value for semantic replay.
    ///
    /// Falls back to `fallback` when the current value is not already known.
    fn sload_current_or<DB>(
        &mut self,
        db: &CacheDB<DB>,
        address: Address,
        slot: U256,
        fallback: U256,
    ) -> Result<U256, BlockExecutionError> {
        match self.tx_changes.entry(address).or_default().entry(slot) {
            Entry::Occupied(change) => Ok(change.get().current),
            Entry::Vacant(change) => {
                let current = Self::cached_storage_value(db, address, slot).unwrap_or(fallback);
                change.insert(SlotChange {
                    original: current,
                    current,
                    written: false,
                });
                Ok(current)
            }
        }
    }

    /// Resets the accumulated transaction changes.
    fn reset_tx_changes(&mut self) {
        self.tx_changes.clear();
        self.expiring_nonce.reset_pending_ring_ptr();
    }

    /// Commits the accumulated transaction changes to the state.
    pub(crate) fn commit_tx_changes(&mut self) {
        self.tx_changes.clear();
        self.expiring_nonce.commit_pending_ring_ptr();
    }
}

#[derive(Debug)]
struct SlotChange {
    original: U256,
    current: U256,
    written: bool,
}

#[derive(Debug, Default)]
struct ExpiringNonceReplayState {
    /// Current cached ring pointer.
    ring_ptr: Option<U256>,
    /// Pending ring pointer to be committed by current transaction.
    pending_ring_ptr: Option<U256>,
}

impl ExpiringNonceReplayState {
    fn invalidate_cache(&mut self) {
        self.ring_ptr = None;
        self.reset_pending_ring_ptr();
    }

    fn reset_pending_ring_ptr(&mut self) {
        self.pending_ring_ptr = None;
    }

    fn commit_pending_ring_ptr(&mut self) {
        if let Some(ptr) = self.pending_ring_ptr.take() {
            self.ring_ptr = Some(ptr);
        }
    }

    fn ring_ptr<DB: DynDatabase>(
        &mut self,
        db: &mut CacheDB<DB>,
    ) -> Result<U256, BlockExecutionError> {
        Ok(match self.ring_ptr {
            Some(ptr) => ptr,
            None => {
                let ptr = db
                    .get_storage(&NONCE_PRECOMPILE_ADDRESS, &EXPIRING_NONCE_RING_PTR_SLOT)
                    .map_err(map_database_error)?;
                self.ring_ptr = Some(ptr);
                ptr
            }
        })
    }

    fn set_next_ring_ptr(&mut self, next: U256) {
        self.pending_ring_ptr = Some(next);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        TempoBlockEnv, TempoEvm, TempoEvmExt, build_tempo_evm,
        test_utils::{TestExecutorBuilder, chainspec_with_general_gas_limit, test_chainspec},
    };
    use alloy_consensus::{SignableTransaction, TxLegacy};
    use alloy_primitives::{Signature, TxKind};
    use evm2::evm::{InMemoryDB, precompile::NoPrecompiles};
    use reth_primitives_traits::SignedTransaction;
    use std::sync::Arc;
    use tempo_chainspec::{TempoChainSpec, hardfork::TempoHardfork};
    use tempo_primitives::TempoTxEnvelope;

    fn empty_evm(database: InMemoryDB) -> TempoEvm<'static> {
        build_tempo_evm(
            TempoHardfork::T7,
            1,
            TempoBlockEnv::default(),
            database,
            NoPrecompiles::default(),
            TempoEvmExt::default(),
        )
    }

    fn state_with_storage(address: Address, slot: U256, value: U256) -> TempoEvm<'static> {
        let mut evm = empty_evm(InMemoryDB::default());
        evm.overlay_db_mut()
            .insert_account_info(&address, AccountInfo::default());
        evm.overlay_db_mut()
            .insert_account_storage(&address, &slot, &value);
        evm
    }

    fn executor_with_storage(
        chainspec: &Arc<TempoChainSpec>,
        address: Address,
        slot: U256,
        value: U256,
    ) -> TempoBlockExecutor<'_> {
        let mut executor = TestExecutorBuilder::default().build(InMemoryDB::default(), chainspec);
        let db = executor.evm_mut().overlay_db_mut();
        db.insert_account_info(&address, AccountInfo::default());
        db.insert_account_storage(&address, &slot, &value);
        executor
    }

    #[test]
    fn config_commitment_replays_only_when_unchanged() {
        let chainspec = test_chainspec();
        let sender = Address::repeat_byte(0x11);
        let current = B256::repeat_byte(0x77);
        let tx = TempoTxEnvelope::Legacy(
            TxLegacy {
                chain_id: Some(1),
                gas_price: 1,
                gas_limit: 21_000,
                to: TxKind::Call(Address::ZERO),
                ..Default::default()
            }
            .into_signed(Signature::test_signature()),
        );
        for recorded in [B256::ZERO, current] {
            let mut executor = TestExecutorBuilder::default()
                .with_spec(TempoHardfork::T14)
                .build(InMemoryDB::default(), &chainspec);
            let info = AccountInfo {
                extension: encode_config_commitment(current).into(),
                ..Default::default()
            };
            executor
                .evm_mut()
                .overlay_db_mut()
                .insert_account_info(&sender, info);
            let replay = StorageActionReplay {
                result: TxResult::<TempoEvmTypes> {
                    status: true,
                    ..Default::default()
                },
                accounts: vec![],
                actions: vec![StorageAction::ConfigCommitment(sender, recorded, recorded)],
                expiring_nonce: None,
            };
            let result = executor.execute_transaction_with_actions(
                tx.clone().with_signer(sender),
                replay,
                |_| {},
            );
            let reason = result
                .as_ref()
                .err()
                .and_then(StorageActionReplayError::from_block_execution_error);
            assert_eq!(
                reason == Some(StorageActionReplayError::ActionConflict),
                recorded != current,
                "{recorded}: {result:?}"
            );
        }
    }

    #[test]
    fn account_read_replays_only_when_code_unchanged() {
        let chainspec = test_chainspec();
        let target = Address::repeat_byte(0x22);
        let spec = TempoHardfork::T14;
        for delegated in [false, true] {
            let mut executor = TestExecutorBuilder::default()
                .with_spec(spec)
                .build(InMemoryDB::default(), &chainspec);
            // Prewarming read the target before it had code.
            let mut executed = TxResultWithState::<TempoEvmTypes>::default();
            executed.pending_state.insert_account(target, None, None);
            let replay = StorageActionReplay::new(executed, vec![], None, spec).unwrap();
            if delegated {
                // An earlier tx in the block delegated the target with EIP-7702.
                executor.evm_mut().overlay_db_mut().insert_account_info(
                    &target,
                    AccountInfo::default()
                        .with_code(Bytecode::new_eip7702(Address::repeat_byte(0x33))),
                );
            }
            let result = executor.replay_actions(&replay.accounts, [], None);
            if delegated {
                assert_eq!(
                    StorageActionReplayError::from_block_execution_error(&result.unwrap_err()),
                    Some(StorageActionReplayError::ActionConflict)
                );
            } else {
                assert!(result.unwrap().is_empty());
            }
        }
    }

    #[test]
    fn config_commitment_write_replays_registration() {
        let chainspec = test_chainspec();
        let sender = Address::repeat_byte(0x11);
        let commitment = B256::repeat_byte(0x77);
        let tx = TempoTxEnvelope::Legacy(
            TxLegacy {
                chain_id: Some(1),
                gas_price: 1,
                gas_limit: 21_000,
                to: TxKind::Call(Address::ZERO),
                ..Default::default()
            }
            .into_signed(Signature::test_signature()),
        );
        let mut executor = TestExecutorBuilder::default()
            .with_spec(TempoHardfork::T14)
            .build(InMemoryDB::default(), &chainspec);
        executor
            .evm_mut()
            .overlay_db_mut()
            .insert_account_info(&sender, AccountInfo::default());
        let replay = StorageActionReplay {
            result: TxResult::<TempoEvmTypes> {
                status: true,
                ..Default::default()
            },
            accounts: vec![],
            actions: vec![
                StorageAction::ConfigCommitment(sender, B256::ZERO, commitment),
                StorageAction::ConfigCommitment(sender, commitment, commitment),
            ],
            expiring_nonce: None,
        };
        executor
            .execute_transaction_with_actions(tx.with_signer(sender), replay, |_| {})
            .unwrap();
        let info = executor
            .evm_mut()
            .overlay_db_mut()
            .get_account(&sender)
            .unwrap()
            .unwrap();
        assert_eq!(
            account_config_commitment(&info, TempoHardfork::T14).unwrap(),
            commitment
        );
        assert_eq!(
            info.code_hash,
            Bytecode::new_raw(CONFIGURABLE_ACCOUNT_CODE).hash_slow()
        );
    }

    #[test]
    fn rejected_replay_does_not_leak_expiring_nonce_pointer() {
        let chainspec = chainspec_with_general_gas_limit(&test_chainspec(), 30_000);
        let sender = Address::repeat_byte(0x11);
        let tx = TempoTxEnvelope::Legacy(
            TxLegacy {
                chain_id: Some(1),
                gas_price: 1,
                gas_limit: 40_000,
                to: TxKind::Call(Address::ZERO),
                ..Default::default()
            }
            .into_signed(Signature::test_signature()),
        );
        let mut executor = TestExecutorBuilder::default()
            .with_spec(TempoHardfork::T4)
            .build(InMemoryDB::default(), &chainspec);
        let valid_before = executor.evm().block().timestamp.to::<u64>() + 1;
        let replay = StorageActionReplay {
            result: TxResult::<TempoEvmTypes> {
                status: true,
                total_gas_spent: 30_001,
                ..Default::default()
            },
            accounts: vec![],
            actions: vec![],
            expiring_nonce: Some(ExpiringNonceReplay::new(
                B256::repeat_byte(0x99),
                valid_before,
            )),
        };

        let err = executor
            .execute_transaction_with_actions(tx.with_signer(sender), replay, |_| {})
            .unwrap_err();
        assert_eq!(err.to_string(), "transaction exceeds its gas lane");
        assert_eq!(executor.replay_state.expiring_nonce.pending_ring_ptr, None);
        assert!(executor.replay_state.tx_changes.is_empty());
    }

    #[test]
    fn fee_token_balance_check_replays_only_when_affordability_is_unchanged() {
        let token = Address::repeat_byte(0x42);
        let slot = U256::from(7);
        let chainspec = test_chainspec();
        for (observed, current, sufficient, succeeds) in [
            (100, 80, true, true),
            (100, 120, true, true),
            (100, 50, true, true),
            (100, 49, true, false),
            (20, 49, false, true),
            (20, 0, false, true),
            (20, 50, false, false),
        ] {
            let mut executor = executor_with_storage(&chainspec, token, slot, U256::from(current));
            let mut actions = vec![StorageAction::FeeTokenBalanceCheck(
                token,
                slot,
                U256::from(observed),
                U256::from(50),
                sufficient,
            )];
            if sufficient {
                actions.push(StorageAction::Sdec(
                    token,
                    slot,
                    U256::from(observed),
                    U256::from(10),
                ));
            }
            let result = executor.replay_actions(&[], actions, None);
            if succeeds {
                let state = result.unwrap();
                let value = state
                    .account_changes()
                    .find(|changes| changes.address == token)
                    .and_then(|changes| changes.storage.slots.get(&slot).map(|slot| slot.value));
                if sufficient {
                    let value = value.unwrap();
                    assert_eq!(value.original, U256::from(current));
                    assert_eq!(value.current, U256::from(current - 10));
                } else {
                    assert!(value.is_none());
                }
            } else {
                assert_eq!(
                    StorageActionReplayError::from_block_execution_error(&result.unwrap_err()),
                    Some(StorageActionReplayError::ActionConflict)
                );
            }
        }
    }

    #[test]
    fn fee_token_balance_check_does_not_relax_later_exact_reads() {
        let token = Address::repeat_byte(0x42);
        let slot = U256::from(7);
        let chainspec = test_chainspec();
        let mut executor = executor_with_storage(&chainspec, token, slot, U256::from(80));
        let result = executor.replay_actions(
            &[],
            [
                StorageAction::FeeTokenBalanceCheck(
                    token,
                    slot,
                    U256::from(100),
                    U256::from(50),
                    true,
                ),
                StorageAction::Sload(token, slot, U256::from(100)),
            ],
            None,
        );
        assert_eq!(
            StorageActionReplayError::from_block_execution_error(&result.unwrap_err()),
            Some(StorageActionReplayError::ActionConflict)
        );
    }

    #[test]
    fn recorded_sload_rejects_changed_database_value() {
        let address = Address::repeat_byte(0x42);
        let slot = U256::from(7);
        let evm = state_with_storage(address, slot, U256::from(11));
        let mut replay_state = StorageActionReplayState::default();

        let err = replay_state
            .sload_exact(evm.overlay_db(), address, slot, U256::from(10))
            .unwrap_err();
        assert_eq!(
            StorageActionReplayError::from_block_execution_error(&err),
            Some(StorageActionReplayError::ActionConflict)
        );
    }

    #[test]
    fn recorded_sload_uses_recorded_value_when_slot_is_not_cached() {
        let address = Address::repeat_byte(0x42);
        let slot = U256::from(7);
        let mut cache_db = InMemoryDB::default();
        cache_db.insert_account_info(&address, AccountInfo::default().with_nonce(1));
        cache_db.insert_account_storage(&address, &slot, &U256::from(11));
        let evm = empty_evm(cache_db);
        let mut replay_state = StorageActionReplayState::default();

        assert_eq!(
            replay_state
                .sload_exact(evm.overlay_db(), address, slot, U256::from(10))
                .expect("recorded sload should avoid backing storage lookup"),
            U256::from(10),
        );
        let change = replay_state
            .tx_changes
            .get(&address)
            .and_then(|slots| slots.get(&slot))
            .expect("slot change recorded");
        assert_eq!(change.original, U256::from(10));
        assert_eq!(change.current, U256::from(10));
        assert!(!change.written);
    }

    #[test]
    fn current_sload_uses_recorded_value_when_slot_is_not_cached() {
        let address = Address::repeat_byte(0x42);
        let slot = U256::from(7);
        let mut cache_db = InMemoryDB::default();
        cache_db.insert_account_info(&address, AccountInfo::default().with_nonce(1));
        cache_db.insert_account_storage(&address, &slot, &U256::from(11));
        let evm = empty_evm(cache_db);
        let mut replay_state = StorageActionReplayState::default();

        assert_eq!(
            replay_state
                .sload_current_or(evm.overlay_db(), address, slot, U256::from(10))
                .expect("uncached semantic sload should use recorded value"),
            U256::from(10),
        );
        let change = replay_state
            .tx_changes
            .get(&address)
            .and_then(|slots| slots.get(&slot))
            .expect("slot change recorded");
        assert_eq!(change.original, U256::from(10));
        assert_eq!(change.current, U256::from(10));
        assert!(!change.written);
    }

    #[test]
    fn recorded_sload_rejects_changed_transaction_view() {
        let address = Address::repeat_byte(0x42);
        let slot = U256::from(7);
        let evm = state_with_storage(address, slot, U256::from(10));
        let mut replay_state = StorageActionReplayState::default();

        assert_eq!(
            replay_state
                .sload_exact(evm.overlay_db(), address, slot, U256::from(10))
                .expect("load exact storage"),
            U256::from(10),
        );
        replay_state
            .sstore(address, slot, U256::from(11))
            .expect("store loaded slot");

        let err = replay_state
            .sload_exact(evm.overlay_db(), address, slot, U256::from(10))
            .unwrap_err();
        assert_eq!(
            StorageActionReplayError::from_block_execution_error(&err),
            Some(StorageActionReplayError::ActionConflict)
        );
    }

    #[test]
    fn recorded_sload_does_not_rebase_on_committed_delta() {
        let address = Address::repeat_byte(0x42);
        let slot = U256::from(7);
        let evm = state_with_storage(address, slot, U256::from(11));
        let mut replay_state = StorageActionReplayState::default();

        let err = replay_state
            .sload_exact(evm.overlay_db(), address, slot, U256::from(10))
            .unwrap_err();
        assert_eq!(
            StorageActionReplayError::from_block_execution_error(&err),
            Some(StorageActionReplayError::ActionConflict)
        );
    }

    #[test]
    fn first_touch_sstore_uses_recorded_prewrite_value() {
        let address = Address::repeat_byte(0x42);
        let slot = U256::from(7);
        let evm = state_with_storage(address, slot, U256::from(10));
        let mut replay_state = StorageActionReplayState::default();

        replay_state
            .sstore_exact(
                evm.overlay_db(),
                address,
                slot,
                U256::from(10),
                U256::from(11),
            )
            .expect("first-touch store should establish the slot view");

        let change = replay_state
            .tx_changes
            .get(&address)
            .and_then(|slots| slots.get(&slot))
            .expect("slot change recorded");
        assert_eq!(change.original, U256::from(10));
        assert_eq!(change.current, U256::from(11));
        assert!(change.written);
    }

    #[test]
    fn sstore_requires_prior_load() {
        let address = Address::repeat_byte(0x42);
        let slot = U256::from(7);
        let mut replay_state = StorageActionReplayState::default();

        let err = replay_state
            .sstore(address, slot, U256::from(11))
            .unwrap_err();
        assert_eq!(
            StorageActionReplayError::from_block_execution_error(&err),
            Some(StorageActionReplayError::ActionConflict)
        );
    }

    #[test]
    fn current_sload_allows_semantic_rebase() {
        let address = Address::repeat_byte(0x42);
        let slot = U256::from(7);
        let evm = state_with_storage(address, slot, U256::from(11));
        let mut replay_state = StorageActionReplayState::default();

        let current = replay_state
            .sload_current_or(evm.overlay_db(), address, slot, U256::from(10))
            .expect("load current storage");
        replay_state
            .sstore(address, slot, current + U256::from(3))
            .expect("store loaded slot");

        let change = replay_state
            .tx_changes
            .get(&address)
            .and_then(|slots| slots.get(&slot))
            .expect("slot change recorded");
        assert_eq!(change.original, U256::from(11));
        assert_eq!(change.current, U256::from(14));
        assert!(change.written);
    }

    #[test]
    fn expiring_nonce_parent_hints_skip_db_reads_and_match_unhinted_state() {
        use alloy_primitives::{Bytes, keccak256};
        use std::sync::{
            Arc,
            atomic::{AtomicUsize, Ordering},
        };

        struct CountingDb {
            inner: InMemoryDB,
            storage_reads: Arc<AtomicUsize>,
        }

        impl DynDatabase for CountingDb {
            fn get_account(
                &mut self,
                address: &Address,
            ) -> evm2::evm::DbResult<Option<AccountInfo>> {
                self.inner.get_account(address)
            }
            fn get_code_by_hash(&mut self, code_hash: &B256) -> evm2::evm::DbResult<Bytecode> {
                self.inner.get_code_by_hash(code_hash)
            }
            fn get_storage(
                &mut self,
                address: &Address,
                index: &U256,
            ) -> evm2::evm::DbResult<U256> {
                self.storage_reads.fetch_add(1, Ordering::Relaxed);
                self.inner.get_storage(address, index)
            }
            fn get_block_hash(&mut self, number: &U256) -> evm2::evm::DbResult<B256> {
                self.inner.get_block_hash(number)
            }
        }

        let chainspec = test_chainspec();
        let spec = TempoHardfork::T15;
        let nonce_mgr = NonceManager::new();
        let mut base_db = InMemoryDB::default();
        base_db.insert_account_info(
            &NONCE_PRECOMPILE_ADDRESS,
            AccountInfo::default().with_code(Bytecode::new_raw(Bytes::from_static(&[0xef]))),
        );
        base_db.insert_account_storage(
            &NONCE_PRECOMPILE_ADDRESS,
            &EXPIRING_NONCE_RING_PTR_SLOT,
            &U256::ZERO,
        );

        let tx_count = 8usize;
        let mut hinted_replays = Vec::with_capacity(tx_count);
        let mut unhinted_replays = Vec::with_capacity(tx_count);
        for i in 0..tx_count {
            let old_hash = keccak256((1000u64 + i as u64).to_be_bytes());
            let ring_slot = expiring_nonce_ring_slot(i as u32);
            let old_seen_slot = nonce_mgr.expiring_nonce_seen[old_hash].slot();
            base_db.insert_account_storage(&NONCE_PRECOMPILE_ADDRESS, &ring_slot, &old_hash.into());
            base_db.insert_account_storage(&NONCE_PRECOMPILE_ADDRESS, &old_seen_slot, &U256::ZERO);

            let new_hash = keccak256((i as u64).to_be_bytes());
            let seen_slot = nonce_mgr.expiring_nonce_seen[new_hash].slot();
            let mut pending = PendingState::default();
            pending.insert_account(
                NONCE_PRECOMPILE_ADDRESS,
                Some(AccountInfo::default()),
                Some(AccountInfo::default()),
            );
            pending.insert_storage(
                NONCE_PRECOMPILE_ADDRESS,
                *EXPIRING_NONCE_RING_PTR_SLOT,
                U256::ZERO,
                U256::from(i as u64 + 1),
            );
            pending.insert_storage(
                NONCE_PRECOMPILE_ADDRESS,
                seen_slot,
                U256::ZERO,
                U256::from(25u64),
            );
            pending.insert_storage(
                NONCE_PRECOMPILE_ADDRESS,
                ring_slot,
                old_hash.into(),
                new_hash.into(),
            );
            pending.insert_storage(
                NONCE_PRECOMPILE_ADDRESS,
                old_seen_slot,
                U256::ZERO,
                U256::ZERO,
            );

            hinted_replays.push(ExpiringNonceReplay::from_pending_state(
                new_hash,
                25,
                &pending,
                Some(i),
                spec,
            ));
            unhinted_replays.push(ExpiringNonceReplay::new(new_hash, 25));
        }

        let make_tx = |i: usize| {
            TempoTxEnvelope::Legacy(
                TxLegacy {
                    chain_id: Some(1),
                    nonce: i as u64,
                    gas_price: 1,
                    gas_limit: 21_000,
                    to: TxKind::Call(Address::ZERO),
                    ..Default::default()
                }
                .into_signed(Signature::test_signature()),
            )
            .with_signer(Address::repeat_byte(0x11))
        };

        let reads_unhinted = Arc::new(AtomicUsize::new(0));
        let mut exec_unhinted = TestExecutorBuilder::default()
            .with_spec(spec)
            .with_epoch_length(100)
            .build(
                CountingDb {
                    inner: base_db.clone(),
                    storage_reads: reads_unhinted.clone(),
                },
                &chainspec,
            );
        for (i, exp) in unhinted_replays.into_iter().enumerate() {
            let replay = StorageActionReplay {
                result: TxResult::<TempoEvmTypes> {
                    status: true,
                    ..Default::default()
                },
                accounts: vec![],
                actions: vec![],
                expiring_nonce: Some(exp),
            };
            exec_unhinted
                .execute_transaction_with_actions(make_tx(i), replay, |_| {})
                .unwrap();
        }
        let (out_unhinted, _) = exec_unhinted.finish_with_block_access_list().unwrap();

        let reads_hinted = Arc::new(AtomicUsize::new(0));
        let mut exec_hinted = TestExecutorBuilder::default()
            .with_spec(spec)
            .with_epoch_length(100)
            .build(
                CountingDb {
                    inner: base_db,
                    storage_reads: reads_hinted.clone(),
                },
                &chainspec,
            );
        for (i, exp) in hinted_replays.into_iter().enumerate() {
            let replay = StorageActionReplay {
                result: TxResult::<TempoEvmTypes> {
                    status: true,
                    ..Default::default()
                },
                accounts: vec![],
                actions: vec![],
                expiring_nonce: Some(exp),
            };
            exec_hinted
                .execute_transaction_with_actions(make_tx(i), replay, |_| {})
                .unwrap();
        }
        let (out_hinted, _) = exec_hinted.finish_with_block_access_list().unwrap();

        assert_eq!(reads_unhinted.load(Ordering::Relaxed), 3 * tx_count + 1);
        assert_eq!(reads_hinted.load(Ordering::Relaxed), 1);
        assert_eq!(out_hinted.state, out_unhinted.state);
    }

    #[test]
    fn expiring_nonce_parent_hints_detect_same_block_duplicate_and_ptr_drift() {
        use alloy_primitives::{Bytes, keccak256};

        let chainspec = test_chainspec();
        let spec = TempoHardfork::T15;
        let nonce_mgr = NonceManager::new();
        let mut base_db = InMemoryDB::default();
        base_db.insert_account_info(
            &NONCE_PRECOMPILE_ADDRESS,
            AccountInfo::default().with_code(Bytecode::new_raw(Bytes::from_static(&[0xef]))),
        );
        base_db.insert_account_storage(
            &NONCE_PRECOMPILE_ADDRESS,
            &EXPIRING_NONCE_RING_PTR_SLOT,
            &U256::ZERO,
        );
        let blocked_old = keccak256(b"blocked_old");
        let blocked_old_slot = nonce_mgr.expiring_nonce_seen[blocked_old].slot();
        base_db.insert_account_storage(
            &NONCE_PRECOMPILE_ADDRESS,
            &expiring_nonce_ring_slot(1),
            &blocked_old.into(),
        );
        base_db.insert_account_storage(
            &NONCE_PRECOMPILE_ADDRESS,
            &blocked_old_slot,
            &U256::from(100u64),
        );

        let mut executor = TestExecutorBuilder::default()
            .with_spec(spec)
            .with_epoch_length(100)
            .build(base_db, &chainspec);

        let dup_hash = keccak256(b"dup");
        let make_hinted = |hash: B256, worker_ptr: u32| ExpiringNonceReplay {
            hash,
            seen_slot: nonce_mgr.expiring_nonce_seen[hash].slot(),
            valid_before: 25,
            parent_seen_expiry: Some(U256::ZERO),
            parent_ring_read: Some(ExpiringNonceRingRead {
                ring_ptr: worker_ptr,
                old_hash: U256::ZERO,
                old_seen_slot: None,
                old_seen_expiry: None,
            }),
        };
        let make_tx = |nonce: u64| {
            TempoTxEnvelope::Legacy(
                TxLegacy {
                    chain_id: Some(1),
                    nonce,
                    gas_price: 1,
                    gas_limit: 21_000,
                    to: TxKind::Call(Address::ZERO),
                    ..Default::default()
                }
                .into_signed(Signature::test_signature()),
            )
            .with_signer(Address::repeat_byte(0x22))
        };

        executor
            .execute_transaction_with_actions(
                make_tx(0),
                StorageActionReplay {
                    result: TxResult::<TempoEvmTypes> {
                        status: true,
                        ..Default::default()
                    },
                    accounts: vec![],
                    actions: vec![],
                    expiring_nonce: Some(make_hinted(dup_hash, 0)),
                },
                |_| {},
            )
            .unwrap();

        let dup_err = executor
            .execute_transaction_with_actions(
                make_tx(1),
                StorageActionReplay {
                    result: TxResult::<TempoEvmTypes> {
                        status: true,
                        ..Default::default()
                    },
                    accounts: vec![],
                    actions: vec![],
                    expiring_nonce: Some(make_hinted(dup_hash, 1)),
                },
                |_| {},
            )
            .unwrap_err();
        assert_eq!(
            StorageActionReplayError::from_block_execution_error(&dup_err),
            Some(StorageActionReplayError::ActionConflict)
        );

        let drift_err = executor
            .execute_transaction_with_actions(
                make_tx(2),
                StorageActionReplay {
                    result: TxResult::<TempoEvmTypes> {
                        status: true,
                        ..Default::default()
                    },
                    accounts: vec![],
                    actions: vec![],
                    expiring_nonce: Some(make_hinted(keccak256(b"fresh"), 5)),
                },
                |_| {},
            )
            .unwrap_err();
        assert_eq!(
            StorageActionReplayError::from_block_execution_error(&drift_err),
            Some(StorageActionReplayError::ActionConflict)
        );
    }
}
