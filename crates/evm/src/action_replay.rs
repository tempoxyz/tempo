use crate::{TempoBlockExecutor, TempoEvmTypes, TempoHardfork, TempoTxResult};
use alloy_consensus::transaction::{Transaction as _, TxHashRef};
use alloy_primitives::{
    Address, B256, KECCAK256_EMPTY, TxKind, U256,
    map::{AddressMap, hash_map::Entry},
};
use evm2::{
    TxResult, TxResultWithState,
    bytecode::Bytecode,
    evm::{AccountInfo, CacheDB, DynDatabase, PendingState},
};
use reth_evm::{
    BlockExecutionError, BlockExecutor, InternalBlockExecutionError, execute::map_database_error,
};
use std::sync::{
    RwLock,
    atomic::{AtomicBool, Ordering},
};
use tempo_precompiles::{
    NONCE_PRECOMPILE_ADDRESS,
    configurable_account::CONFIGURABLE_ACCOUNT_CODE,
    nonce::NonceManager,
    storage::{StorageAction, account_config_commitment},
    tip_fee_manager::amm::{Pool, compute_amount_out},
};
use tempo_primitives::{TempoAddressExt as _, TempoTxEnvelope, account::encode_config_commitment};

/// Returns `true` if `address` is a stateful Tempo precompile whose storage accesses are
/// completely captured by [`StorageAction`]s and safe for parallel [`StorageActionReplay`].
#[inline]
pub(crate) fn is_replayable_tempo_precompile(address: Address, spec: TempoHardfork) -> bool {
    use tempo_contracts::precompiles::{
        ADDRESS_REGISTRY_ADDRESS, RECEIVE_POLICY_GUARD_ADDRESS, STABLECOIN_DEX_ADDRESS,
        STORAGE_CREDITS_ADDRESS, TIP_FEE_MANAGER_ADDRESS, TIP20_CHANNEL_RESERVE_ADDRESS,
        TIP403_REGISTRY_ADDRESS,
    };
    use tempo_primitives::TempoAddressExt as _;
    address.is_tip20()
        || (address.is_precompile(spec)
            && matches!(
                address,
                TIP20_CHANNEL_RESERVE_ADDRESS
                    | STABLECOIN_DEX_ADDRESS
                    | TIP_FEE_MANAGER_ADDRESS
                    | TIP403_REGISTRY_ADDRESS
                    | ADDRESS_REGISTRY_ADDRESS
                    | STORAGE_CREDITS_ADDRESS
                    | RECEIVE_POLICY_GUARD_ADDRESS
            ))
}

/// Returns `true` if `tx` is an AA transaction with a 2D or expiring nonce whose calls target
/// only replayable Tempo precompiles and carry no EIP-7702 or inline key authorizations.
///
/// Covers TIP-20 transfers/mints/approvals, native TIP-20 Channel Reserve (`MPP`) opens/settles,
/// StablecoinDEX, FeeManager, and TIP-403 calls.
pub fn is_parallel_precompile_candidate(
    tx: &tempo_primitives::TempoTxEnvelope,
    spec: TempoHardfork,
) -> bool {
    let Some(aa) = tx.as_aa() else {
        return false;
    };
    let inner = aa.tx();
    if inner.nonce_key.is_zero()
        || !inner.tempo_authorization_list.is_empty()
        || inner.key_authorization.is_some()
        || inner.calls.is_empty()
    {
        return false;
    }
    inner.calls.iter().all(|call| {
        matches!(
            call.to,
            alloy_primitives::TxKind::Call(to) if is_replayable_tempo_precompile(to, spec)
        )
    })
}

impl TempoBlockExecutor<'_> {
    /// Commits a precomputed transaction without constructing or cloning a [`crate::TempoTxEnv`].
    pub fn execute_recovered_with_actions(
        &mut self,
        original: &tempo_primitives::TempoTxEnvelope,
        replay: StorageActionReplay,
        result_closure: impl FnOnce(&TempoTxResult),
    ) -> Result<(), BlockExecutionError> {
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
        let is_payment = self.is_payment(original);
        let next_section = self
            .validate_tx(
                *original.tx_hash(),
                is_system_tx,
                is_payment,
                block_gas_used,
            )
            .inspect_err(|_| self.replay_state.reset_tx_changes())?;

        let result = TempoTxResult::new_precomputed(
            original,
            result,
            state,
            is_system_tx,
            is_payment,
            block_gas_used,
        );
        result_closure(&result);

        self.commit_validated_transaction(next_section, result)
            .inspect_err(|_| self.replay_state.reset_tx_changes())?;

        Ok(())
    }

    /// Commits a precomputed transaction and returns its [`reth_evm::GasOutput`].
    pub(crate) fn execute_recovered_with_actions_gas(
        &mut self,
        original: &tempo_primitives::TempoTxEnvelope,
        replay: StorageActionReplay,
    ) -> Result<reth_evm::GasOutput, BlockExecutionError> {
        let StorageActionReplay {
            result,
            accounts,
            mut actions,
            expiring_nonce,
        } = replay;
        self.replay_state.reset_tx_changes();

        if !result.status {
            return Err(StorageActionReplayError::TransactionExecutionFailed.into());
        }

        let is_system_tx = self.validate_tx_pre_execution(original)?;
        if !is_system_tx {
            self.inner
                .validate_transaction_gas_limit(original.gas_limit())?;
        }
        let state = self
            .replay_actions(&accounts, actions.drain(..), expiring_nonce)
            .inspect_err(|_| self.replay_state.reset_tx_changes())?;

        let cfg = self.evm().version();
        let block_gas_used = if cfg.feature(evm2::EvmFeatures::EIP8037) {
            result.execution_gas_spent()
        } else {
            result.tx_gas_used()
        };
        let is_payment = self.is_payment(original);
        let next_section = self
            .validate_tx(
                *original.tx_hash(),
                is_system_tx,
                is_payment,
                block_gas_used,
            )
            .inspect_err(|_| self.replay_state.reset_tx_changes())?;

        let tx_result = TempoTxResult::new_precomputed(
            original,
            result,
            state,
            is_system_tx,
            is_payment,
            block_gas_used,
        );

        self.commit_validated_transaction(next_section, tx_result)
            .inspect_err(|_| self.replay_state.reset_tx_changes())
    }

    pub(crate) fn replay_actions(
        &mut self,
        accounts: &[AccountRead],
        actions: impl IntoIterator<Item = StorageAction>,
        expiring_nonce: Option<ExpiringNonceReplay>,
    ) -> Result<PendingState, BlockExecutionError> {
        let block_timestamp = self.evm().block().timestamp.to::<u64>();
        let is_expiring_nonce = expiring_nonce.is_some();

        let spec = self.evm().config_spec_id();
        {
            let cache = &self.inner.evm().overlay_db().cache.accounts;
            for read in accounts {
                if let Some(cached) = cache.get(&read.address)
                    && !read.matches_cached(cached.as_ref(), spec)?
                {
                    return Err(StorageActionReplayError::ActionConflict.into());
                }
            }
        }

        if let Some(expiring_nonce) = expiring_nonce {
            self.apply_expiring_nonce_replay(expiring_nonce, block_timestamp)?;
        }

        let db = self.inner.evm_mut().overlay_db_mut();
        // Config commitments per account, as (before the tx, current); allocated only if used.
        let mut commitments: Option<AddressMap<(B256, B256)>> = None;
        let mut storage_cursor = StorageCacheCursor::default();
        for action in actions {
            // Expiring nonces are handled above
            if is_expiring_nonce && action.address() == NONCE_PRECOMPILE_ADDRESS {
                continue;
            }

            match action {
                StorageAction::Sload(address, key, value) => {
                    let _ = self.replay_state.sload_exact_cached(
                        &db.cache,
                        &mut storage_cursor,
                        address,
                        key,
                        value,
                    )?;
                }
                StorageAction::FeeTokenBalanceCheck(
                    address,
                    key,
                    sload_value,
                    required,
                    sufficient,
                ) => {
                    let balance = self.replay_state.sload_current_or_cached(
                        &db.cache,
                        &mut storage_cursor,
                        address,
                        key,
                        sload_value,
                    )?;
                    if (balance >= required) != sufficient {
                        return Err(StorageActionReplayError::ActionConflict.into());
                    }
                }
                StorageAction::Sstore(address, key, sload_value, value) => {
                    self.replay_state.sstore_exact_cached(
                        &db.cache,
                        &mut storage_cursor,
                        address,
                        key,
                        sload_value,
                        value,
                    )?;
                }
                StorageAction::Sinc(address, key, sload_value, delta) => {
                    let current = self.replay_state.sload_current_or_cached(
                        &db.cache,
                        &mut storage_cursor,
                        address,
                        key,
                        sload_value,
                    )?;
                    if current.is_zero() && !sload_value.is_zero() {
                        return Err(StorageActionReplayError::ActionConflict.into());
                    }
                    let value = current
                        .checked_add(delta)
                        .ok_or(StorageActionReplayError::Overflow)?;
                    self.replay_state.sstore(address, key, value)?;
                }
                StorageAction::Sdec(address, key, sload_value, delta) => {
                    let current = self.replay_state.sload_current_or_cached(
                        &db.cache,
                        &mut storage_cursor,
                        address,
                        key,
                        sload_value,
                    )?;
                    let value = current
                        .checked_sub(delta)
                        .ok_or(StorageActionReplayError::Underflow)?;
                    if value.is_zero() && !sload_value.saturating_sub(delta).is_zero() {
                        return Err(StorageActionReplayError::ActionConflict.into());
                    }
                    self.replay_state.sstore(address, key, value)?;
                }
                StorageAction::FeeAmmSwap(key, sload_value, amount_in) => {
                    let addr = action.address();
                    let pool_slot = self.replay_state.sload_current_or_cached(
                        &db.cache,
                        &mut storage_cursor,
                        addr,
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
                    self.replay_state.sstore(addr, key, value)?;
                }
                StorageAction::Marker(_) => {}
                StorageAction::FeeAmmLiquidityCheck(
                    key,
                    sload_value,
                    amount_out,
                    has_enough_liquidity,
                ) => {
                    let pool_slot = self.replay_state.sload_current_or_cached(
                        &db.cache,
                        &mut storage_cursor,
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
                    storage_cursor = StorageCacheCursor::default();
                    let map = commitments.get_or_insert_with(AddressMap::default);
                    let (_, current) = match map.entry(address) {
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
        let mut inserted_accounts: [Address; 8] = [Address::ZERO; 8];
        let mut inserted_len = 0usize;
        let mut inserted_overflow: Option<Vec<Address>> = None;

        for change in &self.replay_state.tx_changes {
            if !change.written {
                continue;
            }
            let address = change.address;
            let already = inserted_accounts[..inserted_len].contains(&address)
                || inserted_overflow
                    .as_ref()
                    .is_some_and(|v| v.contains(&address));
            if !already {
                let original = match db.cache.accounts.get(&address) {
                    Some(cached) => cached.as_ref().map(clone_account_no_code),
                    None => db
                        .get_account(&address)
                        .map_err(map_database_error)?
                        .map(|info| clone_account_no_code(&info)),
                };
                let current = original.clone();
                state.insert_account(address, original, current);
                if inserted_len < inserted_accounts.len() {
                    inserted_accounts[inserted_len] = address;
                    inserted_len += 1;
                } else {
                    inserted_overflow.get_or_insert_with(Vec::new).push(address);
                }
            }
            state.insert_storage(address, change.slot, change.original, change.current);
        }

        // Mirrors set_config_commitment: the first commitment also installs the marker code.
        if let Some(commitments) = commitments {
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

    #[inline]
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
        let ptr_u32 = ptr
            .try_into()
            .map_err(|_| StorageActionReplayError::ActionConflict)?;
        let ring_slot = tempo_precompiles::nonce::expiring_nonce_ring_slot(ptr_u32);

        let seen_expiry =
            Self::resolve_nonce_slot(db, seen_slot, expiring_nonce.parent_seen_expiry)?;
        if !seen_expiry.is_zero() && seen_expiry > now {
            return Err(StorageActionReplayError::ActionConflict.into());
        }

        let matching_ring_read = expiring_nonce
            .parent_ring_read
            .filter(|read| read.ring_ptr == ptr_u32);
        let old_hash =
            Self::resolve_nonce_slot(db, ring_slot, matching_ring_read.map(|read| read.old_hash))?;

        let mut evicted_seen_slot: Option<U256> = None;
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
            evicted_seen_slot = Some(old_seen_slot);
            self.replay_state.push_slot(TxSlotChange {
                address: NONCE_PRECOMPILE_ADDRESS,
                slot: old_seen_slot,
                original: old_expiry,
                current: U256::ZERO,
                written: true,
            });
        }

        self.replay_state.push_slot(TxSlotChange {
            address: NONCE_PRECOMPILE_ADDRESS,
            slot: ring_slot,
            original: old_hash,
            current: expiring_nonce.hash.into(),
            written: true,
        });
        if evicted_seen_slot == Some(seen_slot) {
            self.replay_state.record_sstore(
                NONCE_PRECOMPILE_ADDRESS,
                seen_slot,
                seen_expiry,
                U256::from(expiring_nonce.valid_before),
            );
        } else {
            self.replay_state.push_slot(TxSlotChange {
                address: NONCE_PRECOMPILE_ADDRESS,
                slot: seen_slot,
                original: seen_expiry,
                current: U256::from(expiring_nonce.valid_before),
                written: true,
            });
        }

        let next = ptr
            .checked_add(U256::ONE)
            .filter(|next| *next < capacity)
            .unwrap_or(U256::ZERO);
        self.replay_state.push_slot(TxSlotChange {
            address: NONCE_PRECOMPILE_ADDRESS,
            slot: *EXPIRING_NONCE_RING_PTR_SLOT,
            original: ptr,
            current: next,
            written: true,
        });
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
        let mut accounts = Vec::with_capacity(6);
        for changes in executed.pending_state.account_changes() {
            accounts.push(AccountRead::new(changes.address, changes.original, spec)?);
        }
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
    pub(crate) fn new(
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
            commitment: if info.extension.is_empty() {
                B256::ZERO
            } else {
                account_config_commitment(info, spec).map_err(BlockExecutionError::other)?
            },
            empty: info.is_empty(),
        })
    }

    /// Fast-path comparison against a cached [`AccountInfo`] without re-computing
    /// `account_config_commitment` when the account has no extension.
    #[inline]
    fn matches_cached(
        &self,
        info: Option<&AccountInfo>,
        spec: TempoHardfork,
    ) -> Result<bool, BlockExecutionError> {
        let Some(info) = info else {
            return Ok(self.empty
                && self.code_hash == KECCAK256_EMPTY
                && self.commitment.is_zero());
        };
        if info.code_hash != self.code_hash || info.is_empty() != self.empty {
            return Ok(false);
        }
        if info.extension.is_empty() && self.commitment.is_zero() {
            return Ok(true);
        }
        Ok(
            account_config_commitment(info, spec).map_err(BlockExecutionError::other)?
                == self.commitment,
        )
    }
}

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
    /// during builder prewarm execution.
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
                let ring_slot = tempo_precompiles::nonce::expiring_nonce_ring_slot(effective_ptr);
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

    /// Creates replay data populated with parent-state slot values from a prewarm worker's
    /// uncommitted overlay cache.
    #[cfg(feature = "engine")]
    pub(crate) fn from_overlay_cache(
        hash: B256,
        valid_before: u64,
        cache: &evm2::evm::Cache,
        expiring_nonce_idx: Option<usize>,
        spec: TempoHardfork,
    ) -> Self {
        let nonce_manager = NonceManager::new();
        let seen_slot = nonce_manager.expiring_nonce_seen[hash].slot();
        if let Some(cached_account) = cache.accounts.get(&NONCE_PRECOMPILE_ADDRESS)
            && cached_account.is_none()
        {
            return Self {
                hash,
                seen_slot,
                valid_before,
                parent_seen_expiry: None,
                parent_ring_read: None,
            };
        }
        let Some(nonce_storage) = cache.storage.get(&NONCE_PRECOMPILE_ADDRESS) else {
            return Self {
                hash,
                seen_slot,
                valid_before,
                parent_seen_expiry: None,
                parent_ring_read: None,
            };
        };
        if nonce_storage.wiped {
            return Self {
                hash,
                seen_slot,
                valid_before,
                parent_seen_expiry: None,
                parent_ring_read: None,
            };
        }

        let slots = &nonce_storage.slots;
        let parent_seen_expiry = slots.get(&seen_slot).copied();
        let parent_ring_read = slots
            .get(&EXPIRING_NONCE_RING_PTR_SLOT)
            .and_then(|&ptr| u32::try_from(ptr).ok())
            .and_then(|parent_ptr| {
                let capacity = u64::from(spec.expiring_nonce_set_capacity());
                if capacity == 0 {
                    return None;
                }
                let effective_ptr = ((u64::from(parent_ptr)
                    + expiring_nonce_idx.unwrap_or(0) as u64)
                    % capacity) as u32;
                let ring_slot = tempo_precompiles::nonce::expiring_nonce_ring_slot(effective_ptr);
                let old_hash = slots.get(&ring_slot).copied()?;
                let (old_seen_slot, old_seen_expiry) = if old_hash.is_zero() {
                    (None, None)
                } else {
                    let evicted_slot =
                        nonce_manager.expiring_nonce_seen[B256::from(old_hash)].slot();
                    let evicted_expiry = slots.get(&evicted_slot).copied();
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

/// Threshold above which `tx_changes` builds an `(Address, U256)` lookup index to avoid
/// quadratic linear scans on transactions touching many distinct storage slots.
const TX_SLOT_INDEX_THRESHOLD: usize = 16;

#[derive(Debug, Default)]
pub struct StorageActionReplayState {
    /// Changes for the current transaction (flat reusable buffer; typical tx touches ~6 slots).
    tx_changes: Vec<TxSlotChange>,
    /// Optional `(address, slot) -> index` index populated only when `tx_changes.len() > TX_SLOT_INDEX_THRESHOLD`.
    tx_change_index: alloy_primitives::map::HashMap<(Address, U256), usize>,
    /// Expiring nonce replay state.
    expiring_nonce: ExpiringNonceReplayState,
}

impl StorageActionReplayState {
    /// Clears cached expiring-nonce state after execution that did not go through action replay.
    pub fn invalidate_expiring_nonce_cache(&mut self) {
        self.expiring_nonce.invalidate_cache();
    }

    /// Stores the value of a slot that has already been loaded for this transaction.
    #[inline]
    fn find_slot_mut(&mut self, address: Address, slot: U256) -> Option<&mut TxSlotChange> {
        if !self.tx_change_index.is_empty() {
            let idx = *self.tx_change_index.get(&(address, slot))?;
            return Some(&mut self.tx_changes[idx]);
        }
        self.tx_changes
            .iter_mut()
            .find(|c| c.slot == slot && c.address == address)
    }

    #[inline]
    fn push_slot(&mut self, change: TxSlotChange) {
        let idx = self.tx_changes.len();
        let key = (change.address, change.slot);
        self.tx_changes.push(change);
        if !self.tx_change_index.is_empty() {
            self.tx_change_index.insert(key, idx);
        } else if self.tx_changes.len() > TX_SLOT_INDEX_THRESHOLD {
            self.tx_change_index.reserve(self.tx_changes.len());
            for (i, entry) in self.tx_changes.iter().enumerate() {
                self.tx_change_index.insert((entry.address, entry.slot), i);
            }
        }
    }

    fn sstore(
        &mut self,
        address: Address,
        slot: U256,
        value: U256,
    ) -> Result<(), BlockExecutionError> {
        let change = self
            .find_slot_mut(address, slot)
            .ok_or(StorageActionReplayError::ActionConflict)?;
        change.current = value;
        change.written = true;
        Ok(())
    }

    #[allow(dead_code)]
    fn sstore_exact<DB>(
        &mut self,
        db: &CacheDB<DB>,
        address: Address,
        slot: U256,
        expected: U256,
        value: U256,
    ) -> Result<(), BlockExecutionError> {
        if let Some(change) = self.find_slot_mut(address, slot) {
            if change.current != expected {
                return Err(StorageActionReplayError::ActionConflict.into());
            }
            change.current = value;
            change.written = true;
            return Ok(());
        }
        let current = Self::cached_storage_value(db, address, slot).unwrap_or(expected);
        if current != expected {
            return Err(StorageActionReplayError::ActionConflict.into());
        }
        self.push_slot(TxSlotChange {
            address,
            slot,
            original: current,
            current: value,
            written: true,
        });
        Ok(())
    }

    /// Records a storage slot write with a known transaction-start value.
    fn record_sstore(&mut self, address: Address, slot: U256, original: U256, current: U256) {
        if let Some(change) = self.find_slot_mut(address, slot) {
            change.current = current;
            change.written = true;
        } else {
            self.push_slot(TxSlotChange {
                address,
                slot,
                original,
                current,
                written: true,
            });
        }
    }

    #[inline]
    fn sload_exact_cached<'a>(
        &mut self,
        cache: &'a evm2::evm::Cache,
        cursor: &mut StorageCacheCursor<'a>,
        address: Address,
        slot: U256,
        expected: U256,
    ) -> Result<U256, BlockExecutionError> {
        if let Some(change) = self.find_slot_mut(address, slot) {
            if change.current != expected {
                return Err(StorageActionReplayError::ActionConflict.into());
            }
            return Ok(change.current);
        }
        let current = cursor.get_storage(cache, address, slot).unwrap_or(expected);
        if current != expected {
            return Err(StorageActionReplayError::ActionConflict.into());
        }
        self.push_slot(TxSlotChange {
            address,
            slot,
            original: current,
            current,
            written: false,
        });
        Ok(current)
    }

    #[inline]
    fn sload_current_or_cached<'a>(
        &mut self,
        cache: &'a evm2::evm::Cache,
        cursor: &mut StorageCacheCursor<'a>,
        address: Address,
        slot: U256,
        fallback: U256,
    ) -> Result<U256, BlockExecutionError> {
        if let Some(change) = self.find_slot_mut(address, slot) {
            return Ok(change.current);
        }
        let current = cursor.get_storage(cache, address, slot).unwrap_or(fallback);
        self.push_slot(TxSlotChange {
            address,
            slot,
            original: current,
            current,
            written: false,
        });
        Ok(current)
    }

    #[inline]
    fn sstore_exact_cached<'a>(
        &mut self,
        cache: &'a evm2::evm::Cache,
        cursor: &mut StorageCacheCursor<'a>,
        address: Address,
        slot: U256,
        expected: U256,
        value: U256,
    ) -> Result<(), BlockExecutionError> {
        if let Some(change) = self.find_slot_mut(address, slot) {
            if change.current != expected {
                return Err(StorageActionReplayError::ActionConflict.into());
            }
            change.current = value;
            change.written = true;
            return Ok(());
        }
        let current = cursor.get_storage(cache, address, slot).unwrap_or(expected);
        if current != expected {
            return Err(StorageActionReplayError::ActionConflict.into());
        }
        self.push_slot(TxSlotChange {
            address,
            slot,
            original: current,
            current: value,
            written: true,
        });
        Ok(())
    }

    #[allow(dead_code)]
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
    #[allow(dead_code)]
    fn sload_exact<DB>(
        &mut self,
        db: &CacheDB<DB>,
        address: Address,
        slot: U256,
        expected: U256,
    ) -> Result<U256, BlockExecutionError> {
        if let Some(change) = self.find_slot_mut(address, slot) {
            if change.current != expected {
                return Err(StorageActionReplayError::ActionConflict.into());
            }
            return Ok(change.current);
        }
        let current = Self::cached_storage_value(db, address, slot).unwrap_or(expected);
        if current != expected {
            return Err(StorageActionReplayError::ActionConflict.into());
        }
        self.push_slot(TxSlotChange {
            address,
            slot,
            original: current,
            current,
            written: false,
        });
        Ok(current)
    }

    #[allow(dead_code)]
    fn sload_current_or<DB>(
        &mut self,
        db: &CacheDB<DB>,
        address: Address,
        slot: U256,
        fallback: U256,
    ) -> Result<U256, BlockExecutionError> {
        if let Some(change) = self.find_slot_mut(address, slot) {
            return Ok(change.current);
        }
        let current = Self::cached_storage_value(db, address, slot).unwrap_or(fallback);
        self.push_slot(TxSlotChange {
            address,
            slot,
            original: current,
            current,
            written: false,
        });
        Ok(current)
    }

    /// Resets the accumulated transaction changes.
    pub(crate) fn reset_tx_changes(&mut self) {
        self.tx_changes.clear();
        if !self.tx_change_index.is_empty() {
            self.tx_change_index.clear();
        }
        self.expiring_nonce.reset_pending_ring_ptr();
    }

    /// Commits the accumulated transaction changes to the state.
    pub(crate) fn commit_tx_changes(&mut self) {
        self.tx_changes.clear();
        if !self.tx_change_index.is_empty() {
            self.tx_change_index.clear();
        }
        self.expiring_nonce.commit_pending_ring_ptr();
    }
}

#[derive(Debug)]
struct TxSlotChange {
    address: Address,
    slot: U256,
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

#[inline]
pub(crate) fn clone_account_no_code(info: &AccountInfo) -> AccountInfo {
    AccountInfo {
        balance: info.balance,
        nonce: info.nonce,
        code_hash: info.code_hash,
        extension: info.extension.clone(),
        ..Default::default()
    }
}

pub(crate) static EXPIRING_NONCE_RING_PTR_SLOT: std::sync::LazyLock<U256> =
    std::sync::LazyLock::new(|| NonceManager::new().expiring_nonce_ring_ptr.slot());

#[derive(Default)]
enum CachedAccountStorage<'a> {
    #[default]
    Empty,
    NonExistent,
    Uncached,
    Storage(&'a evm2::evm::AccountStorageCache),
}

#[derive(Default)]
pub(crate) struct StorageCacheCursor<'a> {
    last_address: Option<Address>,
    state: CachedAccountStorage<'a>,
}

impl<'a> StorageCacheCursor<'a> {
    #[inline]
    pub(crate) fn get_storage(
        &mut self,
        cache: &'a evm2::evm::Cache,
        address: Address,
        slot: U256,
    ) -> Option<U256> {
        if self.last_address != Some(address) {
            self.last_address = Some(address);
            self.state = match cache.accounts.get(&address) {
                None => CachedAccountStorage::Uncached,
                Some(None) => CachedAccountStorage::NonExistent,
                Some(Some(_)) => match cache.storage.get(&address) {
                    Some(storage) => CachedAccountStorage::Storage(storage),
                    None => CachedAccountStorage::Uncached,
                },
            };
        }
        match self.state {
            CachedAccountStorage::NonExistent => Some(U256::ZERO),
            CachedAccountStorage::Storage(cached_storage) => {
                if let Some(&val) = cached_storage.slots.get(&slot) {
                    Some(val)
                } else {
                    cached_storage.wiped.then_some(U256::ZERO)
                }
            }
            CachedAccountStorage::Empty | CachedAccountStorage::Uncached => None,
        }
    }
}

const CONTENDED_MIN_SAMPLES: u8 = 8;
const CONTENDED_WINDOW_SIZE: u8 = 32;
const MAX_TRACKED_CONTENDED_TARGETS: usize = 32;

#[derive(Debug, Clone, Copy)]
struct ContendedTargetEntry {
    address: Address,
    history: u32,
    samples: u8,
    contended: bool,
}

impl ContendedTargetEntry {
    #[inline]
    fn record(&mut self, conflict: bool) -> bool {
        if self.contended {
            return true;
        }
        self.history = (self.history << 1) | u32::from(conflict);
        self.samples = self.samples.saturating_add(1).min(CONTENDED_WINDOW_SIZE);
        if self.samples >= CONTENDED_MIN_SAMPLES {
            let mask = if self.samples >= CONTENDED_WINDOW_SIZE {
                u32::MAX
            } else {
                (1u32 << self.samples) - 1
            };
            // Mark contended once the sliding window reaches >= 87.5% conflicts (7/8, 28/32).
            if (self.history & mask).count_ones() * 8 >= u32::from(self.samples) * 7 {
                self.contended = true;
            }
        }
        self.contended
    }
}

/// Per-block adaptive sliding-window circuit breaker for heavily contended contract targets.
#[derive(Debug, Default)]
pub struct ContendedTargetTracker {
    has_tracked: AtomicBool,
    has_contended: AtomicBool,
    entries: RwLock<Vec<ContendedTargetEntry>>,
}

impl ContendedTargetTracker {
    /// Creates an empty per-block contention tracker.
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns `true` if `target` has crossed the per-block contention threshold.
    #[inline]
    pub fn is_contended(&self, target: Address) -> bool {
        if !self.has_contended.load(Ordering::Acquire) {
            return false;
        }
        let entries = self
            .entries
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        entries
            .iter()
            .any(|entry| entry.address == target && entry.contended)
    }

    /// Records a successful replay commit against `target` in its sliding window.
    #[inline]
    pub fn record_success(&self, target: Address) {
        if !self.has_tracked.load(Ordering::Acquire) {
            return;
        }
        let mut entries = self
            .entries
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(entry) = entries.iter_mut().find(|entry| entry.address == target) {
            entry.record(false);
        }
    }

    /// Records one replay conflict against `target` and returns whether it is now contended.
    pub fn record_conflict(&self, target: Address) -> bool {
        let mut entries = self
            .entries
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        self.has_tracked.store(true, Ordering::Release);
        if let Some(entry) = entries.iter_mut().find(|entry| entry.address == target) {
            let tripped = entry.record(true);
            if tripped {
                self.has_contended.store(true, Ordering::Release);
            }
            return tripped;
        }
        let new_entry = ContendedTargetEntry {
            address: target,
            history: 1,
            samples: 1,
            contended: false,
        };
        if entries.len() < MAX_TRACKED_CONTENDED_TARGETS {
            entries.push(new_entry);
        } else if let Some((idx, _)) = entries
            .iter()
            .enumerate()
            .filter(|(_, entry)| !entry.contended)
            .min_by_key(|(_, entry)| entry.history.count_ones())
        {
            entries[idx] = new_entry;
        }
        false
    }
}

/// Returns the primary non-precompile EVM contract target used for per-block contention tracking.
#[inline]
pub fn primary_replay_target(tx: &TempoTxEnvelope, spec: TempoHardfork) -> Option<Address> {
    primary_replay_target_from_calls(&tx.as_aa()?.tx().calls, spec)
}

/// Returns the primary non-precompile EVM contract target from a slice of Tempo AA calls.
#[inline]
pub(crate) fn primary_replay_target_from_calls(
    calls: &[tempo_primitives::transaction::Call],
    spec: TempoHardfork,
) -> Option<Address> {
    calls.iter().find_map(|call| match call.to {
        TxKind::Call(to) if !to.is_tip20() && !to.is_precompile(spec) => Some(to),
        _ => None,
    })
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
        let sender = Address::repeat_byte(0x44);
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
            let result = executor.execute_recovered_with_actions(&tx, replay, |_| {});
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
        let sender = Address::repeat_byte(0x44);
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
            .execute_recovered_with_actions(&tx, replay, |_| {})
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
            .execute_recovered_with_actions(&tx, replay, |_| {})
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
            .iter()
            .find(|c| c.address == address && c.slot == slot)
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
            .iter()
            .find(|c| c.address == address && c.slot == slot)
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
            .iter()
            .find(|c| c.address == address && c.slot == slot)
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
            .iter()
            .find(|c| c.address == address && c.slot == slot)
            .expect("slot change recorded");
        assert_eq!(change.original, U256::from(11));
        assert_eq!(change.current, U256::from(14));
        assert!(change.written);
    }

    #[test_case::test_case(tempo_contracts::precompiles::PATH_USD_ADDRESS, true ; "tip20")]
    #[test_case::test_case(tempo_contracts::precompiles::TIP20_CHANNEL_RESERVE_ADDRESS, true ; "mpp_channel_reserve")]
    #[test_case::test_case(tempo_contracts::precompiles::STABLECOIN_DEX_ADDRESS, true ; "stablecoin_dex")]
    #[test_case::test_case(tempo_contracts::precompiles::NONCE_PRECOMPILE_ADDRESS, false ; "nonce_precompile_excluded")]
    #[test_case::test_case(Address::repeat_byte(0x99), false ; "arbitrary_evm_contract_excluded")]
    fn parallel_precompile_candidate_classification(target: Address, expected: bool) {
        let tx = TempoTxEnvelope::AA(tempo_primitives::AASigned::new_unhashed(
            tempo_primitives::TempoTransaction {
                chain_id: 1,
                nonce_key: tempo_primitives::transaction::TEMPO_EXPIRING_NONCE_KEY,
                gas_limit: 300_000,
                calls: vec![tempo_primitives::transaction::Call {
                    to: TxKind::Call(target),
                    value: U256::ZERO,
                    input: alloy_primitives::Bytes::new(),
                }],
                ..Default::default()
            },
            tempo_primitives::transaction::TempoSignature::Primitive(
                tempo_primitives::transaction::PrimitiveSignature::Secp256k1(
                    Signature::test_signature(),
                ),
            ),
        ));
        assert_eq!(
            is_parallel_precompile_candidate(&tx, TempoHardfork::T15),
            expected
        );
    }

    #[test]
    fn parallel_precompile_candidate_rejects_protocol_nonce_and_create() {
        let make_tx = |nonce_key: U256, to: TxKind| {
            TempoTxEnvelope::AA(tempo_primitives::AASigned::new_unhashed(
                tempo_primitives::TempoTransaction {
                    chain_id: 1,
                    nonce_key,
                    gas_limit: 300_000,
                    calls: vec![tempo_primitives::transaction::Call {
                        to,
                        value: U256::ZERO,
                        input: alloy_primitives::Bytes::new(),
                    }],
                    ..Default::default()
                },
                tempo_primitives::transaction::TempoSignature::Primitive(
                    tempo_primitives::transaction::PrimitiveSignature::Secp256k1(
                        Signature::test_signature(),
                    ),
                ),
            ))
        };
        assert!(!is_parallel_precompile_candidate(
            &make_tx(
                U256::ZERO,
                TxKind::Call(tempo_contracts::precompiles::PATH_USD_ADDRESS)
            ),
            TempoHardfork::T15,
        ));
        assert!(!is_parallel_precompile_candidate(
            &make_tx(
                tempo_primitives::transaction::TEMPO_EXPIRING_NONCE_KEY,
                TxKind::Create
            ),
            TempoHardfork::T15,
        ));
    }
}
