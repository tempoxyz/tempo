//! General speculative EVM parallel replay for arbitrary contract calls.
//!
//! Combines exact read-set verification for EVM contract accounts and storage slots (from
//! [`PendingState`]) with commutative [`StorageAction`] replay for TIP-20 balances, FeeManager
//! pools/collected fees, and expiring nonces.

use crate::{
    ExpiringNonceReplay, StorageActionReplay, StorageActionReplayError, TempoBlockExecutor,
    TempoEvmTypes, TempoHardfork, TempoTxResult,
    action_replay::{EXPIRING_NONCE_RING_PTR_SLOT, StorageCacheCursor, clone_account_no_code},
};
use alloy_consensus::transaction::{Transaction as _, TxHashRef};
use alloy_primitives::{
    Address, B256, TxKind, U256,
    map::{HashMap, HashSet},
};
use evm2::{
    TxResult, TxResultWithState,
    evm::{AccountExtension, AccountInfo, DynDatabase, PendingState},
};
use reth_evm::{BlockExecutionError, BlockExecutor, execute::map_database_error};
use tempo_contracts::precompiles::TIP_FEE_MANAGER_ADDRESS;
use tempo_precompiles::{
    NONCE_PRECOMPILE_ADDRESS,
    nonce::NonceManager,
    storage::StorageAction,
    tip_fee_manager::amm::{Pool, compute_amount_out},
};
use tempo_primitives::{TempoAddressExt as _, TempoTxEnvelope};

/// Precomputed transaction replay produced by a background worker.
#[derive(Debug)]
pub enum TxReplay {
    /// Semantic storage-action replay for pure Tempo precompile transactions.
    Actions(StorageActionReplay),
    /// Speculative full-EVM replay for arbitrary contract transactions.
    Speculative(SpeculativeEvmReplay),
}

/// Returns true if `tx` is eligible for speculative full-EVM parallel replay.
///
/// Requires T1B+, an AA transaction with a 2D or expiring nonce, no EIP-7702 or inline key
/// authorizations, no CREATE calls, and no direct calls to `NONCE_PRECOMPILE_ADDRESS`.
pub fn is_speculative_evm_candidate(tx: &TempoTxEnvelope, spec: TempoHardfork) -> bool {
    if !spec.is_t1b() {
        return false;
    }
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
    inner
        .calls
        .iter()
        .all(|call| matches!(call.to, TxKind::Call(to) if to != NONCE_PRECOMPILE_ADDRESS))
}

/// Exact transaction-start snapshot of an account loaded during speculative EVM execution.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExactAccountRead {
    pub address: Address,
    pub exists: bool,
    pub nonce: u64,
    pub balance: U256,
    pub code_hash: B256,
    pub extension: AccountExtension,
}

impl ExactAccountRead {
    fn from_original(address: Address, info: Option<&AccountInfo>) -> Self {
        match info {
            None => Self {
                address,
                exists: false,
                nonce: 0,
                balance: U256::ZERO,
                code_hash: B256::ZERO,
                extension: AccountExtension::default(),
            },
            Some(info) => Self {
                address,
                exists: true,
                nonce: info.nonce,
                balance: info.balance,
                code_hash: info.code_hash,
                extension: info.extension.clone(),
            },
        }
    }

    #[inline]
    fn matches_cached(&self, cached: Option<&AccountInfo>) -> bool {
        match (self.exists, cached) {
            (false, None) => true,
            (true, Some(info)) => {
                info.nonce == self.nonce
                    && info.balance == self.balance
                    && info.code_hash == self.code_hash
                    && info.extension == self.extension
            }
            _ => false,
        }
    }
}

/// Exact storage slot read/write captured from a speculative EVM execution.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExactSlotAccess {
    pub address: Address,
    pub slot: U256,
    pub original: U256,
    pub current: U256,
    pub written: bool,
}

/// Precomputed speculative replay for an arbitrary EVM contract transaction.
#[derive(Debug)]
pub struct SpeculativeEvmReplay {
    /// Precomputed transaction result (gas, logs, status, output).
    pub result: TxResult<TempoEvmTypes>,
    /// Exact account snapshots that must match the live block cache before committing.
    pub accounts: Vec<ExactAccountRead>,
    /// Exact storage reads/writes for non-commutative contract and precompile slots.
    pub exact_slots: Vec<ExactSlotAccess>,
    /// Commutative precompile actions (TIP-20 balances, FeeManager pools/fees) replayed
    /// dynamically against the live block state.
    pub commutative_actions: Vec<StorageAction>,
    /// Semantic expiring-nonce replay data (for `NONCE_PRECOMPILE_ADDRESS`).
    pub expiring_nonce: Option<ExpiringNonceReplay>,
}

impl SpeculativeEvmReplay {
    /// Builds a speculative replay from a detached worker execution and its recorded precompile
    /// [`StorageAction`]s.
    pub fn from_executed(
        executed: TxResultWithState<TempoEvmTypes>,
        actions: Vec<StorageAction>,
        expiring_nonce: Option<ExpiringNonceReplay>,
        expiring_nonce_idx: Option<usize>,
        spec: TempoHardfork,
    ) -> Option<Self> {
        if !executed.result.status {
            return None;
        }

        let mut slot_classes: HashMap<(Address, U256), bool> = HashMap::default();
        for action in &actions {
            match *action {
                StorageAction::ConfigCommitment(..) => return None,
                StorageAction::Marker(_) => {}
                StorageAction::Sload(addr, key, _) | StorageAction::Sstore(addr, key, ..) => {
                    if addr.is_tip20() || addr == TIP_FEE_MANAGER_ADDRESS {
                        slot_classes.insert((addr, key), false);
                    }
                }
                StorageAction::FeeTokenBalanceCheck(addr, key, ..)
                | StorageAction::Sinc(addr, key, ..)
                | StorageAction::Sdec(addr, key, ..) => {
                    if addr.is_tip20() || addr == TIP_FEE_MANAGER_ADDRESS {
                        slot_classes.entry((addr, key)).or_insert(true);
                    }
                }
                StorageAction::FeeAmmSwap(key, ..)
                | StorageAction::FeeAmmLiquidityCheck(key, ..) => {
                    slot_classes
                        .entry((TIP_FEE_MANAGER_ADDRESS, key))
                        .or_insert(true);
                }
            }
        }

        let allowed_nonce_slots: Option<HashSet<U256>> = if let Some(en) = expiring_nonce {
            let nonce_changes = executed
                .pending_state
                .account_changes_for(&NONCE_PRECOMPILE_ADDRESS)?;
            let ring_ptr_slot = *EXPIRING_NONCE_RING_PTR_SLOT;
            let ring_ptr = nonce_changes
                .storage
                .slots
                .get(&ring_ptr_slot)?
                .value
                .original;
            let ptr_u32: u32 = ring_ptr.try_into().ok()?;
            let capacity = spec.expiring_nonce_set_capacity();
            let effective_ptr = ((u64::from(ptr_u32) + expiring_nonce_idx.unwrap_or(0) as u64)
                % u64::from(capacity)) as u32;
            let ring_slot = tempo_precompiles::nonce::expiring_nonce_ring_slot(effective_ptr);
            let old_hash = nonce_changes.storage.slots.get(&ring_slot)?.value.original;
            let mut set = HashSet::with_capacity_and_hasher(4, Default::default());
            set.insert(ring_ptr_slot);
            set.insert(en.seen_slot);
            set.insert(ring_slot);
            if !old_hash.is_zero() {
                let old_seen_slot =
                    NonceManager::new().expiring_nonce_seen[B256::from(old_hash)].slot();
                set.insert(old_seen_slot);
            }
            Some(set)
        } else {
            None
        };

        let mut accounts = Vec::with_capacity(8);
        let mut exact_slots = Vec::with_capacity(16);
        let mut commutative_expected: HashMap<(Address, U256), (U256, U256)> = HashMap::default();

        for changes in executed.pending_state.account_changes() {
            if changes.created
                || changes.selfdestructed
                || changes.storage.wiped
                || changes.code.is_some()
                || changes.original != changes.current
            {
                return None;
            }
            if changes.touched && changes.original.is_some_and(AccountInfo::is_empty) {
                return None;
            }

            accounts.push(ExactAccountRead::from_original(
                changes.address,
                changes.original,
            ));

            for (&slot, storage_slot) in &changes.storage.slots {
                if changes.address == NONCE_PRECOMPILE_ADDRESS
                    && let Some(allowed) = &allowed_nonce_slots
                {
                    if !allowed.contains(&slot) {
                        return None;
                    }
                    continue;
                }
                if slot_classes.get(&(changes.address, slot)) == Some(&true) {
                    commutative_expected.insert(
                        (changes.address, slot),
                        (storage_slot.value.original, storage_slot.value.current),
                    );
                } else {
                    exact_slots.push(ExactSlotAccess {
                        address: changes.address,
                        slot,
                        original: storage_slot.value.original,
                        current: storage_slot.value.current,
                        written: storage_slot.value.is_changed(),
                    });
                }
            }
        }

        let mut commutative_actions = Vec::with_capacity(commutative_expected.len() * 2);
        let mut simulated: HashMap<(Address, U256), U256> = commutative_expected
            .iter()
            .map(|(&k, &(orig, _))| (k, orig))
            .collect();

        for action in actions {
            let key = match action {
                StorageAction::FeeTokenBalanceCheck(addr, slot, ..)
                | StorageAction::Sinc(addr, slot, ..)
                | StorageAction::Sdec(addr, slot, ..) => (addr, slot),
                StorageAction::FeeAmmSwap(slot, ..)
                | StorageAction::FeeAmmLiquidityCheck(slot, ..) => (TIP_FEE_MANAGER_ADDRESS, slot),
                StorageAction::Sload(..)
                | StorageAction::Sstore(..)
                | StorageAction::ConfigCommitment(..)
                | StorageAction::Marker(_) => continue,
            };
            if slot_classes.get(&key) != Some(&true) {
                continue;
            }
            let cur = simulated.get_mut(&key)?;
            match action {
                StorageAction::FeeTokenBalanceCheck(_, _, _, required, sufficient) => {
                    if (*cur >= required) != sufficient {
                        return None;
                    }
                }
                StorageAction::Sinc(_, _, sload_val, delta) => {
                    if cur.is_zero() && !sload_val.is_zero() {
                        return None;
                    }
                    *cur = cur.checked_add(delta)?;
                }
                StorageAction::Sdec(_, _, sload_val, delta) => {
                    let next = cur.checked_sub(delta)?;
                    if next.is_zero() && !sload_val.saturating_sub(delta).is_zero() {
                        return None;
                    }
                    *cur = next;
                }
                StorageAction::FeeAmmSwap(_, _, amount_in) => {
                    let mut pool = Pool::decode_from_slot(*cur);
                    let amount_out = compute_amount_out(amount_in).ok()?;
                    pool.apply_swap(amount_in, amount_out).ok()?;
                    *cur = pool.encode_to_slot().ok()?;
                }
                StorageAction::FeeAmmLiquidityCheck(_, _, amount_out, has_enough) => {
                    let pool = Pool::decode_from_slot(*cur);
                    if pool.has_enough_reserve_validator_token(amount_out) != has_enough {
                        return None;
                    }
                }
                _ => unreachable!(),
            }
            commutative_actions.push(action);
        }

        for (key, &(_, expected_current)) in &commutative_expected {
            if simulated.get(key).copied() != Some(expected_current) {
                return None;
            }
        }

        Some(Self {
            result: executed.result,
            accounts,
            exact_slots,
            commutative_actions,
            expiring_nonce,
        })
    }

    /// Builds a speculative replay directly from live EVM state during Reth's
    /// `PrewarmCacheTask` (`transact_and_discard`) before transaction finalization.
    #[cfg(feature = "engine")]
    pub(crate) fn from_prewarm_state(
        state: &mut evm2::evm::State<'_>,
        result: TxResult<TempoEvmTypes>,
        actions: Vec<StorageAction>,
        expiring_nonce: Option<ExpiringNonceReplay>,
        expiring_nonce_idx: Option<usize>,
        spec: TempoHardfork,
    ) -> Option<Self> {
        if !result.status {
            return None;
        }
        let mut touched_accounts: Vec<Address> = Vec::with_capacity(4);
        for entry in state.journal() {
            if let evm2::evm::JournalEntry::AccountChange {
                address, previous, ..
            } = entry
            {
                if previous.as_ref().is_some_and(AccountInfo::is_empty) {
                    return None;
                }
                if !touched_accounts.contains(address) {
                    touched_accounts.push(*address);
                }
            }
        }
        for addr in touched_accounts {
            let orig = state.overlay_db().cache.accounts.get(&addr)?.clone();
            let handle = state.account(&addr).ok()?;
            let cur = handle.get();
            let unchanged = match (orig.as_ref(), cur) {
                (None, None) => true,
                (Some(a), Some(b)) => {
                    a.nonce == b.nonce
                        && a.balance == b.balance
                        && a.code_hash == b.code_hash
                        && a.extension == b.extension
                }
                _ => false,
            };
            if !unchanged {
                return None;
            }
        }

        let mut slot_classes: HashMap<(Address, U256), bool> = HashMap::default();
        for action in &actions {
            match *action {
                StorageAction::ConfigCommitment(..) => return None,
                StorageAction::Marker(_) => {}
                StorageAction::Sload(addr, key, _) | StorageAction::Sstore(addr, key, ..) => {
                    if addr.is_tip20() || addr == TIP_FEE_MANAGER_ADDRESS {
                        slot_classes.insert((addr, key), false);
                    }
                }
                StorageAction::FeeTokenBalanceCheck(addr, key, ..)
                | StorageAction::Sinc(addr, key, ..)
                | StorageAction::Sdec(addr, key, ..) => {
                    if addr.is_tip20() || addr == TIP_FEE_MANAGER_ADDRESS {
                        slot_classes.entry((addr, key)).or_insert(true);
                    }
                }
                StorageAction::FeeAmmSwap(key, ..)
                | StorageAction::FeeAmmLiquidityCheck(key, ..) => {
                    slot_classes
                        .entry((TIP_FEE_MANAGER_ADDRESS, key))
                        .or_insert(true);
                }
            }
        }

        let cache = &state.overlay_db().cache;
        let orig_storage = |addr: &Address, slot: &U256| -> Option<U256> {
            match cache.accounts.get(addr)? {
                None => Some(U256::ZERO),
                Some(_) => match cache.storage.get(addr) {
                    Some(s) => match s.slots.get(slot).copied() {
                        Some(v) => Some(v),
                        None if s.wiped => Some(U256::ZERO),
                        None => None,
                    },
                    None => None,
                },
            }
        };

        let allowed_nonce_slots: Option<HashSet<U256>> = if let Some(en) = expiring_nonce {
            let ring_ptr_slot = *EXPIRING_NONCE_RING_PTR_SLOT;
            let ring_ptr = orig_storage(&NONCE_PRECOMPILE_ADDRESS, &ring_ptr_slot)?;
            let ptr_u32: u32 = ring_ptr.try_into().ok()?;
            let capacity = spec.expiring_nonce_set_capacity();
            let effective_ptr = ((u64::from(ptr_u32) + expiring_nonce_idx.unwrap_or(0) as u64)
                % u64::from(capacity)) as u32;
            let ring_slot = tempo_precompiles::nonce::expiring_nonce_ring_slot(effective_ptr);
            let old_hash = orig_storage(&NONCE_PRECOMPILE_ADDRESS, &ring_slot)?;
            let mut set = HashSet::with_capacity_and_hasher(4, Default::default());
            set.insert(ring_ptr_slot);
            set.insert(en.seen_slot);
            set.insert(ring_slot);
            if !old_hash.is_zero() {
                let old_seen_slot =
                    NonceManager::new().expiring_nonce_seen[B256::from(old_hash)].slot();
                set.insert(old_seen_slot);
            }
            Some(set)
        } else {
            None
        };

        let mut accounts = Vec::with_capacity(8);
        let mut exact_slots = Vec::with_capacity(16);
        let mut commutative_expected: HashMap<(Address, U256), (U256, U256)> = HashMap::default();

        for (&addr, slots) in state.loaded_accounts() {
            let orig_acct = cache.accounts.get(&addr)?;
            accounts.push(ExactAccountRead::from_original(addr, orig_acct.as_ref()));
            for &slot in slots {
                if addr == NONCE_PRECOMPILE_ADDRESS
                    && let Some(allowed) = &allowed_nonce_slots
                {
                    if !allowed.contains(&slot) {
                        return None;
                    }
                    continue;
                }
                let original = orig_storage(&addr, &slot)?;
                let current = state.get_storage(&addr, &slot)?;
                if slot_classes.get(&(addr, slot)) == Some(&true) {
                    commutative_expected.insert((addr, slot), (original, current));
                } else {
                    exact_slots.push(ExactSlotAccess {
                        address: addr,
                        slot,
                        original,
                        current,
                        written: original != current,
                    });
                }
            }
        }

        let mut commutative_actions = Vec::with_capacity(commutative_expected.len() * 2);
        let mut simulated: HashMap<(Address, U256), U256> = commutative_expected
            .iter()
            .map(|(&k, &(orig, _))| (k, orig))
            .collect();

        for action in actions {
            let key = match action {
                StorageAction::FeeTokenBalanceCheck(addr, slot, ..)
                | StorageAction::Sinc(addr, slot, ..)
                | StorageAction::Sdec(addr, slot, ..) => (addr, slot),
                StorageAction::FeeAmmSwap(slot, ..)
                | StorageAction::FeeAmmLiquidityCheck(slot, ..) => (TIP_FEE_MANAGER_ADDRESS, slot),
                StorageAction::Sload(..)
                | StorageAction::Sstore(..)
                | StorageAction::ConfigCommitment(..)
                | StorageAction::Marker(_) => continue,
            };
            if slot_classes.get(&key) != Some(&true) {
                continue;
            }
            let cur = simulated.get_mut(&key)?;
            match action {
                StorageAction::FeeTokenBalanceCheck(_, _, _, required, sufficient) => {
                    if (*cur >= required) != sufficient {
                        return None;
                    }
                }
                StorageAction::Sinc(_, _, sload_val, delta) => {
                    if cur.is_zero() && !sload_val.is_zero() {
                        return None;
                    }
                    *cur = cur.checked_add(delta)?;
                }
                StorageAction::Sdec(_, _, sload_val, delta) => {
                    let next = cur.checked_sub(delta)?;
                    if next.is_zero() && !sload_val.saturating_sub(delta).is_zero() {
                        return None;
                    }
                    *cur = next;
                }
                StorageAction::FeeAmmSwap(_, _, amount_in) => {
                    let mut pool = Pool::decode_from_slot(*cur);
                    let amount_out = compute_amount_out(amount_in).ok()?;
                    pool.apply_swap(amount_in, amount_out).ok()?;
                    *cur = pool.encode_to_slot().ok()?;
                }
                StorageAction::FeeAmmLiquidityCheck(_, _, amount_out, has_enough) => {
                    let pool = Pool::decode_from_slot(*cur);
                    if pool.has_enough_reserve_validator_token(amount_out) != has_enough {
                        return None;
                    }
                }
                _ => unreachable!(),
            }
            commutative_actions.push(action);
        }

        for (key, &(_, expected_current)) in &commutative_expected {
            if simulated.get(key).copied() != Some(expected_current) {
                return None;
            }
        }

        Some(Self {
            result,
            accounts,
            exact_slots,
            commutative_actions,
            expiring_nonce,
        })
    }
}

impl TempoBlockExecutor<'_> {
    /// Commits either a [`StorageActionReplay`] or a [`SpeculativeEvmReplay`].
    pub fn execute_recovered_replay(
        &mut self,
        original: &TempoTxEnvelope,
        replay: TxReplay,
        result_closure: impl FnOnce(&TempoTxResult),
    ) -> Result<(), BlockExecutionError> {
        match replay {
            TxReplay::Actions(replay) => {
                self.execute_recovered_with_actions(original, replay, result_closure)
            }
            TxReplay::Speculative(replay) => {
                self.execute_recovered_speculative(original, replay, result_closure)
            }
        }
    }

    /// Commits either a [`StorageActionReplay`] or a [`SpeculativeEvmReplay`] and returns its
    /// [`reth_evm::GasOutput`].
    #[allow(dead_code)]
    pub(crate) fn execute_recovered_replay_gas(
        &mut self,
        original: &TempoTxEnvelope,
        replay: TxReplay,
    ) -> Result<reth_evm::GasOutput, BlockExecutionError> {
        match replay {
            TxReplay::Actions(replay) => self.execute_recovered_with_actions_gas(original, replay),
            TxReplay::Speculative(replay) => {
                self.execute_recovered_speculative_gas(original, replay)
            }
        }
    }

    /// Commits a precomputed [`SpeculativeEvmReplay`] after verifying all exact reads and
    /// replaying commutative precompile actions against live block state.
    pub fn execute_recovered_speculative(
        &mut self,
        original: &TempoTxEnvelope,
        replay: SpeculativeEvmReplay,
        result_closure: impl FnOnce(&TempoTxResult),
    ) -> Result<(), BlockExecutionError> {
        let SpeculativeEvmReplay {
            result,
            accounts,
            exact_slots,
            mut commutative_actions,
            expiring_nonce,
        } = replay;
        self.replay_state.reset_tx_changes();

        if !result.status {
            return Err(StorageActionReplayError::TransactionExecutionFailed.into());
        }

        let is_system_tx = self.validate_tx_pre_execution(original)?;
        let state = self
            .replay_speculative(
                &accounts,
                &exact_slots,
                commutative_actions.drain(..),
                expiring_nonce,
            )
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
        result_closure(&tx_result);

        self.commit_validated_transaction(next_section, tx_result)
            .inspect_err(|_| self.replay_state.reset_tx_changes())?;

        Ok(())
    }

    /// Commits a precomputed [`SpeculativeEvmReplay`] and returns its [`reth_evm::GasOutput`].
    #[allow(dead_code)]
    pub(crate) fn execute_recovered_speculative_gas(
        &mut self,
        original: &TempoTxEnvelope,
        replay: SpeculativeEvmReplay,
    ) -> Result<reth_evm::GasOutput, BlockExecutionError> {
        let SpeculativeEvmReplay {
            result,
            accounts,
            exact_slots,
            mut commutative_actions,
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
            .replay_speculative(
                &accounts,
                &exact_slots,
                commutative_actions.drain(..),
                expiring_nonce,
            )
            .inspect_err(|_| self.replay_state.reset_tx_changes())?;

        let cfg = self.evm().version();
        let block_gas_used = if cfg.feature(evm2::EvmFeatures::EIP8037) {
            result.execution_gas_spent()
        } else {
            result.tx_gas_used()
        };
        let is_payment = self.is_payment(original);
        self.validate_tx(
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

        self.commit_transaction(tx_result)
            .inspect_err(|_| self.replay_state.reset_tx_changes())
    }

    fn replay_speculative(
        &mut self,
        accounts: &[ExactAccountRead],
        exact_slots: &[ExactSlotAccess],
        commutative_actions: impl IntoIterator<Item = StorageAction>,
        expiring_nonce: Option<ExpiringNonceReplay>,
    ) -> Result<PendingState, BlockExecutionError> {
        {
            let cache = &self.inner.evm().overlay_db().cache;
            for read in accounts {
                if let Some(cached) = cache.accounts.get(&read.address)
                    && !read.matches_cached(cached.as_ref())
                {
                    return Err(StorageActionReplayError::ActionConflict.into());
                }
            }
            let mut cursor = StorageCacheCursor::default();
            for access in exact_slots {
                if let Some(live) = cursor.get_storage(cache, access.address, access.slot)
                    && live != access.original
                {
                    return Err(StorageActionReplayError::ActionConflict.into());
                }
            }
        }

        let mut state = self.replay_actions(&[], commutative_actions, expiring_nonce)?;

        let db = self.inner.evm_mut().overlay_db_mut();
        for access in exact_slots {
            if !access.written {
                continue;
            }
            if state.account_changes_for(&access.address).is_none() {
                let original = match db.cache.accounts.get(&access.address) {
                    Some(cached) => cached.as_ref().map(clone_account_no_code),
                    None => db
                        .get_account(&access.address)
                        .map_err(map_database_error)?
                        .map(|info| clone_account_no_code(&info)),
                };
                let current = original.as_ref().map(clone_account_no_code);
                state.insert_account(access.address, original, current);
            }
            state.insert_storage(access.address, access.slot, access.original, access.current);
        }

        Ok(state)
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        TempoBlockEnv, TempoTxEnv,
        test_utils::{TestExecutorBuilder, test_chainspec},
    };
    use alloy_consensus::transaction::Recovered;
    use alloy_primitives::{Bytes, Signature, address};
    use evm2::{
        bytecode::Bytecode,
        evm::{AccountInfo, InMemoryDB},
    };
    use reth_evm::BlockExecutorFactory as _;
    use std::num::NonZeroU64;
    use tempo_contracts::precompiles::PATH_USD_ADDRESS;
    use tempo_primitives::{
        AASigned, TempoTransaction,
        transaction::{Call, PrimitiveSignature, TEMPO_EXPIRING_NONCE_KEY, TempoSignature},
    };

    // Reads shared slot 0, hashes 64B calldata 32x, writes 3 unique storage slots.
    const DISJOINT_CONTRACT_HEX: &str = "600054506040600060003760205b60406000206000526001900380600d57506000518054504290556020600020339055604060002043905500";
    // Increments shared slot 0: SSTORE(0, ADD(SLOAD(0), 1)).
    const COUNTER_CONTRACT_HEX: &str = "60005460010160005500";

    fn make_aa_tx(
        sender: Address,
        target: Address,
        input: Bytes,
        nonce: u64,
        valid_before: u64,
    ) -> Recovered<TempoTxEnvelope> {
        let tx = TempoTransaction {
            chain_id: 42431,
            max_priority_fee_per_gas: 1,
            max_fee_per_gas: 2,
            gas_limit: 2_000_000,
            calls: vec![Call {
                to: TxKind::Call(target),
                value: U256::ZERO,
                input,
            }],
            nonce_key: TEMPO_EXPIRING_NONCE_KEY,
            nonce,
            fee_token: Some(PATH_USD_ADDRESS),
            valid_before: NonZeroU64::new(valid_before),
            ..Default::default()
        };
        let env = TempoTxEnvelope::AA(AASigned::new_unhashed(
            tx,
            TempoSignature::Primitive(PrimitiveSignature::Secp256k1(Signature::test_signature())),
        ));
        Recovered::new_unchecked(env, sender)
    }

    fn setup_db(contract: Address, bytecode_hex: &str) -> InMemoryDB {
        let mut db = InMemoryDB::default();
        let code = Bytecode::new_raw(Bytes::from(
            alloy_primitives::hex::decode(bytecode_hex).unwrap(),
        ));
        db.insert_account_info(
            &contract,
            AccountInfo::default().with_nonce(1).with_code(code),
        );
        db.insert_account_storage(&contract, &U256::ZERO, &U256::from(42));
        db.insert_account_info(
            &NONCE_PRECOMPILE_ADDRESS,
            AccountInfo::default().with_code(Bytecode::new_raw(Bytes::from_static(&[0xef]))),
        );
        db.insert_account_info(
            &PATH_USD_ADDRESS,
            AccountInfo::default().with_code(Bytecode::new_raw(Bytes::from_static(&[0xef]))),
        );
        db.insert_account_info(
            &TIP_FEE_MANAGER_ADDRESS,
            AccountInfo::default().with_code(Bytecode::new_raw(Bytes::from_static(&[0xef]))),
        );
        // Seed PATH_USD currency = "USD" and non-zero balances for senders + FeeManager so
        // real commutative TIP-20 fee collection and refunds are exercised in the test.
        let path_usd =
            tempo_precompiles::tip20::TIP20Token::from_address_unchecked(PATH_USD_ADDRESS);
        let usd = alloy_primitives::uint!(
            0x5553440000000000000000000000000000000000000000000000000000000006_U256
        );
        db.insert_account_storage(
            &PATH_USD_ADDRESS,
            &tempo_precompiles::tip20::slots::CURRENCY,
            &usd,
        );
        let allow_policy = alloy_primitives::uint!(
            0x0000000000000000000000010000000000000000000000000000000000000000_U256
        );
        db.insert_account_storage(
            &PATH_USD_ADDRESS,
            &tempo_precompiles::tip20::slots::TRANSFER_POLICY_ID,
            &allow_policy,
        );
        db.insert_account_storage(
            &PATH_USD_ADDRESS,
            &path_usd.balances[TIP_FEE_MANAGER_ADDRESS].slot(),
            &U256::from(1_000_000_000u64),
        );
        let fee_mgr = tempo_precompiles::tip_fee_manager::TipFeeManager::new();
        db.insert_account_storage(
            &TIP_FEE_MANAGER_ADDRESS,
            &fee_mgr.collected_fees[Address::ZERO][PATH_USD_ADDRESS].slot(),
            &U256::from(1_000_000_000u64),
        );
        for i in 1u8..=16 {
            db.insert_account_storage(
                &PATH_USD_ADDRESS,
                &path_usd.balances[Address::repeat_byte(i)].slot(),
                &U256::from(1_000_000_000_000u64),
            );
        }
        db
    }

    #[test]
    fn speculative_evm_disjoint_contract_calls_match_serial_bit_for_bit() {
        let chainspec = test_chainspec();
        let spec = TempoHardfork::T15;
        let contract = address!("0x000000000000000000000000000000000000cafe");
        let db = setup_db(contract, DISJOINT_CONTRACT_HEX);

        let txs: Vec<Recovered<TempoTxEnvelope>> = (0..8u64)
            .map(|i| {
                let sender = Address::repeat_byte((i + 1) as u8);
                let mut input = [0u8; 64];
                input[31] = (i + 10) as u8;
                input[63] = (i + 100) as u8;
                make_aa_tx(sender, contract, Bytes::copy_from_slice(&input), i + 1, 10)
            })
            .collect();

        // 1. Precompute speculative replays in parallel against the parent DB.
        let mut replays = Vec::new();
        for (idx, recovered) in txs.iter().enumerate() {
            let mut version =
                tempo_chainspec::gas_params::version(evm2::SpecId::OSAKA, spec, false);
            version.chain_id = 42431;
            version.features.remove(evm2::EvmFeatures::BALANCE_CHECK);
            version.features.remove(evm2::EvmFeatures::BALANCE_TOP_UP);
            let evm_config = crate::TempoEvmConfig::new(chainspec.clone());
            let mut worker = evm_config.evm_with_env(
                db.clone(),
                crate::TempoEvmEnv {
                    spec,
                    version,
                    block: TempoBlockEnv {
                        number: U256::from(1),
                        gas_limit: U256::from(30_000_000),
                        basefee: U256::ONE,
                        ..Default::default()
                    },
                },
            );
            evm_config.record_storage_actions(&mut worker);
            let mut tx_env = TempoTxEnv::from(recovered.clone());
            tx_env.set_expiring_nonce_idx(Some(idx));
            let env = Recovered::new_unchecked(tx_env, recovered.signer());
            let executed = worker.transact(&env).unwrap().detach();
            let actions = worker.ext().actions.take_replay().unwrap();
            let en = ExpiringNonceReplay::new(env.unique_tx_identifier(), 10);
            let replay =
                SpeculativeEvmReplay::from_executed(executed, actions, Some(en), Some(idx), spec)
                    .expect("disjoint EVM tx must produce SpeculativeEvmReplay");
            replays.push(replay);
        }

        // 2. Execute serially.
        let mut serial_exec = TestExecutorBuilder::default()
            .with_spec(spec)
            .with_epoch_length(100)
            .build(db.clone(), &chainspec);
        for tx in &txs {
            let env = Recovered::new_unchecked(TempoTxEnv::from(tx.clone()), tx.signer());
            serial_exec.execute_transaction((env, tx.clone())).unwrap();
        }
        let (serial_out, _) = serial_exec.finish_with_block_access_list().unwrap();

        // 3. Execute via SpeculativeEvmReplay.
        let mut par_exec = TestExecutorBuilder::default()
            .with_spec(spec)
            .with_epoch_length(100)
            .build(db, &chainspec);
        for (tx, replay) in txs.iter().zip(replays) {
            par_exec
                .execute_recovered_speculative(tx.inner(), replay, |_| {})
                .expect("disjoint speculative replay must commit without conflict");
        }
        let (par_out, _) = par_exec.finish_with_block_access_list().unwrap();

        assert_eq!(par_out.result.gas_used, serial_out.result.gas_used);
        assert_eq!(par_out.result.receipts, serial_out.result.receipts);
        assert_eq!(par_out.state, serial_out.state);
    }

    #[test]
    fn speculative_evm_shared_slot_conflict_falls_back_and_matches_serial() {
        let chainspec = test_chainspec();
        let spec = TempoHardfork::T15;
        let contract = address!("0x000000000000000000000000000000000000beef");
        let db = setup_db(contract, COUNTER_CONTRACT_HEX);

        let txs = vec![
            make_aa_tx(Address::repeat_byte(1), contract, Bytes::new(), 1, 10),
            make_aa_tx(Address::repeat_byte(2), contract, Bytes::new(), 2, 10),
        ];

        let mut replays = Vec::new();
        for (idx, recovered) in txs.iter().enumerate() {
            let mut version =
                tempo_chainspec::gas_params::version(evm2::SpecId::OSAKA, spec, false);
            version.chain_id = 42431;
            version.features.remove(evm2::EvmFeatures::BALANCE_CHECK);
            version.features.remove(evm2::EvmFeatures::BALANCE_TOP_UP);
            let evm_config = crate::TempoEvmConfig::new(chainspec.clone());
            let mut worker = evm_config.evm_with_env(
                db.clone(),
                crate::TempoEvmEnv {
                    spec,
                    version,
                    block: TempoBlockEnv {
                        number: U256::from(1),
                        gas_limit: U256::from(30_000_000),
                        basefee: U256::ONE,
                        ..Default::default()
                    },
                },
            );
            evm_config.record_storage_actions(&mut worker);
            let mut tx_env = TempoTxEnv::from(recovered.clone());
            tx_env.set_expiring_nonce_idx(Some(idx));
            let env = Recovered::new_unchecked(tx_env, recovered.signer());
            let executed = worker.transact(&env).unwrap().detach();
            let actions = worker.ext().actions.take_replay().unwrap();
            let en = ExpiringNonceReplay::new(env.unique_tx_identifier(), 10);
            replays.push(
                SpeculativeEvmReplay::from_executed(executed, actions, Some(en), Some(idx), spec)
                    .unwrap(),
            );
        }

        let mut serial_exec = TestExecutorBuilder::default()
            .with_spec(spec)
            .with_epoch_length(100)
            .build(db.clone(), &chainspec);
        for tx in &txs {
            let env = Recovered::new_unchecked(TempoTxEnv::from(tx.clone()), tx.signer());
            serial_exec.execute_transaction((env, tx.clone())).unwrap();
        }
        let (serial_out, _) = serial_exec.finish_with_block_access_list().unwrap();

        let mut par_exec = TestExecutorBuilder::default()
            .with_spec(spec)
            .with_epoch_length(100)
            .build(db, &chainspec);
        let mut iter = txs.iter().zip(replays);
        let (tx0, r0) = iter.next().unwrap();
        par_exec
            .execute_recovered_speculative(tx0.inner(), r0, |_| {})
            .unwrap();
        let (tx1, r1) = iter.next().unwrap();
        let err = par_exec
            .execute_recovered_speculative(tx1.inner(), r1, |_| {})
            .unwrap_err();
        assert_eq!(
            StorageActionReplayError::from_block_execution_error(&err),
            Some(StorageActionReplayError::ActionConflict)
        );
        par_exec.invalidate_expiring_nonce_cache();
        let env1 = Recovered::new_unchecked(TempoTxEnv::from(tx1.clone()), tx1.signer());
        par_exec.execute_transaction((env1, tx1.clone())).unwrap();
        let (par_out, _) = par_exec.finish_with_block_access_list().unwrap();

        assert_eq!(par_out.result.gas_used, serial_out.result.gas_used);
        assert_eq!(par_out.result.receipts, serial_out.result.receipts);
        assert_eq!(par_out.state, serial_out.state);
    }

    #[cfg(feature = "engine")]
    #[test]
    fn unified_prewarm_cache_task_records_and_replays_bit_for_bit() {
        use reth_evm::{
            ConfigureEvm as _, Evm as _, EvmEnv as _, precompile_cache::PrecompileCacheMap,
        };
        let chainspec = test_chainspec();
        let spec = TempoHardfork::T15;
        let contract = address!("0x000000000000000000000000000000000000cafe");
        let db = setup_db(contract, DISJOINT_CONTRACT_HEX);

        let txs: Vec<Recovered<TempoTxEnvelope>> = (0..8u64)
            .map(|i| {
                let sender = Address::repeat_byte((i + 1) as u8);
                let mut input = [0u8; 64];
                input[31] = (i + 10) as u8;
                input[63] = (i + 100) as u8;
                make_aa_tx(sender, contract, Bytes::copy_from_slice(&input), i + 1, 10)
            })
            .collect();

        // Run Reth PrewarmCacheTask's exact worker EVM path: evm_with_precompile_cache(false)
        // with nonce_check & balance_check disabled, executing via transact_and_discard.
        let evm_config =
            crate::TempoEvmConfig::new(chainspec.clone()).with_parallel_validator(true);
        let mut version = tempo_chainspec::gas_params::version(evm2::SpecId::OSAKA, spec, false);
        version.chain_id = 42431;
        version.features.remove(evm2::EvmFeatures::BALANCE_CHECK);
        version.features.remove(evm2::EvmFeatures::BALANCE_TOP_UP);
        let prewarm_env = crate::TempoEvmEnv {
            spec,
            version,
            block: TempoBlockEnv {
                number: U256::from(1),
                gas_limit: U256::from(30_000_000),
                basefee: U256::ONE,
                ..Default::default()
            },
        }
        .with_nonce_check_disabled()
        .with_balance_check_disabled();

        let table = std::sync::Arc::new(crate::engine::PrewarmReplayTable::new(txs.len(), spec));
        let mut prewarm_evm = evm_config.evm_with_precompile_cache(
            db.clone(),
            prewarm_env,
            PrecompileCacheMap::default(),
            false,
        );

        let mut envs = Vec::with_capacity(txs.len());
        for (idx, tx) in txs.iter().enumerate() {
            let mut tx_env = TempoTxEnv::from(tx.clone());
            tx_env.set_expiring_nonce_idx(Some(idx));
            tx_env.set_parallel_replay_handle(crate::transaction::ParallelReplayHandle {
                table: table.clone(),
                index: idx,
            });
            let recovered_env = Recovered::new_unchecked(tx_env, tx.signer());
            prewarm_evm
                .transact_and_discard(&recovered_env, |_| ())
                .expect("prewarm transact_and_discard must succeed");
            envs.push(recovered_env);
        }

        // Verify every slot was populated by PrewarmCacheTask.
        let mut par_exec = TestExecutorBuilder::default()
            .with_spec(spec)
            .with_epoch_length(100)
            .build(db.clone(), &chainspec);
        for (idx, (env, tx)) in envs.into_iter().zip(txs.iter()).enumerate() {
            let replay = table
                .try_take(idx)
                .expect("prewarm must populate replay table slot");
            assert!(matches!(replay, TxReplay::Speculative(_)));
            // Put it back via a fresh handle and let execute_transaction consume it seamlessly.
            table.store(idx, replay);
            par_exec.execute_transaction((env, tx.clone())).unwrap();
        }
        let (par_out, _) = par_exec.finish_with_block_access_list().unwrap();

        let mut serial_exec = TestExecutorBuilder::default()
            .with_spec(spec)
            .with_epoch_length(100)
            .build(db, &chainspec);
        for tx in &txs {
            let env = Recovered::new_unchecked(TempoTxEnv::from(tx.clone()), tx.signer());
            serial_exec.execute_transaction((env, tx.clone())).unwrap();
        }
        let (serial_out, _) = serial_exec.finish_with_block_access_list().unwrap();

        assert_eq!(par_out.result.gas_used, serial_out.result.gas_used);
        assert_eq!(par_out.result.receipts, serial_out.result.receipts);
        assert_eq!(par_out.state, serial_out.state);
    }

    #[cfg(feature = "engine")]
    #[test]
    fn unified_prewarm_cache_task_records_tip20_actions_bit_for_bit() {
        use alloy_sol_types::SolCall;
        use reth_evm::{
            ConfigureEvm as _, Evm as _, EvmEnv as _, precompile_cache::PrecompileCacheMap,
        };
        use tempo_precompiles::tip20::ITIP20;

        let chainspec = test_chainspec();
        let spec = TempoHardfork::T15;
        let contract = address!("0x000000000000000000000000000000000000cafe");
        let db = setup_db(contract, DISJOINT_CONTRACT_HEX);

        let txs: Vec<Recovered<TempoTxEnvelope>> = (0..6u64)
            .map(|i| {
                let sender = Address::repeat_byte((i + 1) as u8);
                let recip = Address::repeat_byte((i + 20) as u8);
                let input = ITIP20::transferCall {
                    to: recip,
                    amount: U256::from(100 + i),
                }
                .abi_encode()
                .into();
                make_aa_tx(sender, PATH_USD_ADDRESS, input, i + 1, 10)
            })
            .collect();

        let evm_config =
            crate::TempoEvmConfig::new(chainspec.clone()).with_parallel_validator(true);
        let mut version = tempo_chainspec::gas_params::version(evm2::SpecId::OSAKA, spec, false);
        version.chain_id = 42431;
        version.features.remove(evm2::EvmFeatures::BALANCE_CHECK);
        version.features.remove(evm2::EvmFeatures::BALANCE_TOP_UP);
        let prewarm_env = crate::TempoEvmEnv {
            spec,
            version,
            block: TempoBlockEnv {
                number: U256::from(1),
                gas_limit: U256::from(30_000_000),
                basefee: U256::ONE,
                ..Default::default()
            },
        }
        .with_nonce_check_disabled()
        .with_balance_check_disabled();

        let table = std::sync::Arc::new(crate::engine::PrewarmReplayTable::new(txs.len(), spec));
        let mut prewarm_evm = evm_config.evm_with_precompile_cache(
            db.clone(),
            prewarm_env,
            PrecompileCacheMap::default(),
            false,
        );

        let mut envs = Vec::with_capacity(txs.len());
        for (idx, tx) in txs.iter().enumerate() {
            let mut tx_env = TempoTxEnv::from(tx.clone());
            tx_env.set_expiring_nonce_idx(Some(idx));
            tx_env.set_parallel_replay_handle(crate::transaction::ParallelReplayHandle {
                table: table.clone(),
                index: idx,
            });
            let recovered_env = Recovered::new_unchecked(tx_env, tx.signer());
            prewarm_evm
                .transact_and_discard(&recovered_env, |_| ())
                .expect("prewarm transact_and_discard must succeed");
            envs.push(recovered_env);
        }

        let mut par_exec = TestExecutorBuilder::default()
            .with_spec(spec)
            .with_epoch_length(100)
            .build(db.clone(), &chainspec);
        for (idx, (env, tx)) in envs.into_iter().zip(txs.iter()).enumerate() {
            let replay = table
                .try_take(idx)
                .expect("prewarm must populate TIP-20 replay table slot");
            assert!(matches!(replay, TxReplay::Actions(_)));
            table.store(idx, replay);
            par_exec.execute_transaction((env, tx.clone())).unwrap();
        }
        let (par_out, _) = par_exec.finish_with_block_access_list().unwrap();

        let mut serial_exec = TestExecutorBuilder::default()
            .with_spec(spec)
            .with_epoch_length(100)
            .build(db, &chainspec);
        for tx in &txs {
            let env = Recovered::new_unchecked(TempoTxEnv::from(tx.clone()), tx.signer());
            serial_exec.execute_transaction((env, tx.clone())).unwrap();
        }
        let (serial_out, _) = serial_exec.finish_with_block_access_list().unwrap();

        assert_eq!(par_out.result.gas_used, serial_out.result.gas_used);
        assert_eq!(par_out.result.receipts, serial_out.result.receipts);
        assert_eq!(par_out.state, serial_out.state);
    }
}
