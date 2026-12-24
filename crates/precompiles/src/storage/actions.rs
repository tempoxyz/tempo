use std::{cell::RefCell, rc::Rc};

use alloy_primitives::{Address, B256, U256};
use tempo_contracts::precompiles::TIP_FEE_MANAGER_ADDRESS;

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum StorageAction {
    /// Records an SLOAD opcode.
    Sload(Address, U256, U256),
    /// Records whether a fee-token balance covers the maximum transaction fee.
    ///
    /// Fields: token address, balance slot, observed balance, required fee, and affordability.
    FeeTokenBalanceCheck(Address, U256, U256, U256, bool),
    /// Records an SSTORE opcode.
    ///
    /// `address` - Account address
    /// `key` - Storage slot key
    /// `sload_value` - Slot value before store
    /// `value` - New value to store
    Sstore(Address, U256, U256, U256),
    /// Records an increment of a storage slot by delta.
    ///
    /// If the slot **was** zero before incrementing,
    /// [`Self::Sload`] and [`Self::Sstore`] are recorded instead.
    ///
    /// `address` - Account address
    /// `key` - Storage slot key
    /// `sload_value` - Slot value before increment
    /// `delta` - Amount to increment by
    Sinc(Address, U256, U256, U256),
    /// Records a decrement of a storage slot by delta.
    ///
    /// If the slot **became** zero as a result of decrementing,
    /// [`Self::Sload`] and [`Self::Sstore`] are recorded instead.
    ///
    /// `address` - Account address
    /// `key` - Storage slot key
    /// `sload_value` - Slot value before decrement
    /// `delta` - Amount to decrement by
    Sdec(Address, U256, U256, U256),
    /// Records a FeeAMM pool fee swap over a packed pool slot.
    ///
    /// `key` - Storage slot key.
    /// `sload_value` - Packed pool slot value before the swap.
    /// `amount_in` - Amount of tokens to swap in.
    /// `value` - Packed pool slot value after the swap.
    ///
    /// `amount_out` can be calculated using [`compute_amount_out`](crate::tip_fee_manager::amm::compute_amount_out).
    /// Replay recomputes the new slot from the current pool, so `value` is what this execution
    /// wrote, not a precondition.
    FeeAmmSwap(U256, U256, U256, U256),
    /// Records a liquidity check for a FeeAMM pool.
    ///
    /// `key` - Storage slot key.
    /// `sload_value` - Packed pool slot value before the liquidity check.
    /// `amount_out` - Amount of tokens to swap out.
    /// `has_enough_liquidity` - Whether the pool has enough liquidity.
    FeeAmmLiquidityCheck(U256, U256, U256, bool),
    /// Records an account's configuration commitment before and after; equal for a read.
    ///
    /// Commitments live in the account extension, not in a storage slot.
    ConfigCommitment(Address, B256, B256),
    /// Marks where a step of the transaction's fee lifecycle starts or ends. It changes no state.
    Marker(FeeHook),
    /// Starts the actions of a precompile checkpoint that was reverted, up to the matching
    /// [`Self::RollbackEnd`]. Rollbacks nest.
    ///
    /// The actions inside still happened and their reads still constrain replay, but their
    /// writes were undone when the checkpoint reverted: after the matching end, every slot and
    /// commitment they wrote holds its value from before the start again.
    RollbackStart,
    /// Ends the actions of the reverted checkpoint the last unmatched [`Self::RollbackStart`]
    /// started.
    RollbackEnd,
}

/// Brackets a protocol fee hook. The actions between a hook's start marker and the next
/// [`Self::End`] are the hook's own. A hook that fails records no end marker.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FeeHook {
    /// Pre-tx fee hook starts, charging `amount` of `token` to `payer`. Emits no logs.
    PreTx {
        payer: Address,
        token: Address,
        amount: U256,
    },
    /// Post-tx fee hook starts, refunding `refund` of `amount`. Its fee transfer is log `log`.
    PostTx { refund: U256, log: usize },
    /// The fee hook the last marker started returned.
    End,
}

impl StorageAction {
    /// Returns the address of the storage action.
    pub fn address(&self) -> Address {
        match self {
            Self::Sload(address, ..)
            | Self::FeeTokenBalanceCheck(address, ..)
            | Self::Sstore(address, ..)
            | Self::Sinc(address, ..)
            | Self::Sdec(address, ..)
            | Self::ConfigCommitment(address, ..) => *address,
            Self::FeeAmmSwap(..)
            | Self::FeeAmmLiquidityCheck(..)
            | Self::Marker(_)
            | Self::RollbackStart
            | Self::RollbackEnd => TIP_FEE_MANAGER_ADDRESS,
        }
    }

    /// Pairs each action in `actions` with whether a reverted checkpoint undid it, skipping the
    /// rollback markers themselves.
    pub fn with_rollbacks(actions: &[Self]) -> impl Iterator<Item = (Self, bool)> + '_ {
        let mut depth = 0usize;
        actions.iter().filter_map(move |&action| match action {
            Self::RollbackStart => {
                depth += 1;
                None
            }
            Self::RollbackEnd => {
                depth = depth.saturating_sub(1);
                None
            }
            action => Some((action, depth > 0)),
        })
    }
}

/// Buffer for recording EVM [storage actions](StorageAction).
#[derive(Debug, Clone)]
pub enum StorageActions {
    Disabled,
    Enabled(Rc<RefCell<StorageActionsState>>),
}

/// Shared mutable state for [`StorageActions`] clones.
#[derive(Debug, Default)]
pub struct StorageActionsState {
    actions: Vec<StorageAction>,
    /// The depth of the current unrecorded actions scope.
    ///
    /// Incremented on each [`StorageActions::unrecorded`] call,
    /// and decremented on exit from it.
    ///
    /// Allows for nesting multiple unrecorded scopes, while [`StorageActions::recorded`]
    /// can temporarily reset the depth to resume normal recording inside such a scope.
    unrecorded_depth: usize,
    /// Whether execution ran code whose storage accesses are not recorded, such as a nested call
    /// from a precompile, so that the actions cannot replay the transaction.
    unreplayable: bool,
    /// Buffer lengths at each open checkpoint, innermost last.
    checkpoints: Vec<usize>,
}

impl StorageActions {
    /// Returns an [`StorageActions`] instance with actions recording disabled.
    pub fn disabled() -> Self {
        Self::Disabled
    }

    /// Returns an [`StorageActions`] instance with actions recording enabled.
    pub fn enabled() -> Self {
        Self::Enabled(Rc::default())
    }

    /// Enables actions recording.
    pub fn enable(&mut self) {
        match self {
            Self::Disabled => *self = Self::enabled(),
            Self::Enabled(_) => self.clear(),
        }
    }

    /// Returns true if actions recording is enabled.
    pub fn is_enabled(&self) -> bool {
        matches!(self, Self::Enabled(_))
    }

    /// Clears recorded storage actions without releasing the backing allocation.
    pub fn clear(&self) {
        match self {
            Self::Disabled => {}
            Self::Enabled(state) => {
                let mut state = state.borrow_mut();
                state.actions.clear();
                state.unreplayable = false;
                state.checkpoints.clear();
            }
        }
    }

    /// Replaces the recorded storage actions with an empty buffer, returning the previous actions.
    pub fn take(&self) -> Option<Vec<StorageAction>> {
        self.replace(Vec::new())
    }

    /// Replaces the recorded storage actions with the given ones, returning the previous actions.
    pub fn replace(&self, actions: Vec<StorageAction>) -> Option<Vec<StorageAction>> {
        match self {
            Self::Disabled => None,
            Self::Enabled(state) => {
                let mut state = state.borrow_mut();
                // Open checkpoints index into the replaced buffer.
                state.checkpoints.clear();
                Some(std::mem::replace(&mut state.actions, actions))
            }
        }
    }

    /// Marks the actions as unable to replay the transaction, until [`Self::take_replay`] or
    /// [`Self::clear`] resets them.
    pub fn mark_unreplayable(&self) {
        if let Self::Enabled(state) = self {
            state.borrow_mut().unreplayable = true;
        }
    }

    /// Takes the actions for replay: `None` when disabled or
    /// [marked unreplayable](Self::mark_unreplayable).
    pub fn take_replay(&self) -> Option<Vec<StorageAction>> {
        let Self::Enabled(state) = self else {
            return None;
        };
        let replayable = !state.borrow().unreplayable;
        state.borrow_mut().unreplayable = false;
        self.take().filter(|_| replayable)
    }

    /// Runs a closure where [`Self::record`] calls are suppressed.
    pub fn unrecorded<R>(&self, f: impl FnOnce() -> R) -> R {
        let _guard = self.unrecorded_guard();
        f()
    }

    /// Runs a closure where [`Self::record`] calls are recorded even inside an unrecorded scope.
    pub fn recorded<R>(&self, f: impl FnOnce() -> R) -> R {
        let _guard = self.recorded_guard();
        f()
    }

    /// Enters a scope where [`Self::record`] calls are suppressed.
    fn unrecorded_guard(&self) -> Option<UnrecordedStorageActionsGuard> {
        if let Self::Enabled(state) = self {
            state.borrow_mut().unrecorded_depth += 1;
            Some(UnrecordedStorageActionsGuard(self.clone()))
        } else {
            None
        }
    }

    /// Enters a scope where [`Self::record`] calls are recorded.
    fn recorded_guard(&self) -> Option<RecordedStorageActionsGuard> {
        if let Self::Enabled(state) = self {
            let mut state = state.borrow_mut();
            let previous_unrecorded_depth = state.unrecorded_depth;
            state.unrecorded_depth = 0;
            Some(RecordedStorageActionsGuard {
                actions: self.clone(),
                previous_unrecorded_depth,
            })
        } else {
            None
        }
    }

    /// Records an action if recording is enabled and the current scope is recorded.
    pub fn record(&self, action: StorageAction) {
        if let Self::Enabled(state) = self {
            let mut state = state.borrow_mut();
            if state.unrecorded_depth == 0 {
                state.actions.push(action);
            }
        }
    }

    /// Records an action if recording is enabled, even inside an unrecorded scope.
    pub fn record_always(&self, action: StorageAction) {
        if let Self::Enabled(state) = self {
            state.borrow_mut().actions.push(action);
        }
    }

    /// Opens a checkpoint over the actions recorded from now on.
    pub fn checkpoint(&self) {
        if let Self::Enabled(state) = self {
            let mut state = state.borrow_mut();
            let len = state.actions.len();
            state.checkpoints.push(len);
        }
    }

    /// Commits the innermost checkpoint: its actions stay part of the enclosing scope.
    pub fn checkpoint_commit(&self) {
        if let Self::Enabled(state) = self {
            state.borrow_mut().checkpoints.pop();
        }
    }

    /// Reverts the innermost checkpoint, bracketing the actions it recorded with
    /// [`StorageAction::RollbackStart`] and [`StorageAction::RollbackEnd`].
    pub fn checkpoint_revert(&self) {
        if let Self::Enabled(state) = self {
            let mut state = state.borrow_mut();
            if let Some(start) = state.checkpoints.pop()
                && start < state.actions.len()
            {
                state.actions.insert(start, StorageAction::RollbackStart);
                state.actions.push(StorageAction::RollbackEnd);
            }
        }
    }
}

/// Unrecorded storage-actions scope guard.
#[derive(Debug)]
struct UnrecordedStorageActionsGuard(StorageActions);

impl Drop for UnrecordedStorageActionsGuard {
    fn drop(&mut self) {
        if let StorageActions::Enabled(state) = &self.0 {
            let mut state = state.borrow_mut();
            state.unrecorded_depth = state
                .unrecorded_depth
                .checked_sub(1)
                .expect("unrecorded storage action scope underflow");
        }
    }
}

/// Recorded storage-actions scope guard.
#[derive(Debug)]
struct RecordedStorageActionsGuard {
    actions: StorageActions,
    previous_unrecorded_depth: usize,
}

impl Drop for RecordedStorageActionsGuard {
    fn drop(&mut self) {
        if let StorageActions::Enabled(state) = &self.actions {
            state.borrow_mut().unrecorded_depth = self.previous_unrecorded_depth;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_unrecorded_record_always() {
        let actions = StorageActions::enabled();
        let address = Address::repeat_byte(0x42);
        let key = U256::from(7);

        actions.record(StorageAction::Sload(address, key, U256::ONE));

        actions.unrecorded(|| {
            actions.record(StorageAction::Sstore(
                address,
                key,
                U256::ONE,
                U256::from(2),
            ));

            actions.unrecorded(|| {
                actions.record(StorageAction::Sinc(
                    address,
                    key,
                    U256::from(2),
                    U256::from(3),
                ));
                actions.record_always(StorageAction::FeeAmmSwap(
                    key,
                    U256::from(3),
                    U256::from(4),
                    U256::from(5),
                ));
            });

            actions.record(StorageAction::Sdec(
                address,
                key,
                U256::from(5),
                U256::from(6),
            ));
        });

        actions.record(StorageAction::Sstore(
            address,
            key,
            U256::ONE,
            U256::from(8),
        ));

        assert_eq!(
            actions.take(),
            Some(vec![
                StorageAction::Sload(address, key, U256::ONE),
                StorageAction::FeeAmmSwap(key, U256::from(3), U256::from(4), U256::from(5)),
                StorageAction::Sstore(address, key, U256::ONE, U256::from(8)),
            ])
        );
    }

    #[test]
    fn test_recorded_scope_resumes_recording() {
        let actions = StorageActions::enabled();
        let address = Address::repeat_byte(0x42);
        let key = U256::from(7);

        actions.unrecorded(|| {
            actions.record(StorageAction::Sload(address, key, U256::ONE));

            actions.recorded(|| {
                actions.record(StorageAction::Sstore(
                    address,
                    key,
                    U256::ONE,
                    U256::from(2),
                ));

                actions.unrecorded(|| {
                    actions.record(StorageAction::Sinc(
                        address,
                        key,
                        U256::from(2),
                        U256::from(3),
                    ));
                });

                actions.record(StorageAction::Sdec(
                    address,
                    key,
                    U256::from(5),
                    U256::from(6),
                ));
            });

            actions.record(StorageAction::Sload(address, key, U256::from(7)));
        });

        actions.record(StorageAction::Sstore(
            address,
            key,
            U256::ONE,
            U256::from(8),
        ));

        assert_eq!(
            actions.take(),
            Some(vec![
                StorageAction::Sstore(address, key, U256::ONE, U256::from(2)),
                StorageAction::Sdec(address, key, U256::from(5), U256::from(6)),
                StorageAction::Sstore(address, key, U256::ONE, U256::from(8)),
            ])
        );
    }

    #[test]
    fn test_unreplayable_actions_are_not_taken_for_replay() {
        let actions = StorageActions::enabled();
        let action = StorageAction::Sload(Address::ZERO, U256::ONE, U256::ONE);

        // The mark survives `take` and `replace`, and is reset with the buffer.
        actions.record(action);
        actions.mark_unreplayable();
        assert_eq!(actions.take(), Some(vec![action]));
        assert_eq!(actions.replace(vec![action]), Some(vec![]));
        assert_eq!(actions.take_replay(), None);
        assert_eq!(actions.take_replay(), Some(vec![]));

        actions.record(action);
        actions.mark_unreplayable();
        actions.clear();
        actions.record(action);
        assert_eq!(actions.take_replay(), Some(vec![action]));
    }

    #[test]
    fn test_reverted_checkpoints_bracket_their_actions() {
        let actions = StorageActions::enabled();
        let read = |v: u64| StorageAction::Sload(Address::ZERO, U256::ONE, U256::from(v));

        actions.record(read(0));
        actions.checkpoint();
        actions.record(read(1));
        actions.checkpoint();
        actions.record(read(2));
        actions.checkpoint_revert();
        actions.checkpoint();
        actions.checkpoint_revert();
        actions.checkpoint_commit();
        actions.checkpoint();
        actions.record(read(3));
        actions.checkpoint_revert();

        let recorded = actions.take().unwrap();
        assert_eq!(
            recorded,
            vec![
                read(0),
                read(1),
                StorageAction::RollbackStart,
                read(2),
                StorageAction::RollbackEnd,
                StorageAction::RollbackStart,
                read(3),
                StorageAction::RollbackEnd,
            ]
        );
        assert_eq!(
            StorageAction::with_rollbacks(&recorded).collect::<Vec<_>>(),
            vec![
                (read(0), false),
                (read(1), false),
                (read(2), true),
                (read(3), true)
            ]
        );
    }
}
