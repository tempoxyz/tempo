//! Value streaming from the payload builder to the state-root task.
//!
//! Streaming through the EVM state hook makes the builder thread build a full state update per
//! transaction: a vector of accounts, each with original and current info and a vector of
//! storage slots. Here the builder instead appends each committed transaction's changed values
//! to two flat buffers and sends them every few transactions; the state-root task hashes them on
//! its own thread. At the end of the block the task reconciles the streamed values against the
//! block's final state, which also covers changes made outside the transaction loop.

use alloy_primitives::Address;
use reth_engine_tree::tree::state_root_strategy::{
    FinalBlockState, PlainStateUpdate, StateRootUpdateHook,
};
use reth_primitives_traits::Account;
use std::sync::Arc;

/// Committed transactions whose values are batched into one message to the state-root task.
const FLUSH_TRANSACTIONS: usize = 8;

/// Builder side of value streaming.
///
/// Owns the state-root task's update hook. Dropping it without [`Self::finish`] ends the update
/// stream without the final state, which only happens on paths that abandon the build and cancel
/// the task with its handle.
#[derive(Debug)]
pub(crate) struct StateValueStream {
    hook: StateRootUpdateHook,
    update: PlainStateUpdate,
    /// Buffer lengths before the transaction being recorded, restored if it does not commit.
    committed: (usize, usize),
    transactions: usize,
}

impl StateValueStream {
    pub(crate) fn new(hook: StateRootUpdateHook) -> Self {
        Self {
            hook,
            update: PlainStateUpdate::with_capacity(64, 128),
            committed: (0, 0),
            transactions: 0,
        }
    }

    /// Records the values a transaction changed. They are sent only after [`Self::commit`].
    pub(crate) fn record<'a>(
        &mut self,
        changes: impl Iterator<Item = evm2::evm::AccountChanges<'a>>,
    ) {
        self.discard();
        for account in changes {
            let address: Address = account.address;
            if account.is_info_changed() {
                self.update
                    .accounts
                    .push((address, account.current.map(Account::from)));
            }
            for (slot, value) in account.storage.changed_slots() {
                self.update.storage.push((address, *slot, value.current));
            }
        }
    }

    /// Keeps the values recorded for the transaction that just committed.
    pub(crate) fn commit(&mut self) {
        self.committed = (self.update.accounts.len(), self.update.storage.len());
        self.transactions += 1;
        if self.transactions >= FLUSH_TRANSACTIONS {
            self.flush();
        }
    }

    /// Drops the values recorded since the last committed transaction.
    pub(crate) fn discard(&mut self) {
        self.update.accounts.truncate(self.committed.0);
        self.update.storage.truncate(self.committed.1);
    }

    fn flush(&mut self) {
        self.transactions = 0;
        self.committed = (0, 0);
        if self.update.is_empty() {
            return;
        }
        let capacity = (
            self.update.accounts.capacity(),
            self.update.storage.capacity(),
        );
        let update = std::mem::replace(
            &mut self.update,
            PlainStateUpdate::with_capacity(capacity.0, capacity.1),
        );
        self.hook.on_plain_state_update(update);
    }

    /// Sends the remaining values and the block's final state, and ends the update stream.
    pub(crate) fn finish(mut self, final_state: Arc<dyn FinalBlockState>) {
        self.discard();
        self.flush();
        self.hook.finish_with_final_state(final_state);
    }
}
