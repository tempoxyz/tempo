//! A state-aware iterator over the best transactions in the tempo pool.

use crate::transaction::TempoPooledTransaction;
use alloy_primitives::{
    Address, U256,
    map::{AddressMap, U256Map, hash_map},
};
use evm2::evm::{AccountChanges, StateChangeSink, StorageChange};
use reth_evm::BlockTransactionResult;
use reth_primitives_traits::transaction::error::InvalidTransactionError;
use reth_transaction_pool::{
    BestTransactions, ValidPoolTransaction, error::InvalidPoolTransactionError,
};
use std::sync::Arc;
use tempo_evm::TempoEvmTypes;
use tempo_precompiles::tip20::is_tip20_prefix;

pub type BestTransaction = Arc<ValidPoolTransaction<TempoPooledTransaction>>;

struct DecreasedBalancesSink<'a>(&'a mut U256Map<U256>);

impl StateChangeSink for DecreasedBalancesSink<'_> {
    type Error = core::convert::Infallible;

    fn storage(&mut self, change: StorageChange) -> Result<(), Self::Error> {
        if change.current < change.original {
            self.0.insert(change.key, change.current);
            Ok(())
        } else {
            self.storage_read(change.address, change.key, change.current)
        }
    }

    fn storage_read(&mut self, _: Address, key: U256, value: U256) -> Result<(), Self::Error> {
        if let Some(balance) = self.0.get_mut(&key) {
            *balance = value;
        }
        Ok(())
    }
}

/// A [`BestTransactions`] wrapper that tracks execution state changes and skips
/// transactions that would fail due to state mutations from previously
/// included transactions.
pub struct StateAwareBestTransactions<I> {
    inner: I,
    /// Latest values of slots that decreased during this build, grouped by TIP-20 token.
    /// Used to check whether a candidate's fee payer can still cover its fee cost.
    decreased_balances: AddressMap<U256Map<U256>>,
    /// Ordered fallback fee tokens active for the block being built.
    fallback_fee_tokens: &'static [Address],
}

impl<I> StateAwareBestTransactions<I>
where
    I: BestTransactions,
    I::Item: StateAwarePoolTransaction,
{
    /// Wraps an existing [`BestTransactions`] iterator.
    ///
    /// `fallback_fee_tokens` lists the tokens execution may fall back to when no transaction
    /// field or fee-manager rule selects the fee token.
    pub fn new(inner: I, fallback_fee_tokens: &'static [Address]) -> Self {
        Self {
            inner,
            decreased_balances: AddressMap::default(),
            fallback_fee_tokens,
        }
    }

    /// Processes a new transaction execution result and collects any relevant
    /// state changes that might affect other transactions validity.
    pub fn on_new_result<R: BlockTransactionResult<TempoEvmTypes>>(&mut self, result: &R) {
        for account in result.result().pending_state.account_changes() {
            self.update_balances(account);
        }
    }

    fn update_balances(&mut self, account: AccountChanges<'_>) {
        if !is_tip20_prefix(account.address) || account.storage.slots.is_empty() {
            return;
        }

        match self.decreased_balances.entry(account.address) {
            hash_map::Entry::Occupied(mut entry) => {
                // Reads can refresh a tracked slot. Let EVM2 classify reads after a wipe too.
                let Ok(()) = account.visit(&mut DecreasedBalancesSink(entry.get_mut()));
            }
            hash_map::Entry::Vacant(entry) => {
                // Until the first decrease there are no tracked slots to refresh.
                let balances: U256Map<_> = account
                    .storage
                    .changed_slots()
                    .filter_map(|(&key, value)| {
                        (value.current < value.original).then_some((key, value.current))
                    })
                    .collect();
                if !balances.is_empty() {
                    entry.insert(balances);
                }
            }
        }
    }

    fn tracked_balance(&self, (token, slot): (Address, U256)) -> Option<U256> {
        self.decreased_balances.get(&token)?.get(&slot).copied()
    }

    /// Returns whether execution may pay the fee with another fallback token.
    ///
    /// Untracked balances may have grown during the block, so they count as sufficient.
    fn may_use_other_fallback_token(
        &self,
        tx: &BestTransaction,
        (token, slot): (Address, U256),
        fee: U256,
    ) -> bool {
        tx.transaction.is_fallback_fee_token()
            && self.fallback_fee_tokens.iter().any(|&candidate| {
                // TIP-20 balance slots share a layout.
                candidate != token
                    && self
                        .tracked_balance((candidate, slot))
                        .is_none_or(|balance| balance >= fee)
            })
    }
}

impl<I> Iterator for StateAwareBestTransactions<I>
where
    I: BestTransactions,
    I::Item: StateAwarePoolTransaction,
{
    type Item = I::Item;

    fn next(&mut self) -> Option<Self::Item> {
        loop {
            let tx = self.inner.next()?;
            let best_tx = tx.best_transaction();

            let Some(key) = best_tx.transaction.fee_balance_slot() else {
                debug_assert!(false, "pool transaction must have cached fee_balance_slot");
                continue;
            };

            let fee = best_tx.transaction.fee_token_cost();
            if let Some(balance) = self.tracked_balance(key)
                && balance < fee
                && !self.may_use_other_fallback_token(best_tx, key, fee)
            {
                self.inner.mark_invalid(
                    &tx,
                    InvalidPoolTransactionError::Consensus(
                        InvalidTransactionError::InsufficientFunds((balance, fee).into()),
                    ),
                );
                continue;
            }

            return Some(tx);
        }
    }
}

impl<I> BestTransactions for StateAwareBestTransactions<I>
where
    I: BestTransactions,
    I::Item: StateAwarePoolTransaction,
{
    fn mark_invalid(&mut self, transaction: &Self::Item, kind: InvalidPoolTransactionError) {
        self.inner.mark_invalid(transaction, kind);
    }

    fn no_updates(&mut self) {
        self.inner.no_updates();
    }

    fn set_skip_blobs(&mut self, skip_blobs: bool) {
        self.inner.set_skip_blobs(skip_blobs);
    }
}

/// [`StateAwareBestTransactions`] iterator item.
pub trait StateAwarePoolTransaction {
    fn best_transaction(&self) -> &BestTransaction;
}

impl StateAwarePoolTransaction for BestTransaction {
    fn best_transaction(&self) -> &BestTransaction {
        self
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        test_utils::{TxBuilder, wrap_valid_tx},
        tt_2d_pool::AA2dPool,
    };
    use evm2::PendingState;
    use reth_transaction_pool::TransactionOrigin;
    use tempo_chainspec::hardfork::TempoHardfork;
    use tempo_evm::ResolvedFeeToken;
    use test_case::test_case;

    /// Returns whether a transaction survives when `drained` balances drop just below its fee.
    fn state_aware_yields(
        tx: BestTransaction,
        fallback_fee_tokens: &'static [Address],
        drained: &[Address],
    ) -> bool {
        let (_, slot) = tx.transaction.fee_balance_slot().unwrap();
        let fee = tx.transaction.fee_token_cost();
        assert!(!fee.is_zero());
        let mut pool = AA2dPool::default();
        pool.add_transaction(tx, 0, TempoHardfork::T1).unwrap();
        let mut best =
            StateAwareBestTransactions::new(pool.best_transactions(), fallback_fee_tokens);
        let mut state = PendingState::default();
        for &token in drained {
            state.insert_account(token, None, None);
            state.insert_storage(token, slot, fee, fee - U256::ONE);
        }
        for account in state.account_changes() {
            best.update_balances(account);
        }
        best.next().is_some()
    }

    #[test]
    fn balance_feedback_only_tracks_debits_and_refreshes_them() {
        let pool = AA2dPool::default();
        let mut best = StateAwareBestTransactions::new(pool.best_transactions(), &[]);
        let token = TempoHardfork::T13.fallback_fee_tokens()[0];
        let mut state = PendingState::default();
        let first = U256::from(10);
        let second = U256::from(20);
        state.insert_account(Address::ZERO, None, None);
        state.insert_storage(Address::ZERO, first, U256::ONE, U256::ZERO);
        state.insert_account(token, None, None);
        state.insert_storage(token, second, U256::ZERO, U256::ONE);
        for account in state.account_changes() {
            best.update_balances(account);
        }
        assert!(best.decreased_balances.is_empty());

        state.insert_storage(token, first, U256::ONE, U256::ZERO);
        best.update_balances(state.account_changes_for(&token).unwrap());
        assert_eq!(best.tracked_balance((token, first)), Some(U256::ZERO));
        assert_eq!(best.tracked_balance((token, second)), None);

        state.insert_storage(token, first, U256::ZERO, U256::ONE);
        state.insert_storage(token, second, U256::ONE, U256::ZERO);
        best.update_balances(state.account_changes_for(&token).unwrap());
        assert_eq!(best.tracked_balance((token, first)), Some(U256::ONE));
        assert_eq!(best.tracked_balance((token, second)), Some(U256::ZERO));

        state.insert_storage(token, second, U256::ONE, U256::ONE);
        best.update_balances(state.account_changes_for(&token).unwrap());
        assert_eq!(best.tracked_balance((token, second)), Some(U256::ONE));
    }

    #[test_case(false => None)]
    #[test_case(true => Some(U256::ONE))]
    fn wiped_zero_slot_is_a_read(already_tracked: bool) -> Option<U256> {
        let pool = AA2dPool::default();
        let mut best = StateAwareBestTransactions::new(pool.best_transactions(), &[]);
        let token = TempoHardfork::T13.fallback_fee_tokens()[0];
        let mut state = PendingState::default();
        state.insert_account(token, None, None);
        state.insert_storage(token, U256::ZERO, U256::ONE, U256::ZERO);
        let account = state.account_changes_for(&token).unwrap();
        if already_tracked {
            best.update_balances(account);
        }
        let mut storage = account.storage.clone();
        storage.wiped = true;
        best.update_balances(AccountChanges {
            storage: &storage,
            ..account
        });
        best.tracked_balance((token, U256::ZERO))
    }

    #[test]
    fn test_state_aware_skips_only_when_no_fallback_token_can_pay() {
        let t13 = TempoHardfork::T13.fallback_fee_tokens();
        let &[path_usd, ousd] = t13 else {
            panic!("T13 falls back to pathUSD, then OUSD");
        };
        let tx = |resolved| {
            let tx = Arc::new(wrap_valid_tx(
                TxBuilder::aa(Address::random()).build(),
                TransactionOrigin::External,
            ));
            tx.transaction.set_resolved_fee_token(resolved);
            tx
        };
        let fallback = || tx(ResolvedFeeToken::Fallback(path_usd));
        // An explicit token, stored preference, or TIP-20 inference never falls back.
        let selected = || tx(ResolvedFeeToken::Selected(path_usd));

        assert!(state_aware_yields(fallback(), t13, &[path_usd]));
        assert!(!state_aware_yields(fallback(), t13, &[path_usd, ousd]));
        assert!(!state_aware_yields(selected(), t13, &[path_usd]));
        assert!(!state_aware_yields(
            fallback(),
            TempoHardfork::T12.fallback_fee_tokens(),
            &[path_usd]
        ));
    }
}
