// Tempo transaction pool that implements Reth's TransactionPool trait
// Keeps every transaction, AA or not, in the 2D nonce pool
// The Reth pool holds none: it validates transactions and carries the listeners

use crate::{
    amm::AmmLiquidityCache,
    delayed_pool::{self, DelayedPool, DelayedPoolConfig},
    metrics::AdmissionMetrics,
    ordering::TempoTipOrdering,
    transaction::{TempoPoolTransactionError, TempoPooledTransaction},
    tt_2d_pool::{AA2dPool, AASequenceId},
    validator::{ConfigureTempoPoolEvm, TempoTransactionValidator},
};
use alloy_consensus::Transaction;
use alloy_primitives::{
    Address, B256, TxHash, U256,
    map::{AddressMap, AddressSet, Entry, HashMap},
};
use parking_lot::RwLock;
use reth_chainspec::{ChainSpecProvider, EthChainSpec};
use reth_eth_wire_types::HandleMempoolData;
use reth_provider::{ChangedAccount, StateProviderFactory};
use reth_storage_api::StateProvider;
use reth_transaction_pool::{
    AddedTransactionOutcome, AllPoolTransactions, BestTransactions, BestTransactionsAttributes,
    BlockInfo, CanonicalStateUpdate, GetPooledTransactionLimit, NewBlobSidecar, Pool, PoolResult,
    PoolSize, PoolTransaction, PropagatedTransactions, SubPool, TransactionEvents,
    TransactionOrigin, TransactionPool, TransactionPoolExt, TransactionValidationOutcome,
    TransactionValidationTaskExecutor, TransactionValidator, ValidPoolTransaction,
    blobstore::InMemoryBlobStore,
    error::{PoolError, PoolErrorKind},
    identifier::{SenderId, TransactionId},
    pool::{AddedPendingTransaction, AddedTransaction, AddedTransactionState, QueuedReason},
    validate::TransactionValidatorError,
};
use reth_trie_common::bundle_state::BundleAccount;
use std::{mem, sync::Arc, time::Instant};
use tempo_chainspec::hardfork::{TempoHardfork, TempoHardforks};
use tempo_evm::{TempoEvmConfig, TempoStateAccess};
use tempo_precompiles::{
    TIP_FEE_MANAGER_ADDRESS,
    account_keychain::AccountKeychain,
    error::Result as TempoPrecompileResult,
    storage::{Handler, StorageActions},
    tip20::TIP20Token,
    tip403_registry::{AuthRole, REJECT_ALL_POLICY_ID, TIP403Registry},
};
use tempo_primitives::{Block, TempoHeader};
use tokio::sync::mpsc;

/// Validations of a transaction before admission rejects it because the admission epoch advanced
/// during each of them.
///
/// A single canonical update advances it at most four times (the validator's head refresh, two
/// in pool maintenance and a zone's authority revalidation), so a rejection takes advances from
/// at least three canonical updates during one admission.
const ADMISSION_ATTEMPTS: usize = 10;

/// Transaction pool operations for Tempo nonce lanes.
pub trait TempoTransactionPoolExt: TransactionPool {
    /// Returns pending transactions in the address's sequential 2D nonce lane.
    fn get_pending_transactions_by_address_and_nonce_key(
        &self,
        address: Address,
        nonce_key: U256,
    ) -> Vec<Arc<ValidPoolTransaction<Self::Transaction>>>;
}

/// Tempo transaction pool that keeps all transactions in the 2D nonce pool
pub struct TempoTransactionPool<Client, EvmConfig = TempoEvmConfig> {
    /// Reth pool that never holds a transaction: it runs validation, tracks the block info and
    /// carries the transaction listeners, which this pool notifies.
    reth_pool: Pool<
        TransactionValidationTaskExecutor<TempoTransactionValidator<Client, EvmConfig>>,
        TempoTipOrdering<TempoPooledTransaction>,
        InMemoryBlobStore,
    >,
    /// Pool for all transactions: protocol nonces (non-AA transactions and nonce_key = 0), 2D
    /// nonces and expiring nonces.
    aa_2d_pool: Arc<RwLock<AA2dPool>>,
    /// Admission metrics.
    admission_metrics: AdmissionMetrics,
    /// Transactions that are not valid yet, kept out of the two pools above until the tip
    /// reaches their `valid_after` and pool maintenance resubmits them.
    ///
    /// Never locked together with `aa_2d_pool`.
    delayed_pool: Arc<RwLock<DelayedPool>>,
}

impl<Client, EvmConfig> TempoTransactionPool<Client, EvmConfig>
where
    Client: StateProviderFactory
        + ChainSpecProvider<ChainSpec: EthChainSpec<Header = TempoHeader> + TempoHardforks>
        + 'static,
    EvmConfig: ConfigureTempoPoolEvm,
{
    pub fn new(
        reth_pool: Pool<
            TransactionValidationTaskExecutor<TempoTransactionValidator<Client, EvmConfig>>,
            TempoTipOrdering<TempoPooledTransaction>,
            InMemoryBlobStore,
        >,
        mut aa_2d_pool: AA2dPool,
    ) -> Self {
        aa_2d_pool.set_base_fee(reth_pool.inner().block_info().pending_basefee);
        Self {
            reth_pool,
            aa_2d_pool: Arc::new(RwLock::new(aa_2d_pool)),
            admission_metrics: AdmissionMetrics::default(),
            delayed_pool: Default::default(),
        }
        // Sets the delayed sub-pool's base fee as well.
        .with_delayed_pool_config(DelayedPoolConfig::default())
    }

    /// Sets the limits of the delayed sub-pool, replacing it with an empty one.
    pub fn with_delayed_pool_config(mut self, config: DelayedPoolConfig) -> Self {
        let mut delayed_pool = DelayedPool::new(config);
        delayed_pool.set_base_fee(self.reth_pool.inner().block_info().pending_basefee);
        self.delayed_pool = Arc::new(RwLock::new(delayed_pool));
        self
    }
}
impl<Client, EvmConfig> TempoTransactionPool<Client, EvmConfig>
where
    Client: StateProviderFactory
        + ChainSpecProvider<ChainSpec: EthChainSpec<Header = TempoHeader> + TempoHardforks>
        + 'static,
    EvmConfig: ConfigureTempoPoolEvm,
{
    /// Sends admissions that are validating now back to validation before they insert.
    ///
    /// Call before repairing the pool for a canonical update, and after refreshing what
    /// validation reads besides chain state. An admission that validated earlier would otherwise
    /// insert a transaction that repair would have removed. Reth's canonical update needs no
    /// call: the validator advances the epoch when its head is refreshed.
    pub(crate) fn advance_admission_epoch(&self) {
        *self
            .reth_pool
            .validator()
            .validator()
            .admission_epoch
            .write() += 1;
    }

    /// Obtains a clone of the shared [`AmmLiquidityCache`].
    pub fn amm_liquidity_cache(&self) -> AmmLiquidityCache {
        self.reth_pool.validator().validator().amm_liquidity_cache()
    }

    /// Returns the best transactions whose time bounds and keychain key expiry permit inclusion
    /// at `timestamp`.
    ///
    /// AA transactions outside their validity window or signed with a keychain key that has
    /// expired by `timestamp`, and their nonce-dependent successors, are skipped for this
    /// iterator only. Future-valid transactions remain in the pool for later blocks. Apply this
    /// filter before prewarming so skipped transactions are never prewarmed.
    pub fn best_transactions_for_block(
        &self,
        attributes: BestTransactionsAttributes,
        timestamp: u64,
    ) -> impl BestTransactions<Item = Arc<ValidPoolTransaction<TempoPooledTransaction>>>
    + use<Client, EvmConfig> {
        self.best_transactions_with_attributes(attributes)
            .filter_transactions(move |tx| tx.transaction.is_includable_at(timestamp))
    }

    /// Returns the configured client
    pub fn client(&self) -> &Client {
        self.reth_pool.validator().validator().client()
    }

    /// Returns the timestamp of the tip the validator last saw.
    fn tip_timestamp(&self) -> u64 {
        self.reth_pool
            .validator()
            .validator()
            .inner
            .fork_tracker()
            .tip_timestamp()
    }

    /// Takes the delayed transactions whose `valid_after` the tip has reached out of the
    /// delayed sub-pool.
    ///
    /// Called by pool maintenance on each new block, which resubmits them so they are validated
    /// against current state and added to the live sub-pools. Uses the same tip as admission, so
    /// a resubmitted transaction is never delayed again.
    pub(crate) fn take_due_delayed_transactions(
        &self,
    ) -> Vec<Arc<ValidPoolTransaction<TempoPooledTransaction>>> {
        self.delayed_pool.write().take_due(self.tip_timestamp())
    }

    /// Updates the 2d nonce pool with the given state changes.
    ///
    /// Returns mined AA transactions.
    pub(crate) fn notify_aa_pool_on_state_updates(
        &self,
        state: &AddressMap<BundleAccount>,
    ) -> Vec<Arc<ValidPoolTransaction<TempoPooledTransaction>>> {
        let (promoted, mined, discarded) = self.aa_2d_pool.write().on_state_updates(state);
        // Note: mined transactions are notified via the Reth pool's canonical state updates
        self.reth_pool
            .inner()
            .notify_on_transaction_updates(promoted, discarded);
        mined
    }

    /// Reports removed transactions as discarded.
    fn notify_discarded(&self, discarded: &[Arc<ValidPoolTransaction<TempoPooledTransaction>>]) {
        self.reth_pool
            .inner()
            .notify_on_transaction_updates(Vec::new(), discarded.to_vec());
    }

    /// Evicts transactions that are no longer valid due to on-chain events.
    ///
    /// This performs a single scan of all pooled transactions and checks for:
    /// 1. **Revoked keychain keys**: AA transactions signed with keys that have been revoked
    /// 2. **Spending limit updates**: AA transactions signed with keys whose spending limit
    ///    changed for a token matching the transaction's fee token
    ///    2b. **Spending limit spends**: AA transactions whose remaining spending limit (re-read
    ///    from state) is now insufficient after included keychain txs decremented it
    ///    2c. **Key-authorization witness burns**: AA transactions with a witness-bearing
    ///    inline key authorization whose `(account, witness)` has been manually burned
    /// 3. **Validator token changes**: Transactions that would fail due to insufficient
    ///    liquidity in the new (user_token, validator_token) AMM pool. Transactions paying in a
    ///    token whose quote token changed get the same liquidity re-check.
    /// 4. **Fee payer balance changes**: Transactions whose fee payer no longer has enough
    ///    balance in the resolved fee token after a TIP20 transfer
    /// 5. **Fee token pauses**: Transactions using a token paused in the committed block
    /// 6. **Fee token transfer policy changes**: Transactions whose fee payer is no longer
    ///    authorized to pay fees under the fee token's new transfer policy
    ///
    /// All checks are combined into one scan to avoid iterating the pool multiple times
    /// per block.
    pub fn evict_invalidated_transactions(
        &self,
        updates: &crate::maintain::TempoPoolUpdates,
    ) -> Vec<Arc<ValidPoolTransaction<TempoPooledTransaction>>> {
        if !updates.has_invalidation_events() {
            return Vec::new();
        }

        let all_txs = self.all_transactions();
        self.evict_invalidated_transactions_from(updates, all_txs.iter(), None)
            .evicted
    }

    /// See [`Self::evict_invalidated_transactions`]; returns the removed transactions so
    /// the caller controls when they are dropped.
    pub(crate) fn evict_invalidated_transactions_from<'a>(
        &self,
        updates: &crate::maintain::TempoPoolUpdates,
        transactions: impl IntoIterator<Item = &'a Arc<ValidPoolTransaction<TempoPooledTransaction>>>,
        expiry_cutoff: Option<u64>,
    ) -> Eviction {
        if !updates.has_invalidation_events() && expiry_cutoff.is_none() {
            return Eviction::default();
        }

        // Fetch state provider if any check needs on-chain reads:
        // - validator or quote token changes (liquidity check)
        // - blacklist/whitelist and transfer policy changes (policy check)
        // - fee payer balance changes (balance check)
        // - spending limit spends (remaining limit check)
        let mut state_provider = if !updates.validator_token_changes.is_empty()
            || !updates.quote_token_updates.is_empty()
            || !updates.blacklist_additions.is_empty()
            || !updates.whitelist_removals.is_empty()
            || !updates.transfer_policy_updates.is_empty()
            || !updates.fee_balance_changes.is_empty()
            || !updates.spending_limit_spends.is_empty()
        {
            self.client().latest().ok()
        } else {
            None
        };

        // Resolve the active hardfork for storage context.
        let tip_timestamp = self.tip_timestamp();
        let spec = self.reth_pool.validator().validator().active_hardfork();

        // Cache policy lookups per fee token to avoid redundant storage reads.
        // For compound policies (TIP-1015), the cache stores all sub-policy IDs
        // so eviction matches events emitted with sub-policy IDs.
        let mut policy_cache: AddressMap<Vec<u64>> = AddressMap::default();

        // Pre-T8 fee collection checked TIP_FEE_MANAGER_ADDRESS as the fee-token recipient.
        // TIP-1042 exempts that recipient side, so T8+ invalidation only tracks fee-payer sender
        // authorization.
        let is_t8 = spec.is_t8();
        // NOTE: We can remove this logic after T8 activation
        let (fee_manager_blacklisted, fee_manager_unwhitelisted) = if !is_t8 {
            (
                updates.blacklist_additions.get(&TIP_FEE_MANAGER_ADDRESS),
                updates.whitelist_removals.get(&TIP_FEE_MANAGER_ADDRESS),
            )
        } else {
            (None, None)
        };

        // Re-check liquidity for all pooled txs when an active validator changes token.
        // Leverages the per-tx `has_enough_liquidity` check, which passes if ANY validator pair has
        // enough liquidity, matching admission and preventing mass-eviction of valid txs.
        let amm_cache = self.amm_liquidity_cache();
        let has_active_validator_token_changes = !updates.validator_token_changes.is_empty() && {
            let active_new_tokens: Vec<_> = updates
                .validator_token_changes
                .iter()
                .filter(|(validator, _)| amm_cache.is_active_validator(validator))
                .filter(|(_, new_token)| !amm_cache.is_active_validator_token(new_token))
                .map(|(_, &new_token)| new_token)
                .collect();
            amm_cache.track_tokens(&active_new_tokens)
        };

        let mut to_remove = Vec::new();
        let mut unchecked = Vec::new();
        let mut revoked_count = 0;
        let mut key_authorization_target_count = 0;
        let mut spending_limit_count = 0;
        let mut spending_limit_spend_count = 0;
        let mut key_authorization_witness_count = 0;
        let mut liquidity_count = 0;
        let mut user_token_count = 0;
        let mut blacklisted_count = 0;
        let mut unwhitelisted_count = 0;
        let mut insolvent_fee_payer_count = 0;
        let mut paused_token_count = 0;
        let mut transfer_policy_count = 0;
        let has_paused_tokens = !updates.paused_tokens.is_empty();
        let has_quote_token_updates = !updates.quote_token_updates.is_empty();
        // Liquidity is only re-checked when admission checks it.
        let check_liquidity = !self.reth_pool.validator().validator().disable_fee_amm_check;
        let has_transfer_policy_updates = !updates.transfer_policy_updates.is_empty();
        let mut fee_payer_authorized_cache: HashMap<(Address, Address), Option<bool>> =
            HashMap::default();
        let has_keychain_subject_updates = updates.has_keychain_subject_updates();
        let has_key_authorization_target_updates =
            !updates.key_authorization_target_changes.is_empty();
        let mut fee_balance_cache: HashMap<(Address, Address), U256> = HashMap::default();

        for tx in transactions {
            if expiry_cutoff.is_some_and(|cutoff| tx.transaction.is_expired_by(cutoff)) {
                to_remove.push(*tx.hash());
                continue;
            }

            if has_paused_tokens
                && updates
                    .paused_tokens
                    .contains(&tx.transaction.effective_fee_token())
            {
                to_remove.push(*tx.hash());
                paused_token_count += 1;
                continue;
            }

            // Avoid recovering key ids unless a keychain invalidation can use them.
            if has_keychain_subject_updates || has_key_authorization_target_updates {
                let keychain_subject = has_keychain_subject_updates
                    .then(|| tx.transaction.keychain_subject())
                    .flatten();
                let key_authorization_subject = (!updates.revoked_keys.is_empty())
                    .then(|| tx.transaction.key_authorization_signer_subject())
                    .flatten();
                let key_authorization_target = has_key_authorization_target_updates
                    .then(|| tx.transaction.key_authorization_target_subject())
                    .flatten();

                // Check 1: Revoked keychain keys
                if !updates.revoked_keys.is_empty()
                    && (keychain_subject
                        .as_ref()
                        .is_some_and(|subject| subject.matches_revoked(&updates.revoked_keys))
                        || key_authorization_subject
                            .as_ref()
                            .is_some_and(|subject| subject.matches_revoked(&updates.revoked_keys)))
                {
                    to_remove.push(*tx.hash());
                    revoked_count += 1;
                    continue;
                }

                // Check 1b: Inline key authorization target status changes
                if !updates.key_authorization_target_changes.is_empty()
                    && key_authorization_target.as_ref().is_some_and(|subject| {
                        subject.matches_key_update(&updates.key_authorization_target_changes)
                    })
                {
                    to_remove.push(*tx.hash());
                    key_authorization_target_count += 1;
                    continue;
                }

                // Check 2: Spending limit updates
                // Only evict if the transaction's fee token matches the token whose limit changed.
                if !updates.spending_limit_changes.is_empty()
                    && let Some(ref subject) = keychain_subject
                    && subject.matches_spending_limit_update(&updates.spending_limit_changes)
                    && tx.transaction.is_sender_paid_fee()
                {
                    to_remove.push(*tx.hash());
                    spending_limit_count += 1;
                    continue;
                }

                // Check 2b: Spending limit spends
                // AccessKeySpend receipt logs identify the exact (account, key_id, token)
                // triples whose remaining limit changed during execution. We re-read the
                // current remaining limit from state for matching pending txs and evict if
                // the tx's fee cost now exceeds that remaining limit.
                if !updates.spending_limit_spends.is_empty()
                    && let Some(ref subject) = keychain_subject
                    && subject.matches_spending_limit_update(&updates.spending_limit_spends)
                    && tx.transaction.is_sender_paid_fee()
                    && let Some(ref mut provider) = state_provider
                    && exceeds_spending_limit(
                        provider,
                        subject,
                        tx.transaction.fee_token_cost(),
                        tip_timestamp,
                        spec,
                    )
                {
                    to_remove.push(*tx.hash());
                    spending_limit_spend_count += 1;
                    continue;
                }
            }

            // Check 2c: TIP-1053 key-authorization witness burns
            if !updates.key_authorization_witness_burns.is_empty()
                && let Some(subject) = tx.transaction.key_authorization_witness_subject()
                && updates
                    .key_authorization_witness_burns
                    .get(&subject.account)
                    .is_some_and(|witnesses| witnesses.contains(&subject.witness))
            {
                to_remove.push(*tx.hash());
                key_authorization_witness_count += 1;
                continue;
            }

            // Check 3: Validator token changes (re-check liquidity for all transactions)
            // Prevents mass eviction because it only:
            // - evicts when NO validator token has enough liquidity
            // - considers active validators (protects from permissionless `setValidatorToken`)
            //
            // A quote token change can remove the route through the old quote token, so
            // transactions paying in that token get the same re-check. The AMM cache already
            // dropped the stale quote token in `on_new_state`.
            let quote_token_updated = has_quote_token_updates
                && updates
                    .quote_token_updates
                    .contains(&tx.transaction.effective_fee_token());
            if check_liquidity && (has_active_validator_token_changes || quote_token_updated) {
                let user_token = tx.transaction.effective_fee_token();
                let cost = tx.transaction.fee_token_cost();

                match state_provider
                    .as_ref()
                    .map(|provider| amm_cache.has_enough_liquidity(user_token, cost, provider))
                {
                    Some(Ok(true)) => {}
                    Some(Ok(false)) => {
                        to_remove.push(*tx.hash());
                        liquidity_count += 1;
                        continue;
                    }
                    // The old route may be gone, so a check that can't run hands the
                    // transaction to full revalidation instead of keeping it.
                    _ if quote_token_updated => {
                        unchecked.push(*tx.hash());
                        continue;
                    }
                    Some(Err(_)) => continue,
                    None => {}
                }
            }

            // Check 3b: Fee payer balance changes.
            // When a TIP20 transfer changes a fee payer's balance, pending transactions for that
            // (fee_token, fee_payer) pair may no longer be executable.
            if !updates.fee_balance_changes.is_empty()
                && let Some(ref mut provider) = state_provider
            {
                let fee_token = tx.transaction.effective_fee_token();
                // only resolve the fee payer if the fee token saw balance changes
                if let Some(accounts) = updates.fee_balance_changes.get(&fee_token) {
                    let Ok(fee_payer) = tx.transaction.fee_payer() else {
                        continue;
                    };

                    if accounts.contains(&fee_payer) {
                        let balance = match fee_balance_cache.entry((fee_token, fee_payer)) {
                            Entry::Occupied(entry) => *entry.get(),
                            Entry::Vacant(entry) => {
                                let Ok(balance) = provider.get_token_balance(
                                    fee_token,
                                    fee_payer,
                                    spec,
                                    StorageActions::disabled(),
                                ) else {
                                    continue;
                                };
                                *entry.insert(balance)
                            }
                        };

                        if balance < tx.transaction.fee_token_cost() {
                            to_remove.push(*tx.hash());
                            insolvent_fee_payer_count += 1;
                            continue;
                        }
                    }
                }
            }

            // Check 3c: Fee token transfer policy changes.
            // The policy only gates fee collection from the fee payer, so checking that
            // authorization is enough; the rest of the transaction's validity is unaffected.
            // Zero-fee transactions skip fee collection and its policy authorization.
            if has_transfer_policy_updates
                && !tx.transaction.fee_token_cost().is_zero()
                && updates
                    .transfer_policy_updates
                    .contains(&tx.transaction.effective_fee_token())
            {
                let fee_token = tx.transaction.effective_fee_token();
                let fee_payer = tx
                    .transaction
                    .fee_payer()
                    .unwrap_or_else(|_| tx.transaction.sender());
                let authorized = state_provider.as_mut().and_then(|provider| {
                    *fee_payer_authorized_cache
                        .entry((fee_token, fee_payer))
                        .or_insert_with(|| {
                            is_fee_payer_authorized(provider, fee_token, fee_payer, spec).ok()
                        })
                });
                match authorized {
                    Some(true) => {}
                    Some(false) => {
                        to_remove.push(*tx.hash());
                        transfer_policy_count += 1;
                        continue;
                    }
                    // A policy that can't be read hands the transaction to full revalidation
                    // instead of keeping it.
                    None => {
                        unchecked.push(*tx.hash());
                        continue;
                    }
                }
            }

            // Check 4: Blacklisted fee payers.
            // AA transactions use their recovered fee payer; non-AA transactions use their sender.
            if !updates.blacklist_additions.is_empty()
                && let Some(ref mut provider) = state_provider
            {
                let fee_token = tx.transaction.effective_fee_token();
                let fee_payer = tx
                    .transaction
                    .fee_payer()
                    .unwrap_or_else(|_| tx.transaction.sender());

                // Check if any blacklist addition applies to this transaction's fee payer
                let sender_evicted =
                    updates
                        .blacklist_additions
                        .get(&fee_payer)
                        .is_some_and(|policy_ids| {
                            get_sender_policy_ids(provider, fee_token, spec, &mut policy_cache)
                                .is_some_and(|ids| ids.iter().any(|id| policy_ids.contains(id)))
                        });

                // Check if the fee manager (recipient) was blacklisted on this token's
                // recipient policy — the tx would fail at execution since the fee
                // transfer to TIP_FEE_MANAGER_ADDRESS would be rejected.
                let recipient_evicted = !sender_evicted
                    && fee_manager_blacklisted.is_some_and(|policy_ids| {
                        get_recipient_policy_ids(provider, fee_token, spec)
                            .is_some_and(|ids| ids.iter().any(|id| policy_ids.contains(id)))
                    });

                if sender_evicted || recipient_evicted {
                    to_remove.push(*tx.hash());
                    blacklisted_count += 1;
                }
            }

            // Check 5: Un-whitelisted fee payers.
            // When a fee payer or sender is removed from a whitelist, their pending
            // transactions will fail validation at execution time.
            if !updates.whitelist_removals.is_empty()
                && let Some(ref mut provider) = state_provider
            {
                let fee_token = tx.transaction.effective_fee_token();
                let fee_payer = tx
                    .transaction
                    .fee_payer()
                    .unwrap_or_else(|_| tx.transaction.sender());

                let sender_evicted =
                    updates
                        .whitelist_removals
                        .get(&fee_payer)
                        .is_some_and(|policy_ids| {
                            get_sender_policy_ids(provider, fee_token, spec, &mut policy_cache)
                                .is_some_and(|ids| ids.iter().any(|id| policy_ids.contains(id)))
                        });

                // Check if the fee manager (recipient) was un-whitelisted on this
                // token's recipient policy.
                let recipient_evicted = !sender_evicted
                    && fee_manager_unwhitelisted.is_some_and(|policy_ids| {
                        get_recipient_policy_ids(provider, fee_token, spec)
                            .is_some_and(|ids| ids.iter().any(|id| policy_ids.contains(id)))
                    });

                if sender_evicted || recipient_evicted {
                    to_remove.push(*tx.hash());
                    unwhitelisted_count += 1;
                }
            }

            // Check 6: User fee token preference changes
            // When a fee payer changes their fee token preference via setUserToken(),
            // transactions paid by that account that don't have an explicit fee_token set may
            // now resolve to a different token at execution time, causing fee payment failures.
            // Only evict transactions WITHOUT an explicit fee_token (those that rely on storage).
            if !updates.user_token_changes.is_empty()
                && tx.transaction.inner().fee_token().is_none()
                && tx
                    .transaction
                    .fee_payer()
                    .is_ok_and(|fee_payer| updates.user_token_changes.contains(&fee_payer))
            {
                to_remove.push(*tx.hash());
                user_token_count += 1;
            }
        }

        if to_remove.is_empty() && unchecked.is_empty() {
            return Eviction::default();
        }

        tracing::debug!(
            target: "txpool",
            total = to_remove.len(),
            unchecked = unchecked.len(),
            revoked_count,
            key_authorization_target_count,
            spending_limit_count,
            spending_limit_spend_count,
            key_authorization_witness_count,
            liquidity_count,
            user_token_count,
            blacklisted_count,
            unwhitelisted_count,
            insolvent_fee_payer_count,
            paused_token_count,
            transfer_policy_count,
            "Evicting invalidated or expired transactions"
        );
        Eviction {
            evicted: self.remove_transactions(to_remove),
            unchecked,
        }
    }

    /// Delays a validated transaction in the delayed sub-pool until `valid_after`.
    ///
    /// Event listeners see it as queued. It still fires the pending transaction notification, which
    /// is how reth's network learns to announce it to peers, so pending hash subscribers see it
    /// before its `valid_after`.
    fn add_delayed_transaction(
        &self,
        origin: TransactionOrigin,
        transaction: TempoPooledTransaction,
        propagate: bool,
    ) -> PoolResult<AddedTransactionOutcome> {
        let hash = *transaction.hash();
        let reth_pool = self.reth_pool.inner();
        // Reth's pool holds no transactions; Tempo indexes by Address and ignores Reth SenderIds.
        let transaction_id = TransactionId::new(SenderId::from(0), transaction.nonce());
        let tx = Arc::new(ValidPoolTransaction {
            transaction,
            transaction_id,
            propagate,
            timestamp: Instant::now(),
            origin,
            authority_ids: None,
        });
        if self.aa_2d_pool.read().contains(&hash) {
            return Err(PoolError::new(hash, PoolErrorKind::AlreadyImported));
        }
        let evicted = self.delayed_pool.write().insert(Arc::clone(&tx))?;

        reth_pool.on_new_pending_transaction(&AddedPendingTransaction {
            transaction: Arc::clone(&tx),
            replaced: None,
            promoted: Vec::new(),
            discarded: Vec::new(),
        });
        let added = AddedTransaction::Parked {
            transaction: tx,
            replaced: None,
            subpool: SubPool::Queued,
            queued_reason: None,
            promoted: Vec::new(),
        };
        reth_pool.notify_event_listeners(&added);
        reth_pool.on_new_transaction(added.into_new_transaction_event());
        if !evicted.is_empty() {
            reth_pool.notify_on_transaction_updates(Vec::new(), evicted);
        }

        // Reth has no queued reason for a transaction that is not valid yet.
        Ok(AddedTransactionOutcome {
            hash,
            state: AddedTransactionState::Queued(QueuedReason::ParkedAncestors),
        })
    }

    /// Adds a validated transaction to the 2D nonce pool and notifies the listeners.
    ///
    /// Non-AA transactions and AA transactions with nonce key 0 share the sender's protocol
    /// nonce lane.
    fn add_validated_transaction(
        &self,
        origin: TransactionOrigin,
        transaction: TransactionValidationOutcome<TempoPooledTransaction>,
    ) -> PoolResult<AddedTransactionOutcome> {
        match transaction {
            TransactionValidationOutcome::Valid {
                state_nonce,
                transaction,
                propagate,
                ..
            } => {
                let hash = *transaction.transaction().hash();
                if self.delayed_pool.read().contains(&hash) {
                    return Err(PoolError::new(hash, PoolErrorKind::AlreadyImported));
                }
                let transaction = transaction.into_transaction();
                // Reth's pool holds no transactions; Tempo indexes by Address and ignores Reth SenderIds.
                let transaction_id = TransactionId::new(SenderId::from(0), transaction.nonce());
                let tx = ValidPoolTransaction {
                    transaction,
                    transaction_id,
                    propagate,
                    timestamp: Instant::now(),
                    origin,
                    authority_ids: None,
                };

                // Get the active Tempo hardfork for expiring nonce handling
                let hardfork = self.reth_pool.validator().validator().active_hardfork();

                let tx = Arc::new(tx);
                let (added, mut discarded) = {
                    let mut aa_2d_pool = self.aa_2d_pool.write();
                    let mut added = aa_2d_pool.add_transaction(tx, state_nonce, hardfork)?;
                    // Taken so `notify_event_listeners` doesn't report them a second time.
                    let discarded = match &mut added {
                        AddedTransaction::Pending(pending) => {
                            std::mem::take(&mut pending.discarded)
                        }
                        AddedTransaction::Parked { .. } => aa_2d_pool.discard(),
                    };
                    (added, discarded)
                };
                let hash = *added.hash();
                if discarded.iter().any(|tx| *tx.hash() == hash) {
                    // The insert's own events are skipped, so the transaction it replaced is
                    // reported as discarded instead.
                    discarded.extend(added.replaced().cloned());
                    self.reth_pool
                        .inner()
                        .notify_on_transaction_updates(Vec::new(), discarded);
                    return Err(PoolError::new(hash, PoolErrorKind::DiscardedOnInsert));
                }
                if let Some(pending) = added.as_pending() {
                    self.reth_pool.inner().on_new_pending_transaction(pending);
                }

                let state = added.transaction_state();
                // notify regular event listeners
                self.reth_pool.inner().notify_event_listeners(&added);
                // Sent after the insert's events so a promoted transaction that was evicted
                // again ends as discarded.
                if !discarded.is_empty() {
                    self.reth_pool
                        .inner()
                        .notify_on_transaction_updates(Vec::new(), discarded);
                }
                self.reth_pool
                    .inner()
                    .on_new_transaction(added.into_new_transaction_event());

                Ok(AddedTransactionOutcome { hash, state })
            }
            invalid => {
                // this forwards for event listener updates
                self.reth_pool
                    .inner()
                    .add_transactions(origin, Some(invalid))
                    .pop()
                    .unwrap()
            }
        }
    }
}

// Manual Clone implementation
impl<Client, EvmConfig> Clone for TempoTransactionPool<Client, EvmConfig> {
    fn clone(&self) -> Self {
        Self {
            reth_pool: self.reth_pool.clone(),
            aa_2d_pool: Arc::clone(&self.aa_2d_pool),
            admission_metrics: self.admission_metrics.clone(),
            delayed_pool: Arc::clone(&self.delayed_pool),
        }
    }
}

// Manual Debug implementation
impl<Client, EvmConfig> std::fmt::Debug for TempoTransactionPool<Client, EvmConfig> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TempoTransactionPool")
            .field("reth_pool", &"Pool<...>")
            .field("aa_2d_nonce_pool", &"AA2dPool<...>")
            .finish_non_exhaustive()
    }
}

impl<Client, EvmConfig> TempoTransactionPool<Client, EvmConfig>
where
    EvmConfig: ConfigureTempoPoolEvm,
    Client: StateProviderFactory
        + ChainSpecProvider<ChainSpec: EthChainSpec<Header = TempoHeader> + TempoHardforks>
        + 'static,
    TempoPooledTransaction: reth_transaction_pool::EthPoolTransaction,
{
    /// Validates again, against the latest state, every pooled transaction with an authority in
    /// `accounts` (its sender unless an access key signs, key authorization signer, separate fee
    /// payer or access key), or every pooled transaction when `accounts` is `None`. Invalid
    /// transactions leave the pool. Valid ones stay where they are, so their subscribers and the
    /// payload iterators that already yielded them see no change. A transaction whose validation
    /// fails, such as on a state read error, stays pooled unchanged.
    ///
    /// Returns `false` when any validation failed, so the caller can retry those transactions.
    ///
    /// For chains whose configuration commitments mirror another chain's, where a block's own
    /// state changes do not show which commitments changed.
    pub async fn revalidate_authorities(&self, accounts: Option<&AddressSet>) -> bool {
        if accounts.is_some_and(AddressSet::is_empty) {
            return true;
        }
        // An admission that validated before the change would insert after this scan.
        self.advance_admission_epoch();
        let transactions: Vec<_> = self
            .all_transactions()
            .iter()
            .filter(|tx| accounts.is_none_or(|accounts| tx.transaction.has_authority_in(accounts)))
            .map(|tx| (tx.origin, tx.transaction.with_discarded_caches()))
            .collect();
        if transactions.is_empty() {
            return true;
        }
        let total = transactions.len();
        let mut failed = 0;
        let mut invalid = Vec::new();
        for outcome in self
            .reth_pool
            .validator()
            .validate_transactions(transactions)
            .await
        {
            match outcome {
                TransactionValidationOutcome::Invalid(tx, _) => invalid.push(*tx.hash()),
                TransactionValidationOutcome::Error(..) => failed += 1,
                TransactionValidationOutcome::Valid { .. } => {}
            }
        }
        let invalid_count = invalid.len();
        // Removing a transaction that left the pool during validation, such as one mined since,
        // does nothing.
        self.remove_transactions(invalid);
        tracing::debug!(
            target: "txpool",
            total,
            invalid = invalid_count,
            failed,
            "Revalidated transactions of changed authorities"
        );
        failed == 0
    }
}

// Implement the TransactionPool trait
impl<Client, EvmConfig> TransactionPool for TempoTransactionPool<Client, EvmConfig>
where
    EvmConfig: ConfigureTempoPoolEvm,
    Client: StateProviderFactory
        + ChainSpecProvider<ChainSpec: EthChainSpec<Header = TempoHeader> + TempoHardforks>
        + 'static,
    TempoPooledTransaction: reth_transaction_pool::EthPoolTransaction,
{
    type Transaction = TempoPooledTransaction;

    fn pool_size(&self) -> PoolSize {
        let aa_2d_pool = self.aa_2d_pool.read();
        let (pending, queued) = aa_2d_pool.pending_and_queued_txn_count();
        let (pending_size, queued_size) = aa_2d_pool.pending_and_queued_txn_size();
        let delayed_pool = self.delayed_pool.read();
        PoolSize {
            pending,
            pending_size,
            queued: queued + delayed_pool.len(),
            queued_size: queued_size + delayed_pool.size(),
            total: pending + queued + delayed_pool.len(),
            ..Default::default()
        }
    }

    fn block_info(&self) -> BlockInfo {
        self.reth_pool.block_info()
    }

    async fn add_transaction_and_subscribe(
        &self,
        origin: TransactionOrigin,
        transaction: Self::Transaction,
    ) -> PoolResult<TransactionEvents> {
        let res = self.add_transaction(origin, transaction).await?;
        self.transaction_event_listener(res.hash)
            .ok_or_else(|| PoolError::new(res.hash, PoolErrorKind::DiscardedOnInsert))
    }

    async fn add_transaction(
        &self,
        origin: TransactionOrigin,
        transaction: Self::Transaction,
    ) -> PoolResult<AddedTransactionOutcome> {
        self.add_transactions_with_origins(vec![(origin, transaction)])
            .await
            .pop()
            .expect("one result per transaction")
    }

    async fn add_transactions(
        &self,
        origin: TransactionOrigin,
        transactions: Vec<Self::Transaction>,
    ) -> Vec<PoolResult<AddedTransactionOutcome>> {
        self.add_transactions_with_origins(
            transactions.into_iter().map(|tx| (origin, tx)).collect(),
        )
        .await
    }

    async fn add_transactions_with_origins(
        &self,
        transactions: Vec<(TransactionOrigin, Self::Transaction)>,
    ) -> Vec<PoolResult<AddedTransactionOutcome>> {
        if transactions.is_empty() {
            return Vec::new();
        }

        self.admission_metrics
            .batch_size
            .record(transactions.len() as f64);
        let validator = self.reth_pool.validator();
        let origins = transactions
            .iter()
            .map(|(origin, _)| *origin)
            .collect::<Vec<_>>();
        // Kept for a transaction the validation tasks shut down before validating.
        let mut results = transactions
            .iter()
            .map(|(_, tx)| {
                Err(PoolError::other(
                    *tx.hash(),
                    TransactionValidatorError::ValidationServiceUnreachable,
                ))
            })
            .collect::<Vec<_>>();

        // The transactions to validate, each with the index of its result.
        let mut pending = transactions
            .into_iter()
            .enumerate()
            .map(|(index, (origin, transaction))| (index, origin, transaction))
            .collect::<Vec<_>>();
        for attempt in 1..=ADMISSION_ATTEMPTS {
            let (sender, mut validated) = mpsc::unbounded_channel();
            let start = Instant::now();
            let job = {
                let validator = Arc::clone(&validator.validator);
                let pending = mem::take(&mut pending);
                Box::pin(async move {
                    validator.validate_each(pending, |index, epoch, outcome| {
                        // Fails only if this admission was dropped.
                        let _ = sender.send((index, epoch, outcome));
                    })
                })
            };
            if validator.to_validation_task.send(job).await.is_err() {
                break;
            }

            // Insert each transaction as soon as it is validated, so an epoch has to last
            // through one validation, not the batch's.
            while let Some((index, validated_in, outcome)) = validated.recv().await {
                // An advance takes the write lock before the pool is repaired, so either this
                // sees the advance or the repair sees what is inserted under this guard.
                let epoch = validator.validator().admission_epoch.read();
                results[index] = match outcome {
                    TransactionValidationOutcome::Valid { transaction, .. }
                        if validated_in != *epoch =>
                    {
                        let transaction = transaction.transaction();
                        pending.push((index, origins[index], transaction.with_discarded_caches()));
                        // Stands if this was the last attempt.
                        Err(PoolError::other(
                            *transaction.hash(),
                            TempoPoolTransactionError::StateChangedDuringValidation,
                        ))
                    }
                    // Routed by the tip at insert time: the validator moves the tip before it
                    // advances the epoch, so a transaction due by the epoch it was validated in
                    // enters the live pool rather than waiting a block in the delayed one.
                    TransactionValidationOutcome::Valid {
                        transaction,
                        propagate,
                        ..
                    } if delayed_pool::should_delay(
                        transaction.transaction(),
                        self.tip_timestamp(),
                    ) =>
                    {
                        self.add_delayed_transaction(
                            origins[index],
                            transaction.into_transaction(),
                            propagate,
                        )
                    }
                    // Only a valid transaction inserts: the rest is forwarded whatever the
                    // epoch.
                    outcome => self.add_validated_transaction(origins[index], outcome),
                };
            }
            self.admission_metrics
                .validation_duration_seconds
                .record(start.elapsed());

            if pending.is_empty() {
                break;
            }
            let stale = pending.len() as u64;
            if attempt < ADMISSION_ATTEMPTS {
                self.admission_metrics.revalidated.increment(stale);
            } else {
                self.admission_metrics.rejected.increment(stale);
            }
        }
        results
    }

    fn transaction_event_listener(&self, tx_hash: B256) -> Option<TransactionEvents> {
        // Subscribing under the lock orders it before a removal, whose discard is reported once
        // the lock is released.
        if let Some(events) = self
            .aa_2d_pool
            .read()
            .contains(&tx_hash)
            .then(|| self.reth_pool.inner().subscribe_transaction_events(tx_hash))
        {
            return Some(events);
        }
        // A delayed transaction keeps its listener when released, since admission reports the
        // same hash.
        self.delayed_pool
            .read()
            .contains(&tx_hash)
            .then(|| self.reth_pool.inner().subscribe_transaction_events(tx_hash))
    }

    fn all_transactions_event_listener(
        &self,
    ) -> reth_transaction_pool::AllTransactionsEvents<Self::Transaction> {
        self.reth_pool.all_transactions_event_listener()
    }

    fn pending_transactions_listener_for(
        &self,
        kind: reth_transaction_pool::TransactionListenerKind,
    ) -> tokio::sync::mpsc::Receiver<B256> {
        self.reth_pool.pending_transactions_listener_for(kind)
    }

    fn blob_transaction_sidecars_listener(&self) -> tokio::sync::mpsc::Receiver<NewBlobSidecar> {
        self.reth_pool.blob_transaction_sidecars_listener()
    }

    fn new_transactions_listener_for(
        &self,
        kind: reth_transaction_pool::TransactionListenerKind,
    ) -> tokio::sync::mpsc::Receiver<reth_transaction_pool::NewTransactionEvent<Self::Transaction>>
    {
        self.reth_pool.new_transactions_listener_for(kind)
    }

    fn pooled_transaction_hashes(&self) -> Vec<B256> {
        let mut hashes: Vec<_> = self
            .aa_2d_pool
            .read()
            .pooled_transactions_hashes_iter()
            .collect();
        hashes.extend(
            self.delayed_pool
                .read()
                .pooled_transactions()
                .map(|tx| *tx.hash()),
        );
        hashes
    }

    fn pooled_transaction_hashes_max(&self, max: usize) -> Vec<B256> {
        let mut hashes: Vec<_> = self
            .aa_2d_pool
            .read()
            .pooled_transactions_hashes_iter()
            .take(max)
            .collect();
        let remaining = max - hashes.len();
        hashes.extend(
            self.delayed_pool
                .read()
                .pooled_transactions()
                .map(|tx| *tx.hash())
                .take(remaining),
        );
        hashes
    }

    fn pooled_transactions(&self) -> Vec<Arc<ValidPoolTransaction<Self::Transaction>>> {
        let mut txs: Vec<_> = self.aa_2d_pool.read().pooled_transactions_iter().collect();
        txs.extend(self.delayed_pool.read().pooled_transactions().cloned());
        txs
    }

    fn pooled_transactions_max(
        &self,
        max: usize,
    ) -> Vec<Arc<ValidPoolTransaction<Self::Transaction>>> {
        let mut txs: Vec<_> = self
            .aa_2d_pool
            .read()
            .pooled_transactions_iter()
            .take(max)
            .collect();
        let remaining = max - txs.len();
        txs.extend(
            self.delayed_pool
                .read()
                .pooled_transactions()
                .take(remaining)
                .cloned(),
        );
        txs
    }

    fn get_pooled_transaction_elements(
        &self,
        tx_hashes: Vec<B256>,
        limit: GetPooledTransactionLimit,
    ) -> Vec<<Self::Transaction as PoolTransaction>::Pooled> {
        let mut out = Vec::new();
        self.append_pooled_transaction_elements(&tx_hashes, limit, &mut out);
        out
    }

    fn append_pooled_transaction_elements(
        &self,
        tx_hashes: &[B256],
        limit: GetPooledTransactionLimit,
        out: &mut Vec<<Self::Transaction as PoolTransaction>::Pooled>,
    ) {
        let mut accumulated_size = 0;
        self.aa_2d_pool.read().append_pooled_transaction_elements(
            tx_hashes,
            limit,
            &mut accumulated_size,
            out,
        );
        if !limit.exceeds(accumulated_size) {
            self.delayed_pool.read().append_pooled_transaction_elements(
                tx_hashes,
                limit,
                &mut accumulated_size,
                out,
            );
        }
    }

    fn get_pooled_transaction_element(
        &self,
        tx_hash: B256,
    ) -> Option<reth_primitives_traits::Recovered<<Self::Transaction as PoolTransaction>::Pooled>>
    {
        self.aa_2d_pool
            .read()
            .get(&tx_hash)
            .and_then(|tx| tx.transaction.clone_into_pooled().ok())
            .or_else(|| {
                self.delayed_pool
                    .read()
                    .get(&tx_hash)
                    .and_then(|tx| tx.transaction.clone_into_pooled().ok())
            })
    }

    fn best_transactions(
        &self,
    ) -> Box<dyn BestTransactions<Item = Arc<ValidPoolTransaction<Self::Transaction>>>> {
        Box::new(self.aa_2d_pool.read().best_transactions())
    }

    fn best_transactions_with_attributes(
        &self,
        attributes: BestTransactionsAttributes,
    ) -> Box<dyn BestTransactions<Item = Arc<ValidPoolTransaction<Self::Transaction>>>> {
        Box::new(
            self.aa_2d_pool
                .read()
                .best_transactions_with_base_fee(attributes.basefee),
        )
    }

    fn pending_transactions(&self) -> Vec<Arc<ValidPoolTransaction<Self::Transaction>>> {
        self.aa_2d_pool.read().pending_transactions().collect()
    }

    fn pending_transactions_max(
        &self,
        max: usize,
    ) -> Vec<Arc<ValidPoolTransaction<Self::Transaction>>> {
        self.aa_2d_pool
            .read()
            .pending_transactions()
            .take(max)
            .collect()
    }

    fn queued_transactions(&self) -> Vec<Arc<ValidPoolTransaction<Self::Transaction>>> {
        // Delayed transactions are left out: they are not executable before their `valid_after`
        // and pool maintenance releases them.
        self.aa_2d_pool.read().queued_transactions().collect()
    }

    fn pending_and_queued_txn_count(&self) -> (usize, usize) {
        let (pending, queued) = self.aa_2d_pool.read().pending_and_queued_txn_count();
        (pending, queued + self.delayed_pool.read().len())
    }

    fn all_transactions(&self) -> AllPoolTransactions<Self::Transaction> {
        let mut transactions = AllPoolTransactions::default();
        self.aa_2d_pool
            .read()
            .append_all_transactions(&mut transactions);
        transactions
            .queued
            .extend(self.delayed_pool.read().transactions().cloned());
        transactions
    }

    fn all_transactions_by_sender(
        &self,
        sender: Address,
    ) -> AllPoolTransactions<Self::Transaction> {
        let mut transactions = AllPoolTransactions::default();
        self.aa_2d_pool
            .read()
            .append_all_transactions_by_sender(sender, &mut transactions);
        transactions.queued.extend(
            self.delayed_pool
                .read()
                .transactions_by_sender(sender)
                .cloned(),
        );
        transactions
    }

    fn all_transaction_hashes(&self) -> Vec<B256> {
        let mut hashes: Vec<_> = self
            .aa_2d_pool
            .read()
            .all_transaction_hashes_iter()
            .collect();
        hashes.extend(self.delayed_pool.read().transactions().map(|tx| *tx.hash()));
        hashes
    }

    fn remove_transactions(
        &self,
        hashes: Vec<B256>,
    ) -> Vec<Arc<ValidPoolTransaction<Self::Transaction>>> {
        let mut txs = self.aa_2d_pool.write().remove_transactions(hashes.iter());
        txs.extend(self.delayed_pool.write().remove_transactions(&hashes));
        self.notify_discarded(&txs);
        txs
    }

    fn remove_transactions_and_descendants(
        &self,
        hashes: Vec<B256>,
    ) -> Vec<Arc<ValidPoolTransaction<Self::Transaction>>> {
        let mut txs = self
            .aa_2d_pool
            .write()
            .remove_transactions_and_descendants(hashes.iter());
        // A delayed transaction's successors are queued in the 2D pool and are left there.
        txs.extend(self.delayed_pool.write().remove_transactions(&hashes));
        self.notify_discarded(&txs);
        txs
    }

    fn remove_transactions_by_sender(
        &self,
        sender: Address,
    ) -> Vec<Arc<ValidPoolTransaction<Self::Transaction>>> {
        let mut txs = self
            .aa_2d_pool
            .write()
            .remove_transactions_by_sender(sender);
        txs.extend(
            self.delayed_pool
                .write()
                .remove_transactions_by_sender(sender),
        );
        self.notify_discarded(&txs);
        txs
    }

    fn prune_transactions(
        &self,
        hashes: Vec<TxHash>,
    ) -> Vec<Arc<ValidPoolTransaction<Self::Transaction>>> {
        let mut txs = self.aa_2d_pool.write().remove_transactions(hashes.iter());
        txs.extend(self.delayed_pool.write().remove_transactions(&hashes));
        txs
    }

    fn retain_unknown<A: HandleMempoolData>(&self, announcement: &mut A) {
        let aa_pool = self.aa_2d_pool.read();
        let delayed_pool = self.delayed_pool.read();
        announcement.retain_by_hash(|tx| !aa_pool.contains(tx) && !delayed_pool.contains(tx))
    }

    fn retain_contains<A>(&self, announcement: &mut A)
    where
        A: HandleMempoolData,
    {
        if announcement.is_empty() {
            return;
        }
        announcement.retain_by_hash(|tx| self.contains(tx))
    }

    fn contains(&self, tx_hash: &B256) -> bool {
        self.aa_2d_pool.read().contains(tx_hash) || self.delayed_pool.read().contains(tx_hash)
    }

    fn get(&self, tx_hash: &B256) -> Option<Arc<ValidPoolTransaction<Self::Transaction>>> {
        self.aa_2d_pool
            .read()
            .get(tx_hash)
            .or_else(|| self.delayed_pool.read().get(tx_hash).cloned())
    }

    fn get_all(&self, txs: Vec<B256>) -> Vec<Arc<ValidPoolTransaction<Self::Transaction>>> {
        let mut result = self.aa_2d_pool.read().get_all(txs.iter());
        let delayed_pool = self.delayed_pool.read();
        result.extend(
            txs.iter()
                .filter_map(|hash| delayed_pool.get(hash).cloned()),
        );
        result
    }

    fn on_propagated(&self, txs: PropagatedTransactions) {
        self.reth_pool.on_propagated(txs);
    }

    fn get_transactions_by_sender(
        &self,
        sender: Address,
    ) -> Vec<Arc<ValidPoolTransaction<Self::Transaction>>> {
        let mut txs: Vec<_> = self
            .aa_2d_pool
            .read()
            .get_transactions_by_sender_iter(sender)
            .collect();
        txs.extend(
            self.delayed_pool
                .read()
                .transactions_by_sender(sender)
                .cloned(),
        );
        txs
    }

    fn get_pending_transactions_with_predicate(
        &self,
        mut predicate: impl FnMut(&ValidPoolTransaction<Self::Transaction>) -> bool,
    ) -> Vec<Arc<ValidPoolTransaction<Self::Transaction>>> {
        self.aa_2d_pool
            .read()
            .pending_transactions()
            .filter(|tx| predicate(tx))
            .collect()
    }

    fn get_pending_transactions_by_sender(
        &self,
        sender: Address,
    ) -> Vec<Arc<ValidPoolTransaction<Self::Transaction>>> {
        self.aa_2d_pool
            .read()
            .pending_transactions()
            .filter(|tx| tx.sender() == sender)
            .collect()
    }

    fn get_queued_transactions_by_sender(
        &self,
        sender: Address,
    ) -> Vec<Arc<ValidPoolTransaction<Self::Transaction>>> {
        self.aa_2d_pool
            .read()
            .queued_transactions()
            .filter(|tx| tx.sender() == sender)
            .collect()
    }

    fn get_highest_transaction_by_sender(
        &self,
        sender: Address,
    ) -> Option<Arc<ValidPoolTransaction<Self::Transaction>>> {
        // With 2D nonces, there's no concept of a single "highest" nonce across all nonce_keys
        // Return the highest protocol nonce (nonce_key=0) only
        self.aa_2d_pool
            .read()
            .lane_transactions_from(AASequenceId::new(sender, U256::ZERO), 0)
            .next_back()
            .cloned()
    }

    fn get_highest_consecutive_transaction_by_sender(
        &self,
        sender: Address,
        on_chain_nonce: u64,
    ) -> Option<Arc<ValidPoolTransaction<Self::Transaction>>> {
        // Only the protocol nonce (nonce_key=0) is followed
        let seq_id = AASequenceId::new(sender, U256::ZERO);
        let pool = self.aa_2d_pool.read();
        // The caller's state can be behind a block the pool applied. The walk then starts at
        // the lane's executable head.
        let on_chain_nonce = pool
            .lane_head_nonce(&seq_id)
            .map_or(on_chain_nonce, |head| head.max(on_chain_nonce));
        let highest_in_lane = |from: u64| {
            pool.lane_transactions_from(seq_id, from)
                .zip(from..=u64::MAX)
                .take_while(|(tx, nonce)| tx.nonce() == *nonce)
                .last()
                .map(|(tx, _)| tx.clone())
        };

        // A delayed transaction continues the sequence like a pooled one, so the pending nonce
        // RPC reports doesn't hand its nonce out again.
        let delayed: HashMap<_, _> = self
            .delayed_pool
            .read()
            .transactions_by_sender(sender)
            .filter(|tx| !tx.transaction.is_aa_2d())
            .map(|tx| (tx.nonce(), Arc::clone(tx)))
            .collect();
        let mut highest = highest_in_lane(on_chain_nonce);
        loop {
            let next_nonce = highest.as_ref().map_or(on_chain_nonce, |tx| tx.nonce() + 1);
            let Some(tx) = delayed.get(&next_nonce) else {
                return highest;
            };
            highest = highest_in_lane(next_nonce + 1).or_else(|| Some(Arc::clone(tx)));
        }
    }

    fn get_transaction_by_sender_and_nonce(
        &self,
        sender: Address,
        nonce: u64,
    ) -> Option<Arc<ValidPoolTransaction<Self::Transaction>>> {
        // Only returns transactions on the protocol nonce (nonce_key=0)
        self.aa_2d_pool
            .read()
            .lane_transactions_from(AASequenceId::new(sender, U256::ZERO), nonce)
            .next()
            .filter(|tx| tx.nonce() == nonce)
            .cloned()
            .or_else(|| {
                self.delayed_pool
                    .read()
                    .transactions_by_sender(sender)
                    .find(|tx| !tx.transaction.is_aa_2d() && tx.nonce() == nonce)
                    .cloned()
            })
    }

    fn get_transactions_by_origin(
        &self,
        origin: TransactionOrigin,
    ) -> Vec<Arc<ValidPoolTransaction<Self::Transaction>>> {
        let mut txs: Vec<_> = self
            .aa_2d_pool
            .read()
            .get_transactions_by_origin_iter(origin)
            .collect();
        txs.extend(
            self.delayed_pool
                .read()
                .transactions()
                .filter(|tx| tx.origin == origin)
                .cloned(),
        );
        txs
    }

    fn get_pending_transactions_by_origin(
        &self,
        origin: TransactionOrigin,
    ) -> Vec<Arc<ValidPoolTransaction<Self::Transaction>>> {
        self.aa_2d_pool
            .read()
            .get_pending_transactions_by_origin_iter(origin)
            .collect()
    }

    fn unique_senders(&self) -> AddressSet {
        let mut senders: AddressSet = self.aa_2d_pool.read().senders_iter().copied().collect();
        senders.extend(
            self.delayed_pool
                .read()
                .transactions()
                .map(|tx| tx.sender()),
        );
        senders
    }

    fn get_blob(
        &self,
        tx_hash: B256,
    ) -> Result<
        Option<Arc<alloy_eips::eip7594::BlobTransactionSidecarVariant>>,
        reth_transaction_pool::blobstore::BlobStoreError,
    > {
        self.reth_pool.get_blob(tx_hash)
    }

    fn get_all_blobs(
        &self,
        tx_hashes: Vec<B256>,
    ) -> Result<
        Vec<(
            B256,
            Arc<alloy_eips::eip7594::BlobTransactionSidecarVariant>,
        )>,
        reth_transaction_pool::blobstore::BlobStoreError,
    > {
        self.reth_pool.get_all_blobs(tx_hashes)
    }

    fn get_all_blobs_exact(
        &self,
        tx_hashes: Vec<B256>,
    ) -> Result<
        Vec<Arc<alloy_eips::eip7594::BlobTransactionSidecarVariant>>,
        reth_transaction_pool::blobstore::BlobStoreError,
    > {
        self.reth_pool.get_all_blobs_exact(tx_hashes)
    }

    fn has_blobs_for_versioned_hashes(
        &self,
        versioned_hashes: &[B256],
    ) -> Result<Vec<bool>, reth_transaction_pool::blobstore::BlobStoreError> {
        self.reth_pool
            .has_blobs_for_versioned_hashes(versioned_hashes)
    }

    fn get_blobs_for_versioned_hashes_v1(
        &self,
        versioned_hashes: &[B256],
    ) -> Result<
        Vec<Option<alloy_eips::eip4844::BlobAndProofV1>>,
        reth_transaction_pool::blobstore::BlobStoreError,
    > {
        self.reth_pool
            .get_blobs_for_versioned_hashes_v1(versioned_hashes)
    }

    fn get_blobs_for_versioned_hashes_v2(
        &self,
        versioned_hashes: &[B256],
    ) -> Result<
        Option<Vec<alloy_eips::eip4844::BlobAndProofV2>>,
        reth_transaction_pool::blobstore::BlobStoreError,
    > {
        self.reth_pool
            .get_blobs_for_versioned_hashes_v2(versioned_hashes)
    }

    fn get_blobs_for_versioned_hashes_v3(
        &self,
        versioned_hashes: &[B256],
    ) -> Result<
        Vec<Option<alloy_eips::eip4844::BlobAndProofV2>>,
        reth_transaction_pool::blobstore::BlobStoreError,
    > {
        self.reth_pool
            .get_blobs_for_versioned_hashes_v3(versioned_hashes)
    }

    fn get_blobs_for_versioned_hashes_v4(
        &self,
        versioned_hashes: &[B256],
        cell_mask: alloy_eips::eip7594::BlobCellMask,
    ) -> Result<
        Vec<Option<alloy_eips::eip4844::BlobCellsAndProofsV1>>,
        reth_transaction_pool::blobstore::BlobStoreError,
    > {
        self.reth_pool
            .get_blobs_for_versioned_hashes_v4(versioned_hashes, cell_mask)
    }

    fn blob_store(&self) -> Box<dyn reth_transaction_pool::BlobStore> {
        TransactionPool::blob_store(&self.reth_pool)
    }
}

impl<Client, EvmConfig> TempoTransactionPoolExt for TempoTransactionPool<Client, EvmConfig>
where
    EvmConfig: ConfigureTempoPoolEvm,
    Client: StateProviderFactory
        + ChainSpecProvider<ChainSpec: EthChainSpec<Header = TempoHeader> + TempoHardforks>
        + 'static,
{
    fn get_pending_transactions_by_address_and_nonce_key(
        &self,
        address: Address,
        nonce_key: U256,
    ) -> Vec<Arc<ValidPoolTransaction<Self::Transaction>>> {
        self.aa_2d_pool
            .read()
            .get_pending_transactions_by_address_and_nonce_key(address, nonce_key)
            .collect()
    }
}

impl<Client, EvmConfig> TransactionPoolExt for TempoTransactionPool<Client, EvmConfig>
where
    EvmConfig: ConfigureTempoPoolEvm,
    Client: StateProviderFactory
        + ChainSpecProvider<ChainSpec: EthChainSpec<Header = TempoHeader> + TempoHardforks>
        + 'static,
{
    type Block = Block;

    fn set_block_info(&self, info: BlockInfo) {
        self.reth_pool.set_block_info(info);
        self.aa_2d_pool.write().set_base_fee(info.pending_basefee);
        self.delayed_pool.write().set_base_fee(info.pending_basefee);
    }

    fn on_canonical_state_change(&self, mut update: CanonicalStateUpdate<'_, Self::Block>) {
        // Keep the AA 2D and delayed pools' base fee in sync with the Reth pool's block info. Reth
        // only calls `set_block_info` at startup and after deep reorgs, so without this they
        // would keep ordering their eviction sets against a stale base fee once the fee starts
        // moving.
        let pending_basefee = update.pending_block_base_fee;
        // Reth refreshes the validator's head, which advances the admission epoch. The
        // maintenance task moves the nonce lanes from the block's state changes. The Reth pool
        // holds no transactions, so the changed accounts would only add entries to its sender
        // bookkeeping that nothing removes.
        update.changed_accounts.clear();
        self.reth_pool.on_canonical_state_change(update);
        self.aa_2d_pool.write().set_base_fee(pending_basefee);
        self.delayed_pool.write().set_base_fee(pending_basefee);
    }

    fn update_accounts(&self, _accounts: Vec<ChangedAccount>) {
        // Reth reloads the senders of its pool after it missed blocks. It holds none: the
        // maintenance task moves the nonce lanes from each block's state changes.
    }

    fn delete_blob(&self, tx: B256) {
        self.reth_pool.delete_blob(tx)
    }

    fn delete_blobs(&self, txs: Vec<B256>) {
        self.reth_pool.delete_blobs(txs)
    }

    fn cleanup_blobs(&self) {
        self.reth_pool.cleanup_blobs()
    }
}

/// Checks whether a pending keychain tx exceeds its effective remaining spending limit.
///
/// Re-reads the current limit from state for the tx's `(account, key_id, fee_token)` combo,
/// including any T3 periodic-limit rollover at `current_timestamp`. Returns true if the tx's
/// fee cost exceeds the effective remaining limit, meaning it should be evicted.
pub(crate) fn exceeds_spending_limit(
    provider: &mut impl StateProvider,
    subject: &crate::transaction::KeychainSubject,
    fee_token_cost: alloy_primitives::U256,
    current_timestamp: u64,
    spec: TempoHardfork,
) -> bool {
    provider
        .with_read_only_storage_ctx(
            spec,
            StorageActions::disabled(),
            || -> TempoPrecompileResult<bool> {
                let keychain = AccountKeychain::new();
                let key = keychain.keys[subject.account][subject.key_id].read()?;
                if !key.enforce_limits {
                    return Ok(false);
                }

                let remaining = keychain.effective_remaining_limit_with_key(
                    subject.account,
                    subject.key_id,
                    subject.fee_token,
                    current_timestamp,
                    &key,
                )?;
                Ok(fee_token_cost > remaining)
            },
        )
        .unwrap_or_default()
}

/// Returns the set of policy IDs that can affect fee_payer authorization for a token.
///
/// For simple policies the set contains just the policy ID. For compound policies
/// (TIP-1015) it contains both the compound root and the sender sub-policy, since
/// fee transfer authorization checks `fee_payer` via `AuthRole::Sender`.
/// `recipient_policy_id` and `mint_recipient_policy_id` are excluded — they govern
/// other roles and cannot invalidate a fee_payer's transactions.
fn get_sender_policy_ids(
    provider: &mut impl StateProvider,
    fee_token: Address,
    spec: TempoHardfork,
    cache: &mut AddressMap<Vec<u64>>,
) -> Option<Vec<u64>> {
    if let Some(cached) = cache.get(&fee_token) {
        return Some(cached.clone());
    }

    provider.with_read_only_storage_ctx(spec, StorageActions::disabled(), || {
        let policy_id = TIP20Token::from_address(fee_token)
            .and_then(|t| t.transfer_policy_id())
            .ok()
            .filter(|&id| id != REJECT_ALL_POLICY_ID)?;

        let mut ids = vec![policy_id];

        // For compound policies, include only the sender sub-policy ID.
        let registry = TIP403Registry::new();
        if let Ok(data) = registry.policy_records[policy_id].base.read()
            && data.is_compound()
            && let Ok(compound) = registry.policy_records[policy_id].compound.read()
            && compound.sender_policy_id != REJECT_ALL_POLICY_ID
        {
            ids.push(compound.sender_policy_id);
        }

        // Cache even though compound sub-policy references are immutable: avoids
        // redundant SLOADs when multiple transactions share the same fee token.
        cache.insert(fee_token, ids.clone());
        Some(ids)
    })
}

/// Returns the set of policy IDs that can affect recipient authorization for a token.
///
/// For simple (non-compound) policies, the transfer policy applies symmetrically to both
/// sender and recipient, so the set contains just the policy ID. For compound policies
/// (TIP-1015) it contains both the compound root and the recipient sub-policy, since
/// pre-T8 fee transfer authorization checks the fee manager via `AuthRole::Recipient`.
/// T8+ fee collection exempts the FeeManager recipient side, so this returns `None`.
///
/// Unlike `get_sender_policy_ids` this is uncached — it's only called on the rare path
/// where the fee manager itself is blacklisted or un-whitelisted.
fn get_recipient_policy_ids(
    provider: &mut impl StateProvider,
    fee_token: Address,
    spec: TempoHardfork,
) -> Option<Vec<u64>> {
    if spec.is_t8() {
        return None;
    }

    provider.with_read_only_storage_ctx(spec, StorageActions::disabled(), || {
        let policy_id = TIP20Token::from_address(fee_token)
            .and_then(|t| t.transfer_policy_id())
            .ok()
            .filter(|&id| id != REJECT_ALL_POLICY_ID)?;

        let mut ids = vec![policy_id];

        let registry = TIP403Registry::new();
        if let Ok(data) = registry.policy_records[policy_id].base.read()
            && data.is_compound()
            && let Ok(compound) = registry.policy_records[policy_id].compound.read()
            && compound.recipient_policy_id != REJECT_ALL_POLICY_ID
        {
            ids.push(compound.recipient_policy_id);
        }

        Some(ids)
    })
}

/// Returns whether `fee_payer` may pay fees in `fee_token` under the token's current transfer
/// policy, matching the authorization `TipFeeManager::collect_fee_pre_tx` enforces.
fn is_fee_payer_authorized(
    provider: &mut impl StateProvider,
    fee_token: Address,
    fee_payer: Address,
    spec: TempoHardfork,
) -> TempoPrecompileResult<bool> {
    provider.with_read_only_storage_ctx(
        spec,
        StorageActions::disabled(),
        || -> TempoPrecompileResult<bool> {
            let token = TIP20Token::from_address(fee_token)?;
            // TIP-1042: T8 fee collection exempts the fee manager recipient.
            if spec.is_t8() {
                let policy_id = token.transfer_policy_id()?;
                TIP403Registry::new().is_authorized_as(policy_id, fee_payer, AuthRole::sender())
            } else {
                token.is_transfer_authorized(fee_payer, TIP_FEE_MANAGER_ADDRESS)
            }
        },
    )
}

/// Result of [`TempoTransactionPool::evict_invalidated_transactions_from`].
#[derive(Debug, Default)]
pub(crate) struct Eviction {
    /// Transactions removed from the pool as invalid or expired.
    pub(crate) evicted: Vec<Arc<ValidPoolTransaction<TempoPooledTransaction>>>,
    /// Transactions still in the pool whose fee token changed policy or quote token, but whose
    /// in-place check couldn't read state. The caller should remove and revalidate them.
    pub(crate) unchecked: Vec<TxHash>,
}

#[cfg(test)]
mod tests {
    use super::*;
    /// Returns the hashes of the evicted transactions.
    fn tx_hashes(txs: &[Arc<ValidPoolTransaction<TempoPooledTransaction>>]) -> Vec<TxHash> {
        txs.iter().map(|tx| *tx.hash()).collect()
    }

    use crate::{
        test_utils::{MockProviderStorageExt, TxBuilder, wrap_valid_tx},
        transaction::KeychainSubject,
        tt_2d_pool::AA2dPoolConfig,
    };
    use alloy_consensus::Header;
    use alloy_primitives::{Signature, U256, address, uint};
    use alloy_signer::SignerSync;
    use alloy_signer_local::PrivateKeySigner;
    use evm2::evm::AccountInfo;
    use futures::{FutureExt, StreamExt};
    use reth_primitives_traits::{
        InMemorySize, Recovered, SealedBlock, transaction::error::InvalidTransactionError,
    };
    use reth_provider::test_utils::{ExtendedAccount, MockEthProvider};
    use reth_storage_api::StateProviderFactory;
    use reth_transaction_pool::{
        AllTransactionsEvents, FullTransactionEvent, PoolConfig, PoolUpdateKind, SubPoolLimit,
        TransactionEvent, TransactionOrigin, TransactionPool, TransactionValidationTaskExecutor,
        blobstore::InMemoryBlobStore,
        error::InvalidPoolTransactionError,
        validate::{EthTransactionValidatorBuilder, ValidTransaction},
    };
    use reth_trie_common::bundle_state::AccountStatus;
    use tempo_chainspec::{
        TempoChainSpec,
        hardfork::TempoHardfork,
        spec::{DEV, MODERATO, TEMPO_T1_TX_GAS_LIMIT_CAP},
    };
    use tempo_contracts::precompiles::ITIP403Registry;
    use tempo_evm::{ResolvedFeeToken, TempoEvmConfig};
    use tempo_precompiles::{
        PATH_USD_ADDRESS,
        account_keychain::{
            AccountKeychain, AuthorizedKey, SpendingLimitState, StoredSignatureType,
        },
        tip20::slots as tip20_slots,
        tip403_registry::{ALLOW_ALL_POLICY_ID, CompoundPolicyData, PolicyData, TIP403Registry},
    };
    use tempo_primitives::{
        Block, TempoHeader, TempoPrimitives, TempoTxEnvelope, TempoTxType,
        transaction::{
            KeyAuthorization, PrimitiveSignature, SignatureType, tempo_transaction::Call,
        },
    };

    use reth_transaction_pool::TransactionListenerKind;
    use std::time::{SystemTime, UNIX_EPOCH};
    use tempo_chainspec::spec::TEMPO_T0_BASE_FEE;

    fn provider_with_spending_limit(
        account: Address,
        key_id: Address,
        fee_token: Address,
        remaining_limit: alloy_primitives::U256,
    ) -> Box<dyn reth_storage_api::StateProvider> {
        provider_with_spending_limit_state(
            account,
            key_id,
            fee_token,
            SpendingLimitState {
                remaining: remaining_limit,
                ..Default::default()
            },
            TempoHardfork::default(),
        )
    }

    fn provider_with_spending_limit_state(
        account: Address,
        key_id: Address,
        fee_token: Address,
        limit_state: SpendingLimitState,
        setup_spec: TempoHardfork,
    ) -> Box<dyn reth_storage_api::StateProvider> {
        let provider = MockEthProvider::default().with_chain_spec(std::sync::Arc::unwrap_or_clone(
            tempo_chainspec::spec::MODERATO.clone(),
        ));

        // Write AuthorizedKey with enforce_limits=true
        provider
            .setup_storage(setup_spec, || {
                let mut keychain = AccountKeychain::new();
                keychain.keys[account][key_id].write(AuthorizedKey {
                    signature_type: StoredSignatureType::Secp256k1,
                    expiry: u64::MAX,
                    enforce_limits: true,
                    is_revoked: false,
                    is_admin: false,
                })?;
                let limit_key = AccountKeychain::spending_limit_key(account, key_id);
                keychain.spending_limits[limit_key][fee_token].write(limit_state)?;
                Ok::<(), tempo_precompiles::error::TempoPrecompileError>(())
            })
            .unwrap();

        provider.latest().unwrap()
    }

    fn set_fee_token_balance(
        provider: &MockEthProvider<TempoPrimitives, TempoChainSpec>,
        fee_token: Address,
        account: Address,
        balance: U256,
    ) {
        let usd_currency_value =
            uint!(0x5553440000000000000000000000000000000000000000000000000000000006_U256);
        let transfer_policy_id_packed =
            uint!(0x0000000000000000000000010000000000000000000000000000000000000000_U256);
        let balance_slot = TIP20Token::from_address(fee_token)
            .expect("fee token must be a valid TIP20 token")
            .balances[account]
            .slot();

        provider.add_account(
            fee_token,
            ExtendedAccount::new(0, U256::ZERO).extend_storage([
                (tip20_slots::CURRENCY.into(), usd_currency_value),
                (
                    tip20_slots::TRANSFER_POLICY_ID.into(),
                    transfer_policy_id_packed,
                ),
                (balance_slot.into(), balance),
            ]),
        );
    }

    fn set_transfer_policy(
        provider: &MockEthProvider<TempoPrimitives, TempoChainSpec>,
        fee_token: Address,
        policy_id: u64,
    ) {
        let transfer_policy_id_packed =
            U256::from(policy_id) << (tip20_slots::TRANSFER_POLICY_ID_OFFSET * 8);

        provider.add_account(
            fee_token,
            ExtendedAccount::new(0, U256::ZERO).extend_storage([(
                tip20_slots::TRANSFER_POLICY_ID.into(),
                transfer_policy_id_packed,
            )]),
        );
    }

    fn set_keychain_spending_limit(
        provider: &MockEthProvider<TempoPrimitives, TempoChainSpec>,
        account: Address,
        key_id: Address,
        fee_token: Address,
        remaining: U256,
    ) {
        provider
            .setup_storage(TempoHardfork::default(), || {
                let mut keychain = AccountKeychain::new();
                keychain.keys[account][key_id].write(AuthorizedKey {
                    signature_type: StoredSignatureType::Secp256k1,
                    expiry: u64::MAX,
                    enforce_limits: true,
                    is_revoked: false,
                    is_admin: false,
                })?;
                let limit_key = AccountKeychain::spending_limit_key(account, key_id);
                keychain.spending_limits[limit_key][fee_token].write(SpendingLimitState {
                    remaining,
                    ..Default::default()
                })?;
                Ok::<(), tempo_precompiles::error::TempoPrecompileError>(())
            })
            .unwrap();
    }

    fn create_test_pool(
        provider: MockEthProvider<TempoPrimitives, TempoChainSpec>,
    ) -> TempoTransactionPool<MockEthProvider<TempoPrimitives, TempoChainSpec>> {
        create_test_pool_from(create_test_validator(provider))
    }

    fn create_test_validator(
        provider: MockEthProvider<TempoPrimitives, TempoChainSpec>,
    ) -> TempoTransactionValidator<MockEthProvider<TempoPrimitives, TempoChainSpec>> {
        let inner = EthTransactionValidatorBuilder::new(
            provider.clone(),
            TempoEvmConfig::new(provider.chain_spec()),
        )
        .with_custom_tx_type(TempoTxType::AA as u8)
        .disable_balance_check()
        .build(InMemoryBlobStore::default());
        let amm_cache =
            AmmLiquidityCache::new(provider).expect("failed to setup AmmLiquidityCache");
        TempoTransactionValidator::new(
            inner,
            crate::validator::DEFAULT_AA_VALID_AFTER_MAX_SECS,
            crate::validator::DEFAULT_MAX_TEMPO_AUTHORIZATIONS,
            amm_cache,
        )
    }

    fn create_test_pool_from(
        validator: TempoTransactionValidator<MockEthProvider<TempoPrimitives, TempoChainSpec>>,
    ) -> TempoTransactionPool<MockEthProvider<TempoPrimitives, TempoChainSpec>> {
        let (executor, task) = TransactionValidationTaskExecutor::new(validator);
        // Async tests validate through the pool; synchronous ones only insert validated outcomes.
        if let Ok(runtime) = tokio::runtime::Handle::try_current() {
            runtime.spawn(task.run());
        }
        let reth_pool = Pool::new(
            executor,
            TempoTipOrdering::default(),
            InMemoryBlobStore::default(),
            PoolConfig::default(),
        );
        TempoTransactionPool::new(reth_pool, AA2dPool::new(Default::default()))
    }

    fn add_validated(
        pool: &TempoTransactionPool<MockEthProvider<TempoPrimitives, TempoChainSpec>>,
        pooled: TempoPooledTransaction,
    ) {
        let validated = TransactionValidationOutcome::Valid {
            balance: *pooled.cost(),
            state_nonce: pooled.nonce(),
            bytecode_hash: None,
            transaction: ValidTransaction::new(pooled, None),
            propagate: true,
            authorities: None,
        };
        pool.add_validated_transaction(TransactionOrigin::External, validated)
            .expect("transaction should be admitted");
    }

    fn create_provider_with_tip() -> MockEthProvider<TempoPrimitives, TempoChainSpec> {
        let provider = MockEthProvider::<TempoPrimitives>::new()
            .with_chain_spec(std::sync::Arc::unwrap_or_clone(MODERATO.clone()));
        provider.add_block(
            B256::random(),
            Block {
                header: TempoHeader {
                    inner: Header {
                        gas_limit: TEMPO_T1_TX_GAS_LIMIT_CAP,
                        ..Default::default()
                    },
                    ..Default::default()
                },
                ..Default::default()
            },
        );
        provider
    }

    #[test_case::test_case(U256::ZERO; "protocol")]
    #[test_case::test_case(U256::ONE; "2d")]
    #[test_case::test_case(U256::MAX; "expiring")]
    fn best_transactions_for_block_validity_boundaries(nonce_key: U256) {
        let pool = create_test_pool(
            create_provider_with_tip().with_chain_spec(Arc::unwrap_or_clone(DEV.clone())),
        );
        let tx = TxBuilder::aa(Address::random())
            .nonce_key(nonce_key)
            .valid_after(50)
            .valid_before(100)
            .build();
        let hash = *tx.hash();
        add_validated(&pool, tx);

        for (timestamp, eligible) in [
            (49, false),
            (50, true),
            (99, true),
            (100, false),
            (101, false),
        ] {
            let hashes: Vec<_> = pool
                .best_transactions_for_block(BestTransactionsAttributes::base_fee(0), timestamp)
                .without_updates()
                .map(|tx| *tx.hash())
                .collect();
            assert_eq!(
                hashes,
                if eligible { vec![hash] } else { vec![] },
                "timestamp {timestamp}"
            );
            assert!(
                pool.get(&hash).is_some(),
                "filtering must not evict transactions"
            );
        }
    }

    #[test_case::test_case(U256::ZERO; "protocol")]
    #[test_case::test_case(U256::ONE; "2d")]
    #[test_case::test_case(U256::MAX; "expiring")]
    fn best_transactions_for_block_key_expiry_boundary(nonce_key: U256) {
        let pool = create_test_pool(
            create_provider_with_tip().with_chain_spec(Arc::unwrap_or_clone(DEV.clone())),
        );
        let tx = TxBuilder::aa(Address::random())
            .nonce_key(nonce_key)
            .valid_before(200)
            .build();
        tx.set_key_expiry(Some(100));
        let hash = *tx.hash();
        add_validated(&pool, tx);

        for (timestamp, eligible) in [(99, true), (100, false), (101, false)] {
            let hashes: Vec<_> = pool
                .best_transactions_for_block(BestTransactionsAttributes::base_fee(0), timestamp)
                .without_updates()
                .map(|tx| *tx.hash())
                .collect();
            assert_eq!(
                hashes,
                if eligible { vec![hash] } else { vec![] },
                "timestamp {timestamp}"
            );
            assert!(
                pool.get(&hash).is_some(),
                "filtering must not evict transactions"
            );
        }
    }

    #[test_case::test_case(U256::ZERO; "protocol")]
    #[test_case::test_case(U256::ONE; "2d")]
    fn best_transactions_for_block_missing_bounds(nonce_key: U256) {
        let pool = create_test_pool(create_provider_with_tip());
        let unbounded = TxBuilder::aa(Address::random())
            .nonce_key(nonce_key)
            .build();
        let future = TxBuilder::aa(Address::random())
            .nonce_key(nonce_key)
            .valid_after(50)
            .build();
        let expiring = TxBuilder::aa(Address::random())
            .nonce_key(nonce_key)
            .valid_before(100)
            .build();
        let eip1559 = TxBuilder::eip1559(Address::random()).build_eip1559();
        let unbounded_hash = *unbounded.hash();
        let future_hash = *future.hash();
        let expiring_hash = *expiring.hash();
        let eip1559_hash = *eip1559.hash();
        for tx in [unbounded, future, expiring, eip1559] {
            add_validated(&pool, tx);
        }

        for (timestamp, expected) in [
            (0, vec![unbounded_hash, expiring_hash, eip1559_hash]),
            (
                50,
                vec![unbounded_hash, future_hash, expiring_hash, eip1559_hash],
            ),
            (100, vec![unbounded_hash, future_hash, eip1559_hash]),
            (u64::MAX, vec![unbounded_hash, future_hash, eip1559_hash]),
        ] {
            let mut hashes: Vec<_> = pool
                .best_transactions_for_block(BestTransactionsAttributes::base_fee(0), timestamp)
                .without_updates()
                .map(|tx| *tx.hash())
                .collect();
            let mut expected = expected;
            hashes.sort();
            expected.sort();
            assert_eq!(hashes, expected, "timestamp {timestamp}");
        }
    }

    #[test_case::test_case(U256::ZERO, 0, false; "future_protocol_head")]
    #[test_case::test_case(U256::ZERO, 1, false; "future_protocol_successor")]
    #[test_case::test_case(U256::ONE, 0, false; "future_2d_head")]
    #[test_case::test_case(U256::ONE, 1, false; "future_2d_successor")]
    #[test_case::test_case(U256::ZERO, 0, true; "expired_protocol_head")]
    #[test_case::test_case(U256::ZERO, 1, true; "expired_protocol_successor")]
    #[test_case::test_case(U256::ONE, 0, true; "expired_2d_head")]
    #[test_case::test_case(U256::ONE, 1, true; "expired_2d_successor")]
    fn best_transactions_for_block_preserves_dependencies(
        nonce_key: U256,
        ineligible_nonce: u64,
        expired: bool,
    ) {
        let pool = create_test_pool(create_provider_with_tip());
        let sender = Address::random();
        let mut sequence = Vec::new();
        for nonce in 0..3 {
            let mut tx = TxBuilder::aa(sender)
                .nonce_key(nonce_key)
                .nonce(nonce)
                .max_priority_fee(10 + u128::from(nonce));
            if nonce == ineligible_nonce {
                tx = if expired {
                    tx.valid_before(50)
                } else {
                    tx.valid_after(50)
                };
            }
            sequence.push(tx.build());
        }
        // These share either the sender or the nonce key, but none depend on the skipped tx.
        let other_sender = TxBuilder::aa(Address::random())
            .nonce_key(nonce_key)
            .max_priority_fee(3)
            .build();
        let other_lane = TxBuilder::aa(sender)
            .nonce_key(U256::from(2))
            .max_priority_fee(2)
            .build();
        let other_pool = TxBuilder::aa(sender)
            .nonce_key(if nonce_key.is_zero() {
                U256::ONE
            } else {
                U256::ZERO
            })
            .max_priority_fee(1)
            .build();
        let mut expected: Vec<_> = sequence
            .iter()
            .take(usize::try_from(ineligible_nonce).unwrap())
            .map(|tx| *tx.hash())
            .collect();
        expected.extend([*other_sender.hash(), *other_lane.hash(), *other_pool.hash()]);
        let all_hashes: Vec<_> = sequence
            .iter()
            .map(|tx| *tx.hash())
            .chain([*other_sender.hash(), *other_lane.hash(), *other_pool.hash()])
            .collect();
        for tx in sequence
            .into_iter()
            .chain([other_sender, other_lane, other_pool])
        {
            let validated = TransactionValidationOutcome::Valid {
                balance: U256::MAX,
                state_nonce: 0,
                bytecode_hash: None,
                transaction: ValidTransaction::new(tx, None),
                propagate: true,
                authorities: None,
            };
            pool.add_validated_transaction(TransactionOrigin::External, validated)
                .unwrap();
        }
        let timestamp = if expired { 50 } else { 49 };
        let hashes: Vec<_> = pool
            .best_transactions_for_block(BestTransactionsAttributes::base_fee(0), timestamp)
            .without_updates()
            .map(|tx| *tx.hash())
            .collect();
        assert_eq!(hashes, expected);
        assert_eq!(pool.pool_size().total, all_hashes.len());

        // A new block iterator can select the whole sequence when the time bound permits it.
        let timestamp = if expired { 49 } else { 50 };
        let hashes: Vec<_> = pool
            .best_transactions_for_block(BestTransactionsAttributes::base_fee(0), timestamp)
            .without_updates()
            .map(|tx| *tx.hash())
            .collect();
        assert_eq!(hashes, all_hashes);
    }

    #[test_case::test_case(U256::ZERO; "protocol")]
    #[test_case::test_case(U256::ONE; "2d")]
    fn best_transactions_for_block_filters_live_updates(nonce_key: U256) {
        let pool = create_test_pool(create_provider_with_tip());
        let mut best =
            pool.best_transactions_for_block(BestTransactionsAttributes::base_fee(0), 49);
        let future = TxBuilder::aa(Address::random())
            .nonce_key(nonce_key)
            .valid_after(50)
            .max_priority_fee(2)
            .build();
        let eligible = TxBuilder::aa(Address::random())
            .nonce_key(nonce_key)
            .max_priority_fee(1)
            .build();
        let hash = *eligible.hash();
        for tx in [future, eligible] {
            add_validated(&pool, tx);
        }
        assert_eq!(best.next().map(|tx| *tx.hash()), Some(hash));
        assert!(best.next().is_none());
        assert_eq!(pool.pool_size().total, 2);
    }

    #[test]
    fn best_transactions_for_block_expiring_nonces_are_independent() {
        let pool = create_test_pool(
            create_provider_with_tip().with_chain_spec(Arc::unwrap_or_clone(DEV.clone())),
        );
        let sender = Address::random();
        let future = TxBuilder::aa(sender)
            .nonce_key(U256::MAX)
            .valid_after(50)
            .valid_before(100)
            .max_priority_fee(3)
            .build();
        let expired = TxBuilder::aa(sender)
            .nonce_key(U256::MAX)
            .valid_before(49)
            .max_priority_fee(2)
            .build();
        let eligible = TxBuilder::aa(sender)
            .nonce_key(U256::MAX)
            .valid_before(100)
            .max_priority_fee(1)
            .build();
        let hash = *eligible.hash();
        for tx in [future, expired, eligible] {
            add_validated(&pool, tx);
        }
        let hashes: Vec<_> = pool
            .best_transactions_for_block(BestTransactionsAttributes::base_fee(0), 49)
            .without_updates()
            .map(|tx| *tx.hash())
            .collect();
        assert_eq!(hashes, vec![hash]);
        assert_eq!(pool.pool_size().total, 3);
    }

    #[test]
    fn protocol_nonce_lookups_cover_aa_and_non_aa_transactions() {
        let pool = create_test_pool(create_provider_with_tip());
        let sender = Address::random();
        // The sender's protocol nonce lane mixes transaction types and has a gap at 4.
        let [aa0, aa1, aa3, aa5] =
            [0, 1, 3, 5].map(|nonce| TxBuilder::aa(sender).nonce(nonce).build());
        let eip1559 = TxBuilder::aa(sender).nonce(2).build_eip1559();
        let by_nonce = [
            Some(*aa0.hash()),
            Some(*aa1.hash()),
            Some(*eip1559.hash()),
            Some(*aa3.hash()),
            None,
            Some(*aa5.hash()),
        ];
        for tx in [aa0, aa1, aa3, aa5, eip1559] {
            let validated = TransactionValidationOutcome::Valid {
                balance: U256::MAX,
                state_nonce: 0,
                bytecode_hash: None,
                transaction: ValidTransaction::new(tx, None),
                propagate: true,
                authorities: None,
            };
            pool.add_validated_transaction(TransactionOrigin::External, validated)
                .unwrap();
        }

        for (nonce, hash) in (0..).zip(by_nonce) {
            assert_eq!(
                pool.get_transaction_by_sender_and_nonce(sender, nonce)
                    .map(|tx| *tx.hash()),
                hash,
                "nonce {nonce}"
            );
        }
        // The Reth pool is left without transactions.
        assert_eq!(pool.reth_pool.pool_size().total, 0);
        assert_eq!(pool.pool_size().total, 5);
        assert_eq!(
            pool.get_highest_transaction_by_sender(sender)
                .map(|tx| tx.nonce()),
            Some(5)
        );
        for (on_chain_nonce, highest) in [(0, Some(3)), (2, Some(3)), (4, None), (5, Some(5))] {
            assert_eq!(
                pool.get_highest_consecutive_transaction_by_sender(sender, on_chain_nonce)
                    .map(|tx| tx.nonce()),
                highest,
                "on-chain nonce {on_chain_nonce}"
            );
        }

        // A caller whose state is behind a block the pool applied gets the lane's executable
        // transactions.
        let info = AccountInfo {
            nonce: 2,
            ..Default::default()
        };
        let account =
            BundleAccount::new(None, Some(info), Default::default(), AccountStatus::Changed);
        pool.notify_aa_pool_on_state_updates(&AddressMap::from_iter([(sender, account)]));
        assert_eq!(
            pool.get_highest_consecutive_transaction_by_sender(sender, 1)
                .map(|tx| tx.nonce()),
            Some(3)
        );
    }

    #[test]
    fn pending_transactions_by_address_and_nonce_key() {
        let pool = create_test_pool(create_provider_with_tip());
        let sender = Address::random();
        let nonce_key = U256::from(7);
        let txs = [
            TxBuilder::aa(sender).nonce_key(nonce_key).build(),
            TxBuilder::aa(sender).nonce_key(nonce_key).nonce(1).build(),
            TxBuilder::aa(sender).nonce_key(nonce_key).nonce(3).build(),
            TxBuilder::aa(sender).nonce_key(U256::from(8)).build(),
            TxBuilder::aa(Address::random())
                .nonce_key(nonce_key)
                .build(),
            TxBuilder::aa(sender).nonce_key(U256::MAX).build(),
        ];
        let expected: Vec<_> = txs[..2].iter().map(|tx| *tx.hash()).collect();
        for tx in txs {
            pool.aa_2d_pool
                .write()
                .add_transaction(
                    Arc::new(wrap_valid_tx(tx, TransactionOrigin::Local)),
                    0,
                    TempoHardfork::T1,
                )
                .unwrap();
        }

        assert_eq!(
            tx_hashes(&pool.get_pending_transactions_by_address_and_nonce_key(sender, nonce_key)),
            expected
        );
        for (address, key) in [
            (Address::ZERO, nonce_key),
            (sender, U256::from(9)),
            (sender, U256::MAX),
        ] {
            assert!(
                pool.get_pending_transactions_by_address_and_nonce_key(address, key)
                    .is_empty()
            );
        }
    }

    #[test]
    fn state_updates_move_protocol_nonce_lanes() {
        let pool = create_test_pool(create_provider_with_tip());
        let sender = Address::random();
        // Nonces 0 and 1 are below the account's new nonce, and nonce 3 waits behind a gap that
        // the block closes.
        let [below0, below1, promoted] = [
            TxBuilder::aa(sender).build_eip1559(),
            TxBuilder::aa(sender).nonce(1).build(),
            TxBuilder::aa(sender).nonce(3).build(),
        ]
        .map(|tx| {
            let (hash, result) = add_aa_2d(&pool, tx);
            assert!(result.is_ok());
            hash
        });
        let mut events = pool.transaction_event_listener(promoted).unwrap();
        let mut pending = pool.pending_transactions_listener();

        let info = AccountInfo {
            nonce: 3,
            ..Default::default()
        };
        let account =
            BundleAccount::new(None, Some(info), Default::default(), AccountStatus::Changed);
        let removed =
            pool.notify_aa_pool_on_state_updates(&AddressMap::from_iter([(sender, account)]));

        assert_eq!(tx_hashes(&removed), [below0, below1]);
        assert_eq!(tx_hashes(&pool.pending_transactions()), [promoted]);
        assert_eq!(pending.try_recv(), Ok(promoted));
        assert_eq!(
            events.next().now_or_never().flatten(),
            Some(TransactionEvent::Pending)
        );

        // Reth's account reload after a drift leaves the lanes to the maintenance task.
        pool.update_accounts(vec![ChangedAccount {
            address: sender,
            nonce: 4,
            balance: U256::ZERO,
        }]);
        assert_eq!(tx_hashes(&pool.pending_transactions()), [promoted]);
        assert_eq!(events.next().now_or_never(), None);
    }

    #[test]
    fn canonical_state_change_refreshes_aa_2d_base_fee() {
        let pool = create_test_pool(create_provider_with_tip());
        let initial_base_fee = pool.aa_2d_pool.read().base_fee();

        let new_tip = SealedBlock::seal_slow(Block {
            header: TempoHeader {
                inner: Header {
                    gas_limit: TEMPO_T1_TX_GAS_LIMIT_CAP,
                    base_fee_per_gas: Some(initial_base_fee),
                    excess_blob_gas: Some(0),
                    ..Default::default()
                },
                ..Default::default()
            },
            body: Default::default(),
        });
        let pending_block_base_fee = initial_base_fee + 1_000;

        pool.on_canonical_state_change(CanonicalStateUpdate {
            new_tip: &new_tip,
            pending_block_base_fee,
            pending_block_blob_fee: None,
            changed_accounts: Vec::new(),
            mined_transactions: Vec::new(),
            update_kind: PoolUpdateKind::Commit,
        });

        assert_eq!(pool.aa_2d_pool.read().base_fee(), pending_block_base_fee);
        assert_eq!(
            pool.reth_pool.block_info().pending_basefee,
            pending_block_base_fee
        );
    }

    #[test]
    fn pool_size_includes_aa_2d_transaction_counts_and_bytes() {
        let pool = create_test_pool(create_provider_with_tip());
        let tx = crate::test_utils::TxBuilder::aa(Address::random())
            .nonce_key(U256::ONE)
            .build();
        let tx_size = reth_primitives_traits::InMemorySize::size(&tx);

        add_validated(&pool, tx);

        let size = pool.pool_size();
        assert_eq!(size.pending, 1);
        assert_eq!(size.pending_size, tx_size);
        assert_eq!(size.queued, 0);
        assert_eq!(size.queued_size, 0);
        assert_eq!(size.total, 1);
    }

    #[test]
    fn by_sender_accessors_include_aa_2d_queued_transactions() {
        let pool = create_test_pool(create_provider_with_tip());
        let sender = Address::random();
        let other = Address::random();

        // Protocol lane (nonce_key = 0): nonce 0 is pending, nonce 2 is gapped and queued.
        let protocol_pending = crate::test_utils::TxBuilder::aa(sender).nonce(0).build();
        let protocol_queued = crate::test_utils::TxBuilder::aa(sender).nonce(2).build();
        // 2D lane (nonce_key = 1): same shape, lives only in the AA 2D pool.
        let aa_2d_pending = crate::test_utils::TxBuilder::aa(sender)
            .nonce_key(U256::ONE)
            .nonce(0)
            .build();
        let aa_2d_queued = crate::test_utils::TxBuilder::aa(sender)
            .nonce_key(U256::ONE)
            .nonce(2)
            .build();
        // Another sender's queued 2D transaction must not leak into `sender`'s results.
        let other_aa_2d_queued = crate::test_utils::TxBuilder::aa(other)
            .nonce_key(U256::ONE)
            .nonce(2)
            .build();

        let protocol_pending_hash = *protocol_pending.hash();
        let protocol_queued_hash = *protocol_queued.hash();
        let aa_2d_pending_hash = *aa_2d_pending.hash();
        let aa_2d_queued_hash = *aa_2d_queued.hash();
        let other_aa_2d_queued_hash = *other_aa_2d_queued.hash();

        for pooled in [
            protocol_pending,
            protocol_queued,
            aa_2d_pending,
            aa_2d_queued,
            other_aa_2d_queued,
        ] {
            let validated = TransactionValidationOutcome::Valid {
                balance: *pooled.cost(),
                state_nonce: 0,
                bytecode_hash: None,
                transaction: ValidTransaction::new(pooled, None),
                propagate: true,
                authorities: None,
            };
            pool.add_validated_transaction(TransactionOrigin::External, validated)
                .expect("transaction should be admitted");
        }

        assert_eq!(pool.pending_and_queued_txn_count(), (2, 3));

        let mut queued = tx_hashes(&pool.get_queued_transactions_by_sender(sender));
        queued.sort();
        let mut expected_queued = vec![protocol_queued_hash, aa_2d_queued_hash];
        expected_queued.sort();
        assert_eq!(queued, expected_queued);

        let mut pending = tx_hashes(&pool.get_pending_transactions_by_sender(sender));
        pending.sort();
        let mut expected_pending = vec![protocol_pending_hash, aa_2d_pending_hash];
        expected_pending.sort();
        assert_eq!(pending, expected_pending);

        assert_eq!(
            tx_hashes(&pool.get_queued_transactions_by_sender(other)),
            vec![other_aa_2d_queued_hash]
        );
        assert!(pool.get_pending_transactions_by_sender(other).is_empty());
    }

    fn sponsored_keychain_transaction(
        sender: Address,
        fee_token: Address,
    ) -> (TempoPooledTransaction, Address) {
        let access_key_signer = PrivateKeySigner::random();
        let key_id = access_key_signer.address();
        let envelope = crate::test_utils::TxBuilder::aa(sender)
            .fee_token(fee_token)
            .build_keychain(sender, &access_key_signer)
            .inner()
            .clone()
            .into_inner();
        let TempoTxEnvelope::AA(mut signed) = envelope else {
            panic!("expected AA transaction");
        };

        let sponsor = PrivateKeySigner::random();
        signed.tx_mut().fee_payer_signature = Some(Signature::new(U256::ZERO, U256::ZERO, false));
        let fee_payer_hash = signed.tx().fee_payer_signature_hash(sender);
        signed.tx_mut().fee_payer_signature = Some(
            sponsor
                .sign_hash_sync(&fee_payer_hash)
                .expect("fee payer signing should succeed"),
        );

        (
            TempoPooledTransaction::new(Recovered::new_unchecked(
                TempoTxEnvelope::AA(signed),
                sender,
            )),
            key_id,
        )
    }

    /// A pool whose state admits the returned protocol transaction.
    fn pool_with_valid_transaction() -> (
        MockEthProvider<TempoPrimitives, TempoChainSpec>,
        TempoTransactionPool<MockEthProvider<TempoPrimitives, TempoChainSpec>>,
        TempoPooledTransaction,
    ) {
        let pooled = TxBuilder::eip1559(Address::random()).build_eip1559();
        let sender = pooled.sender();
        let provider = create_provider_with_tip();
        provider.add_account(sender, ExtendedAccount::new(pooled.nonce(), U256::ZERO));
        set_fee_token_balance(&provider, PATH_USD_ADDRESS, sender, U256::from(u64::MAX));
        (provider.clone(), create_test_pool(provider), pooled)
    }

    /// Polls `admission` until it waits on a validation, then lets the validation task finish
    /// that validation against the current state.
    async fn run_validation(admission: &mut (impl Future + Unpin)) {
        assert!(futures::poll!(&mut *admission).is_pending());
        tokio::task::yield_now().await;
    }

    /// Moves the sender's nonce past `pooled`, so validation rejects it from now on.
    fn mine_sender_nonce(
        provider: &MockEthProvider<TempoPrimitives, TempoChainSpec>,
        pooled: &TempoPooledTransaction,
    ) {
        provider.add_account(
            pooled.sender(),
            ExtendedAccount::new(pooled.nonce() + 1, U256::ZERO),
        );
    }

    /// Asserts that `admission`, whose first validation passed before
    /// [`mine_sender_nonce`], validates `pooled` again and never inserts it.
    async fn assert_validated_again(
        pool: &TempoTransactionPool<MockEthProvider<TempoPrimitives, TempoChainSpec>>,
        pooled: &TempoPooledTransaction,
        admission: impl Future<Output = PoolResult<AddedTransactionOutcome>>,
    ) {
        let mut pending = pool.pending_transactions_listener();
        let err = admission
            .await
            .expect_err("the second validation rejects the transaction");
        assert!(pending.try_recv().is_err());
        assert!(matches!(
            err.kind,
            PoolErrorKind::InvalidTransaction(InvalidPoolTransactionError::Consensus(
                InvalidTransactionError::NonceNotConsistent { tx: 0, state: 1 }
            ))
        ));
        assert!(pool.get(pooled.hash()).is_none());
    }

    #[tokio::test]
    async fn admission_validates_again_after_canonical_state_change_during_validation() {
        let (provider, pool, pooled) = pool_with_valid_transaction();
        let admission = pool.add_transaction(TransactionOrigin::External, pooled.clone());
        tokio::pin!(admission);
        run_validation(&mut admission).await;
        mine_sender_nonce(&provider, &pooled);
        let new_tip = SealedBlock::seal_slow(Block {
            header: TempoHeader {
                inner: Header {
                    gas_limit: TEMPO_T1_TX_GAS_LIMIT_CAP,
                    ..Default::default()
                },
                ..Default::default()
            },
            body: Default::default(),
        });
        pool.on_canonical_state_change(CanonicalStateUpdate {
            new_tip: &new_tip,
            pending_block_base_fee: pool.block_info().pending_basefee,
            pending_block_blob_fee: None,
            changed_accounts: Vec::new(),
            mined_transactions: Vec::new(),
            update_kind: PoolUpdateKind::Commit,
        });

        assert_validated_again(&pool, &pooled, admission).await;
    }

    #[tokio::test]
    async fn admission_validates_again_after_authority_revalidation_during_validation() {
        let (provider, pool, pooled) = pool_with_valid_transaction();
        let admission = pool.add_transaction(TransactionOrigin::External, pooled.clone());
        tokio::pin!(admission);
        run_validation(&mut admission).await;
        mine_sender_nonce(&provider, &pooled);
        assert!(pool.revalidate_authorities(None).await);

        assert_validated_again(&pool, &pooled, admission).await;
    }

    #[tokio::test]
    async fn admission_inserts_after_epoch_advances_before_validation_starts() {
        let (_, pool, pooled) = pool_with_valid_transaction();
        let admission = pool.add_transaction(TransactionOrigin::External, pooled.clone());
        tokio::pin!(admission);
        // The transaction waits for the validation task, which has not run yet.
        assert!(futures::poll!(&mut admission).is_pending());
        pool.advance_admission_epoch();
        tokio::task::yield_now().await;

        let std::task::Poll::Ready(added) = futures::poll!(&mut admission) else {
            panic!("admission waits on another validation");
        };
        assert_eq!(
            added.expect("the only validation stands").hash,
            *pooled.hash()
        );
        assert!(pool.get(pooled.hash()).is_some());
    }

    #[tokio::test]
    async fn admission_rejects_after_epoch_advances_during_every_attempt() {
        let (_, pool, pooled) = pool_with_valid_transaction();
        let admission = pool.add_transaction(TransactionOrigin::External, pooled.clone());
        tokio::pin!(admission);
        for _ in 0..ADMISSION_ATTEMPTS {
            run_validation(&mut admission).await;
            pool.advance_admission_epoch();
        }

        let mut pending = pool.pending_transactions_listener();
        let err = admission
            .await
            .expect_err("no validation held for a whole epoch");
        assert!(pending.try_recv().is_err());
        let PoolErrorKind::Other(err) = err.kind else {
            panic!("unexpected error {err:?}");
        };
        assert!(matches!(
            err.downcast_ref(),
            Some(TempoPoolTransactionError::StateChangedDuringValidation)
        ));
        assert!(pool.get(pooled.hash()).is_none());
    }

    #[tokio::test]
    async fn admission_validates_batch_again_one_transaction_at_a_time() {
        let sender = Address::random();
        let provider = create_provider_with_tip();
        provider.add_account(sender, ExtendedAccount::new(0, U256::ZERO));
        set_fee_token_balance(&provider, PATH_USD_ADDRESS, sender, U256::from(u64::MAX));
        let pool = create_test_pool(provider.clone());
        let mined = TxBuilder::aa(sender).build();
        let unfunded = TxBuilder::aa(Address::random()).build();
        let kept = TxBuilder::aa(sender).nonce(1).build();

        let admission = pool.add_transactions(
            TransactionOrigin::External,
            vec![mined.clone(), unfunded, kept.clone()],
        );
        tokio::pin!(admission);
        run_validation(&mut admission).await;
        mine_sender_nonce(&provider, &mined);
        pool.advance_admission_epoch();
        run_validation(&mut admission).await;

        let std::task::Poll::Ready(results) = futures::poll!(&mut admission) else {
            panic!("admission waits on a third validation");
        };
        let [mined_result, unfunded_result, kept_result] =
            <[_; 3]>::try_from(results).expect("one result per transaction");
        assert!(matches!(
            mined_result
                .expect_err("the second validation rejects it")
                .kind,
            PoolErrorKind::InvalidTransaction(InvalidPoolTransactionError::Consensus(
                InvalidTransactionError::NonceNotConsistent { tx: 0, state: 1 }
            ))
        ));
        assert!(matches!(
            unfunded_result
                .expect_err("the first validation rejects it")
                .kind,
            PoolErrorKind::InvalidTransaction(InvalidPoolTransactionError::Consensus(
                InvalidTransactionError::InsufficientFunds(_)
            ))
        ));
        assert_eq!(
            kept_result.expect("the second validation stands").hash,
            *kept.hash()
        );
        assert!(pool.get(mined.hash()).is_none());
        assert!(pool.get(kept.hash()).is_some());
    }

    #[test]
    fn validation_opens_state_again_after_epoch_advances_within_batch() {
        let (provider, pool, pooled) = pool_with_valid_transaction();
        let mut outcomes = Vec::new();
        pool.reth_pool.validator().validator().validate_each(
            (0..3).map(|position| {
                if position == 1 {
                    mine_sender_nonce(&provider, &pooled);
                    pool.advance_admission_epoch();
                }
                ((), TransactionOrigin::External, pooled.clone())
            }),
            |(), epoch, outcome| outcomes.push((epoch, outcome)),
        );

        // The first two validated against the state opened before the advance and the third
        // against the state opened after it.
        let [first, second, third] =
            <[_; 3]>::try_from(outcomes).expect("one outcome per transaction");
        for (epoch, outcome) in [first, second] {
            assert_eq!(epoch, 0);
            assert!(outcome.is_valid(), "unexpected outcome {outcome:?}");
        }
        let (1, TransactionValidationOutcome::Invalid(_, err)) = third else {
            panic!("unexpected outcome {third:?}");
        };
        assert!(matches!(
            err,
            InvalidPoolTransactionError::Consensus(InvalidTransactionError::NonceNotConsistent {
                tx: 0,
                state: 1
            })
        ));
    }

    #[tokio::test]
    async fn revalidate_authorities_revalidates_only_listed_authorities() {
        let (sender, other) = (Address::random(), Address::random());
        let pooled = crate::test_utils::TxBuilder::aa(sender).build();
        let other_pooled = crate::test_utils::TxBuilder::aa(other).build();
        let provider = create_provider_with_tip();
        let pool = create_test_pool(provider.clone());
        add_validated(&pool, pooled.clone());
        add_validated(&pool, other_pooled.clone());
        // Both senders' nonces move past their transactions, so revalidation rejects them.
        provider.add_account(
            sender,
            ExtendedAccount::new(pooled.nonce() + 1, *pooled.cost()),
        );
        provider.add_account(
            other,
            ExtendedAccount::new(other_pooled.nonce() + 1, *other_pooled.cost()),
        );

        assert!(
            pool.revalidate_authorities(Some(&AddressSet::from_iter([Address::random()])))
                .await
        );
        assert!(pool.get(pooled.hash()).is_some());
        assert!(
            pool.revalidate_authorities(Some(&AddressSet::from_iter([sender])))
                .await
        );
        assert!(pool.get(pooled.hash()).is_none());
        assert!(pool.get(other_pooled.hash()).is_some());
        assert!(pool.revalidate_authorities(None).await);
        assert!(pool.get(other_pooled.hash()).is_none());
    }

    #[tokio::test]
    async fn revalidate_authorities_keeps_transactions_whose_validation_fails() {
        let sender = Address::random();
        let pooled = crate::test_utils::TxBuilder::aa(sender).build();
        let provider = create_provider_with_tip();
        let pool = create_test_pool(provider.clone());
        add_validated(&pool, pooled.clone());
        // A completed validation would reject the transaction, but without a best block the
        // validator cannot open the latest state.
        provider.add_account(
            sender,
            ExtendedAccount::new(pooled.nonce() + 1, *pooled.cost()),
        );
        provider.headers.lock().clear();

        assert!(!pool.revalidate_authorities(None).await);
        assert!(pool.get(pooled.hash()).is_some());
    }

    #[tokio::test]
    async fn revalidate_authorities_leaves_valid_transactions_in_place() {
        let pooled = crate::test_utils::TxBuilder::eip1559(Address::random()).build_eip1559();
        let sender = pooled.sender();
        let provider = create_provider_with_tip();
        provider.add_account(sender, ExtendedAccount::new(pooled.nonce(), U256::ZERO));
        set_fee_token_balance(&provider, PATH_USD_ADDRESS, sender, U256::from(u64::MAX));
        let pool = create_test_pool(provider);
        add_validated(&pool, pooled.clone());
        let before = pool.get(pooled.hash()).expect("transaction is pooled");

        assert!(pool.revalidate_authorities(None).await);
        let after = pool
            .get(pooled.hash())
            .expect("valid transaction stays pooled");
        assert!(Arc::ptr_eq(&before, &after));
    }

    #[tokio::test]
    async fn implicit_fee_transaction_eviction_on_user_token_changes() {
        let sender = Address::random();
        let fee_payer_signer = loop {
            let signer = PrivateKeySigner::random();
            if signer.address() != sender {
                break signer;
            }
        };
        let fee_payer = fee_payer_signer.address();
        let sender_paid = crate::test_utils::TxBuilder::aa(sender).build();
        let TempoTxEnvelope::AA(mut signed) = sender_paid.inner().clone().into_inner() else {
            panic!("expected AA transaction");
        };
        let fee_payer_hash = signed.tx().fee_payer_signature_hash(sender);
        signed.tx_mut().fee_payer_signature = Some(
            fee_payer_signer
                .sign_hash_sync(&fee_payer_hash)
                .expect("fee payer signing should succeed"),
        );
        let sponsored = TempoPooledTransaction::new(Recovered::new_unchecked(
            TempoTxEnvelope::AA(signed),
            sender,
        ));

        for (case, pooled, changed, evicts) in [
            ("sponsored, fee payer changes", &sponsored, fee_payer, true),
            ("sponsored, sender changes", &sponsored, sender, false),
            ("sender-paid, sender changes", &sender_paid, sender, true),
        ] {
            assert_eq!(pooled.inner().fee_token(), None, "{case}");

            let provider = create_provider_with_tip();
            provider.add_account(sender, ExtendedAccount::new(pooled.nonce(), *pooled.cost()));
            let pool = create_test_pool(provider);
            add_validated(&pool, pooled.clone());

            let mut updates = crate::maintain::TempoPoolUpdates::new();
            updates.user_token_changes.insert(changed);

            let evicted = pool.evict_invalidated_transactions(&updates);
            let expected = if evicts { vec![*pooled.hash()] } else { vec![] };
            assert_eq!(tx_hashes(&evicted), expected, "{case}");
            assert_eq!(pool.get(pooled.hash()).is_some(), !evicts, "{case}");
        }
    }

    #[tokio::test]
    async fn keeps_sponsored_keychain_transaction_on_spending_limit_invalidations() {
        let sender = Address::random();
        let fee_token = PATH_USD_ADDRESS;
        let (pooled, key_id) = sponsored_keychain_transaction(sender, fee_token);

        let provider = create_provider_with_tip();
        provider.add_account(sender, ExtendedAccount::new(pooled.nonce(), *pooled.cost()));
        set_keychain_spending_limit(
            &provider,
            sender,
            key_id,
            fee_token,
            pooled.fee_token_cost() - U256::ONE,
        );
        let pool = create_test_pool(provider);
        add_validated(&pool, pooled.clone());

        let mut limit_change = crate::maintain::TempoPoolUpdates::new();
        limit_change
            .spending_limit_changes
            .insert(sender, key_id, Some(fee_token));

        assert!(
            pool.evict_invalidated_transactions(&limit_change)
                .is_empty()
        );
        assert!(pool.get(pooled.hash()).is_some());

        let mut limit_spend = crate::maintain::TempoPoolUpdates::new();
        limit_spend
            .spending_limit_spends
            .insert(sender, key_id, Some(fee_token));

        assert!(pool.evict_invalidated_transactions(&limit_spend).is_empty());
        assert!(pool.get(pooled.hash()).is_some());
    }

    #[tokio::test]
    async fn evicts_sponsored_transactions_when_fee_payer_becomes_insolvent() {
        let fee_payer_signer = PrivateKeySigner::random();
        let fee_payer = fee_payer_signer.address();
        let sender = Address::random();

        let envelope = crate::test_utils::TxBuilder::aa(sender)
            .fee_token(PATH_USD_ADDRESS)
            .build()
            .inner()
            .clone()
            .into_inner();
        let TempoTxEnvelope::AA(mut signed) = envelope else {
            panic!("expected AA transaction");
        };
        let fee_payer_hash = signed.tx().fee_payer_signature_hash(sender);
        signed.tx_mut().fee_payer_signature = Some(
            fee_payer_signer
                .sign_hash_sync(&fee_payer_hash)
                .expect("fee payer signing should succeed"),
        );
        let pooled = TempoPooledTransaction::new(Recovered::new_unchecked(
            TempoTxEnvelope::AA(signed),
            sender,
        ));

        let provider = create_provider_with_tip();
        provider.add_account(sender, ExtendedAccount::new(pooled.nonce(), *pooled.cost()));

        let initial_balance = pooled.fee_token_cost() + U256::ONE;
        set_fee_token_balance(&provider, PATH_USD_ADDRESS, fee_payer, initial_balance);

        let pool = create_test_pool(provider.clone());

        pooled.set_resolved_fee_token(ResolvedFeeToken::Selected(PATH_USD_ADDRESS));
        let validated = TransactionValidationOutcome::Valid {
            balance: *pooled.cost(),
            state_nonce: pooled.nonce(),
            bytecode_hash: None,
            transaction: ValidTransaction::new(pooled.clone(), None),
            propagate: true,
            authorities: None,
        };
        let add_result = pool.add_validated_transaction(TransactionOrigin::External, validated);
        assert!(
            add_result.is_ok(),
            "transaction should be admitted before sponsor drains balance: {add_result:?}"
        );

        set_fee_token_balance(
            &provider,
            PATH_USD_ADDRESS,
            fee_payer,
            pooled.fee_token_cost() - U256::ONE,
        );

        let mut updates = crate::maintain::TempoPoolUpdates::new();
        updates
            .fee_balance_changes
            .entry(PATH_USD_ADDRESS)
            .or_default()
            .insert(fee_payer);

        let evicted = pool.evict_invalidated_transactions(&updates);
        assert_eq!(tx_hashes(&evicted), vec![*pooled.hash()]);
        assert!(pool.get(pooled.hash()).is_none());
    }

    #[tokio::test]
    async fn policy_eviction_uses_resolved_fee_token() {
        let sender = Address::random();
        let resolved_fee_token = address!("20C0000000000000000000000000000000000002");
        let pooled = crate::test_utils::TxBuilder::aa(sender).build();

        assert_eq!(pooled.inner().fee_token(), None);
        pooled.set_resolved_fee_token(ResolvedFeeToken::Selected(resolved_fee_token));

        let policy_id = 7;
        let mut blacklist = crate::maintain::TempoPoolUpdates::new();
        blacklist
            .blacklist_additions
            .entry(sender)
            .or_default()
            .insert(policy_id);
        let mut whitelist = crate::maintain::TempoPoolUpdates::new();
        whitelist
            .whitelist_removals
            .entry(sender)
            .or_default()
            .insert(policy_id);

        for (case, updates) in [
            ("blacklist addition", blacklist),
            ("whitelist removal", whitelist),
        ] {
            let provider = create_provider_with_tip();
            provider.add_account(sender, ExtendedAccount::new(pooled.nonce(), *pooled.cost()));
            set_transfer_policy(&provider, resolved_fee_token, policy_id);

            let pool = create_test_pool(provider);
            add_validated(&pool, pooled.clone());

            let evicted = pool.evict_invalidated_transactions(&updates);
            assert_eq!(tx_hashes(&evicted), vec![*pooled.hash()], "{case}");
            assert!(pool.get(pooled.hash()).is_none(), "{case}");
        }
    }

    #[tokio::test]
    async fn validator_token_change_uses_resolved_fee_token_for_liquidity_recheck() {
        let sender = Address::random();
        let validator_address = Address::random();
        let resolved_fee_token = address!("20C0000000000000000000000000000000000002");
        let pooled = crate::test_utils::TxBuilder::aa(sender).build();

        assert_eq!(pooled.inner().fee_token(), None);
        pooled.set_resolved_fee_token(ResolvedFeeToken::Selected(resolved_fee_token));

        let provider = MockEthProvider::<TempoPrimitives>::new()
            .with_chain_spec(std::sync::Arc::unwrap_or_clone(MODERATO.clone()));
        provider.add_account(sender, ExtendedAccount::new(pooled.nonce(), *pooled.cost()));
        provider.add_block(
            B256::random(),
            Block {
                header: TempoHeader {
                    inner: Header {
                        gas_limit: TEMPO_T1_TX_GAS_LIMIT_CAP,
                        ..Default::default()
                    },
                    ..Default::default()
                },
                ..Default::default()
            },
        );

        let inner = EthTransactionValidatorBuilder::new(provider, TempoEvmConfig::mainnet())
            .disable_balance_check()
            .build(InMemoryBlobStore::default());
        let amm_cache = AmmLiquidityCache::with_unique_validators(vec![validator_address]);
        let validator = TempoTransactionValidator::new(
            inner,
            crate::validator::DEFAULT_AA_VALID_AFTER_MAX_SECS,
            crate::validator::DEFAULT_MAX_TEMPO_AUTHORIZATIONS,
            amm_cache,
        );

        let (executor, _task) = TransactionValidationTaskExecutor::new(validator);
        let reth_pool = Pool::new(
            executor,
            TempoTipOrdering::default(),
            InMemoryBlobStore::default(),
            PoolConfig::default(),
        );
        let pool = TempoTransactionPool::new(reth_pool, AA2dPool::new(Default::default()));

        let validated = TransactionValidationOutcome::Valid {
            balance: *pooled.cost(),
            state_nonce: pooled.nonce(),
            bytecode_hash: None,
            transaction: ValidTransaction::new(pooled.clone(), None),
            propagate: true,
            authorities: None,
        };
        pool.add_validated_transaction(TransactionOrigin::External, validated)
            .expect("transaction should be admitted before validator token change");

        let mut updates = crate::maintain::TempoPoolUpdates::new();
        updates
            .validator_token_changes
            .insert(validator_address, resolved_fee_token);

        let evicted = pool.evict_invalidated_transactions(&updates);
        assert!(evicted.is_empty());
        assert!(pool.get(pooled.hash()).is_some());
    }

    #[tokio::test]
    async fn transfer_policy_update_preserves_admitted_zero_fee_transaction() {
        let provider = create_provider_with_tip();
        let tx = TxBuilder::eip1559(Address::random())
            .max_fee(0)
            .max_priority_fee(0)
            .build_eip1559();
        provider.add_account(tx.sender(), ExtendedAccount::new(tx.nonce(), U256::ZERO));
        set_transfer_policy(&provider, PATH_USD_ADDRESS, REJECT_ALL_POLICY_ID);

        // Full admission skips fee collection, including the rejecting transfer policy.
        let validator = create_test_validator(provider)
            .with_minimum_fee_cap(0)
            .with_disable_fee_amm_check(true);
        let outcome = validator
            .validate_transaction(TransactionOrigin::External, tx.clone())
            .await;
        assert!(outcome.is_valid(), "zero-fee admission failed: {outcome:?}");
        let (executor, _task) = TransactionValidationTaskExecutor::new(validator);
        let protocol_pool = Pool::new(
            executor,
            TempoTipOrdering::default(),
            InMemoryBlobStore::default(),
            PoolConfig::default().with_disabled_protocol_base_fee(),
        );
        let pool = TempoTransactionPool::new(protocol_pool, AA2dPool::new(Default::default()));
        pool.add_validated_transaction(TransactionOrigin::External, outcome)
            .unwrap();
        assert!(pool.get(tx.hash()).is_some());

        let mut updates = crate::maintain::TempoPoolUpdates::new();
        updates.transfer_policy_updates.insert(PATH_USD_ADDRESS);
        assert!(pool.evict_invalidated_transactions(&updates).is_empty());
        assert!(pool.get(tx.hash()).is_some());
    }

    #[tokio::test]
    async fn transfer_policy_update_evicts_only_unauthorized_fee_payers() {
        let rejecting_token = address!("20C0000000000000000000000000000000000002");
        let allowing_token = address!("20C0000000000000000000000000000000000003");
        let provider = create_provider_with_tip();
        set_transfer_policy(&provider, rejecting_token, REJECT_ALL_POLICY_ID);
        set_transfer_policy(&provider, allowing_token, ALLOW_ALL_POLICY_ID);
        let pool = create_test_pool(provider);

        let rejected = TxBuilder::aa(Address::random()).build();
        rejected.set_resolved_fee_token(ResolvedFeeToken::Selected(rejecting_token));
        let allowed = TxBuilder::aa(Address::random()).build();
        allowed.set_resolved_fee_token(ResolvedFeeToken::Selected(allowing_token));
        add_validated(&pool, rejected.clone());
        add_validated(&pool, allowed.clone());

        let mut updates = crate::maintain::TempoPoolUpdates::new();
        updates.transfer_policy_updates.insert(rejecting_token);
        updates.transfer_policy_updates.insert(allowing_token);

        let evicted = pool.evict_invalidated_transactions(&updates);
        assert_eq!(tx_hashes(&evicted), vec![*rejected.hash()]);
        assert!(pool.get(allowed.hash()).is_some());
    }

    #[tokio::test]
    async fn quote_token_update_rechecks_liquidity_for_its_token_only() {
        let updated_token = address!("20C0000000000000000000000000000000000002");
        let other_token = address!("20C0000000000000000000000000000000000003");
        let pool = create_test_pool(create_provider_with_tip());

        // Neither token has an AMM pool, so both would fail a liquidity check.
        let affected = TxBuilder::aa(Address::random()).build();
        affected.set_resolved_fee_token(ResolvedFeeToken::Selected(updated_token));
        let unaffected = TxBuilder::aa(Address::random()).build();
        unaffected.set_resolved_fee_token(ResolvedFeeToken::Selected(other_token));
        add_validated(&pool, affected.clone());
        add_validated(&pool, unaffected.clone());

        let mut updates = crate::maintain::TempoPoolUpdates::new();
        updates.quote_token_updates.insert(updated_token);

        let evicted = pool.evict_invalidated_transactions(&updates);
        assert_eq!(tx_hashes(&evicted), vec![*affected.hash()]);
        assert!(pool.get(unaffected.hash()).is_some());
    }

    #[tokio::test]
    async fn quote_token_update_skips_liquidity_without_fee_amm_check() {
        let fee_token = address!("20C0000000000000000000000000000000000002");
        let pool = create_test_pool_from(
            create_test_validator(create_provider_with_tip()).with_disable_fee_amm_check(true),
        );

        // The token has no AMM pool, which admission ignores on this pool.
        let tx = TxBuilder::aa(Address::random()).build();
        tx.set_resolved_fee_token(ResolvedFeeToken::Selected(fee_token));
        add_validated(&pool, tx.clone());

        let mut updates = crate::maintain::TempoPoolUpdates::new();
        updates.quote_token_updates.insert(fee_token);

        assert!(pool.evict_invalidated_transactions(&updates).is_empty());
        assert!(pool.get(tx.hash()).is_some());
    }

    #[test_case::test_case(TempoHardfork::T7, false; "pre_t8_checks_fee_manager_recipient")]
    #[test_case::test_case(TempoHardfork::T8, true; "t8_exempts_fee_manager_recipient")]
    fn fee_payer_authorization_follows_fee_collection_rules(spec: TempoHardfork, authorized: bool) {
        let fee_token = address!("20C0000000000000000000000000000000000002");
        let fee_payer = Address::random();
        let policy_id = 5;
        let provider = create_provider_with_tip();
        set_transfer_policy(&provider, fee_token, policy_id);
        // The whitelist allows the fee payer but not the fee manager.
        provider
            .setup_storage(spec, || {
                let mut registry = TIP403Registry::new();
                registry.policy_records[policy_id].base.write(PolicyData {
                    policy_type: ITIP403Registry::PolicyType::WHITELIST as u8,
                    admin: Address::random(),
                })?;
                registry.policy_set[policy_id][fee_payer].write(true)
            })
            .unwrap();

        let mut state = provider.latest().unwrap();
        assert_eq!(
            is_fee_payer_authorized(&mut state, fee_token, fee_payer, spec).unwrap(),
            authorized
        );
        assert!(!is_fee_payer_authorized(&mut state, fee_token, Address::random(), spec).unwrap());
    }

    #[tokio::test]
    async fn evicts_transactions_with_invalidated_key_authorization() {
        let sender = Address::random();
        let sign = |signer: &PrivateKeySigner, key_id| {
            let authorization =
                KeyAuthorization::unrestricted(42431, SignatureType::Secp256k1, key_id)
                    .with_account(sender);
            let signature = signer
                .sign_hash_sync(&authorization.signature_hash())
                .expect("key authorization signing should succeed");
            authorization.into_signed(PrimitiveSignature::Secp256k1(signature))
        };
        let with_witness = |witness| {
            KeyAuthorization::unrestricted(42431, SignatureType::Secp256k1, Address::random())
                .with_witness(witness)
                .into_signed(PrimitiveSignature::Secp256k1(Signature::test_signature()))
        };

        let burned_witness = B256::random();
        let mut witness_burn = crate::maintain::TempoPoolUpdates::new();
        witness_burn
            .key_authorization_witness_burns
            .entry(sender)
            .or_default()
            .insert(burned_witness);

        let admin_signer = PrivateKeySigner::random();
        let mut revoked_signer = crate::maintain::TempoPoolUpdates::new();
        revoked_signer
            .revoked_keys
            .insert(sender, alloy_signer::Signer::address(&admin_signer));

        let signer = PrivateKeySigner::random();
        let target_key = Address::random();
        let mut stale_target = crate::maintain::TempoPoolUpdates::new();
        stale_target
            .key_authorization_target_changes
            .insert(sender, target_key);

        for (case, matching, untouched, updates) in [
            (
                "burned witness",
                with_witness(burned_witness),
                with_witness(B256::random()),
                witness_burn,
            ),
            (
                "revoked signer",
                sign(&admin_signer, Address::random()),
                sign(&PrivateKeySigner::random(), Address::random()),
                revoked_signer,
            ),
            (
                "stale target",
                sign(&signer, target_key),
                sign(&signer, Address::random()),
                stale_target,
            ),
        ] {
            let matching = crate::test_utils::TxBuilder::aa(sender)
                .nonce(0)
                .key_authorization(matching)
                .build();
            let untouched = crate::test_utils::TxBuilder::aa(sender)
                .nonce(1)
                .key_authorization(untouched)
                .build();

            let provider = create_provider_with_tip();
            provider.add_account(sender, ExtendedAccount::new(matching.nonce(), U256::MAX));
            let pool = create_test_pool(provider);
            add_validated(&pool, matching.clone());
            add_validated(&pool, untouched.clone());

            let evicted = pool.evict_invalidated_transactions(&updates);
            assert_eq!(tx_hashes(&evicted), vec![*matching.hash()], "{case}");
            assert!(pool.get(matching.hash()).is_none(), "{case}");
            assert!(pool.get(untouched.hash()).is_some(), "{case}");
        }
    }

    /// Eviction must match sub-policy IDs against compound policies.
    /// When a token uses a compound policy, and a sub-policy event fires,
    /// the eviction comparison must detect the match.
    #[test]
    fn compound_policy_sub_policy_matches_eviction_check() {
        let fee_token = address!("20C0000000000000000000000000000000000001");
        let compound_policy_id: u64 = 5;
        let sender_sub_policy: u64 = 3;
        let recipient_sub_policy: u64 = 4;

        let provider = MockEthProvider::default().with_chain_spec(std::sync::Arc::unwrap_or_clone(
            tempo_chainspec::spec::MODERATO.clone(),
        ));

        // Set up TIP20 token with transfer_policy_id = compound_policy_id
        let transfer_policy_id_packed =
            U256::from(compound_policy_id) << (tip20_slots::TRANSFER_POLICY_ID_OFFSET * 8);
        provider.add_account(
            fee_token,
            ExtendedAccount::new(0, U256::ZERO).extend_storage([(
                tip20_slots::TRANSFER_POLICY_ID.into(),
                transfer_policy_id_packed,
            )]),
        );

        // Set up TIP403 registry with compound policy pointing to sub-policies
        provider
            .setup_storage(TempoHardfork::default(), || {
                let mut registry = TIP403Registry::new();
                registry.policy_records[compound_policy_id]
                    .base
                    .write(PolicyData {
                        policy_type: ITIP403Registry::PolicyType::COMPOUND as u8,
                        admin: Address::ZERO,
                    })?;
                registry.policy_records[compound_policy_id]
                    .compound
                    .write(CompoundPolicyData {
                        sender_policy_id: sender_sub_policy,
                        recipient_policy_id: recipient_sub_policy,
                        mint_recipient_policy_id: 0,
                    })
            })
            .unwrap();

        let mut state = provider.latest().unwrap();
        let mut cache: AddressMap<Vec<u64>> = AddressMap::default();

        let ids =
            get_sender_policy_ids(&mut state, fee_token, TempoHardfork::default(), &mut cache)
                .expect("should resolve policy IDs");

        assert!(
            ids.contains(&compound_policy_id),
            "should contain compound policy ID"
        );
        assert!(
            ids.contains(&sender_sub_policy),
            "should contain sender sub-policy"
        );
    }

    /// fee_payer is only checked against sender sub-policy at execution time,
    /// so sender_policy_ids must NOT contain recipient_sub_policy.
    #[test]
    fn compound_policy_sender_ids_exclude_recipient_sub_policy() {
        let fee_token = address!("20C0000000000000000000000000000000000001");
        let compound_policy_id: u64 = 5;
        let sender_sub_policy: u64 = 3;
        let recipient_sub_policy: u64 = 4;

        let provider = MockEthProvider::default().with_chain_spec(std::sync::Arc::unwrap_or_clone(
            tempo_chainspec::spec::MODERATO.clone(),
        ));

        let transfer_policy_id_packed =
            U256::from(compound_policy_id) << (tip20_slots::TRANSFER_POLICY_ID_OFFSET * 8);
        provider.add_account(
            fee_token,
            ExtendedAccount::new(0, U256::ZERO).extend_storage([(
                tip20_slots::TRANSFER_POLICY_ID.into(),
                transfer_policy_id_packed,
            )]),
        );

        provider
            .setup_storage(TempoHardfork::default(), || {
                let mut registry = TIP403Registry::new();
                registry.policy_records[compound_policy_id]
                    .base
                    .write(PolicyData {
                        policy_type: ITIP403Registry::PolicyType::COMPOUND as u8,
                        admin: Address::ZERO,
                    })?;
                registry.policy_records[compound_policy_id]
                    .compound
                    .write(CompoundPolicyData {
                        sender_policy_id: sender_sub_policy,
                        recipient_policy_id: recipient_sub_policy,
                        mint_recipient_policy_id: 0,
                    })
            })
            .unwrap();

        let mut state = provider.latest().unwrap();
        let mut cache: AddressMap<Vec<u64>> = AddressMap::default();

        let ids =
            get_sender_policy_ids(&mut state, fee_token, TempoHardfork::default(), &mut cache)
                .expect("should resolve policy IDs");

        assert!(ids.contains(&compound_policy_id));
        assert!(ids.contains(&sender_sub_policy));
        assert!(
            !ids.contains(&recipient_sub_policy),
            "sender policy IDs should not contain recipient_sub_policy"
        );
    }

    /// mint_recipient_policy_id is never consulted for fee transfers,
    /// so it must be excluded from sender policy IDs.
    #[test]
    fn compound_policy_excludes_mint_recipient() {
        let fee_token = address!("20C0000000000000000000000000000000000001");
        let compound_policy_id: u64 = 5;
        let sender_sub: u64 = 3;
        let recipient_sub: u64 = 4;
        let mint_recipient_sub: u64 = 6;

        let provider = MockEthProvider::default().with_chain_spec(std::sync::Arc::unwrap_or_clone(
            tempo_chainspec::spec::MODERATO.clone(),
        ));

        let transfer_policy_id_packed =
            U256::from(compound_policy_id) << (tip20_slots::TRANSFER_POLICY_ID_OFFSET * 8);
        provider.add_account(
            fee_token,
            ExtendedAccount::new(0, U256::ZERO).extend_storage([(
                tip20_slots::TRANSFER_POLICY_ID.into(),
                transfer_policy_id_packed,
            )]),
        );

        provider
            .setup_storage(TempoHardfork::default(), || {
                let mut registry = TIP403Registry::new();
                registry.policy_records[compound_policy_id]
                    .base
                    .write(PolicyData {
                        policy_type: ITIP403Registry::PolicyType::COMPOUND as u8,
                        admin: Address::ZERO,
                    })?;
                registry.policy_records[compound_policy_id]
                    .compound
                    .write(CompoundPolicyData {
                        sender_policy_id: sender_sub,
                        recipient_policy_id: recipient_sub,
                        mint_recipient_policy_id: mint_recipient_sub,
                    })
            })
            .unwrap();

        let mut state = provider.latest().unwrap();
        let mut cache: AddressMap<Vec<u64>> = AddressMap::default();

        let ids =
            get_sender_policy_ids(&mut state, fee_token, TempoHardfork::default(), &mut cache)
                .expect("should resolve policy IDs");

        assert!(
            !ids.contains(&mint_recipient_sub),
            "mint_recipient must be excluded from sender policy IDs"
        );
    }

    /// Pre-T8, `get_recipient_policy_ids` returns the compound root and recipient sub-policy.
    #[test]
    fn recipient_policy_ids_includes_recipient_sub_policy_pre_t8() {
        let fee_token = address!("20C0000000000000000000000000000000000001");
        let compound_policy_id: u64 = 5;
        let sender_sub: u64 = 3;
        let recipient_sub: u64 = 4;

        let provider = MockEthProvider::default().with_chain_spec(std::sync::Arc::unwrap_or_clone(
            tempo_chainspec::spec::MODERATO.clone(),
        ));

        let transfer_policy_id_packed =
            U256::from(compound_policy_id) << (tip20_slots::TRANSFER_POLICY_ID_OFFSET * 8);
        provider.add_account(
            fee_token,
            ExtendedAccount::new(0, U256::ZERO).extend_storage([(
                tip20_slots::TRANSFER_POLICY_ID.into(),
                transfer_policy_id_packed,
            )]),
        );

        provider
            .setup_storage(TempoHardfork::default(), || {
                let mut registry = TIP403Registry::new();
                registry.policy_records[compound_policy_id]
                    .base
                    .write(PolicyData {
                        policy_type: ITIP403Registry::PolicyType::COMPOUND as u8,
                        admin: Address::ZERO,
                    })?;
                registry.policy_records[compound_policy_id]
                    .compound
                    .write(CompoundPolicyData {
                        sender_policy_id: sender_sub,
                        recipient_policy_id: recipient_sub,
                        mint_recipient_policy_id: 0,
                    })
            })
            .unwrap();

        let mut state = provider.latest().unwrap();
        let ids = get_recipient_policy_ids(&mut state, fee_token, TempoHardfork::T7)
            .expect("should resolve policy IDs");

        assert!(
            ids.contains(&compound_policy_id),
            "should contain compound policy ID"
        );
        assert!(
            ids.contains(&recipient_sub),
            "should contain recipient sub-policy"
        );
        assert!(
            !ids.contains(&sender_sub),
            "recipient policy IDs should not contain sender sub-policy"
        );
    }

    /// For simple (non-compound) policies, pre-T8 `get_recipient_policy_ids` returns just the root.
    #[test]
    fn recipient_policy_ids_simple_policy_pre_t8() {
        let fee_token = address!("20C0000000000000000000000000000000000001");
        let simple_policy_id: u64 = 7;

        let provider = MockEthProvider::default().with_chain_spec(std::sync::Arc::unwrap_or_clone(
            tempo_chainspec::spec::MODERATO.clone(),
        ));

        let transfer_policy_id_packed =
            U256::from(simple_policy_id) << (tip20_slots::TRANSFER_POLICY_ID_OFFSET * 8);
        provider.add_account(
            fee_token,
            ExtendedAccount::new(0, U256::ZERO).extend_storage([(
                tip20_slots::TRANSFER_POLICY_ID.into(),
                transfer_policy_id_packed,
            )]),
        );

        provider
            .setup_storage(TempoHardfork::default(), || {
                let mut registry = TIP403Registry::new();
                registry.policy_records[simple_policy_id]
                    .base
                    .write(PolicyData {
                        policy_type: ITIP403Registry::PolicyType::BLACKLIST as u8,
                        admin: Address::ZERO,
                    })
            })
            .unwrap();

        let mut state = provider.latest().unwrap();
        let ids = get_recipient_policy_ids(&mut state, fee_token, TempoHardfork::T7)
            .expect("should resolve policy IDs");

        assert_eq!(ids, vec![simple_policy_id]);
    }

    #[test]
    fn recipient_policy_ids_exempt_on_t8() {
        let fee_token = address!("20C0000000000000000000000000000000000001");
        let simple_policy_id: u64 = 7;

        let provider = MockEthProvider::default().with_chain_spec(std::sync::Arc::unwrap_or_clone(
            tempo_chainspec::spec::MODERATO.clone(),
        ));

        let transfer_policy_id_packed =
            U256::from(simple_policy_id) << (tip20_slots::TRANSFER_POLICY_ID_OFFSET * 8);
        provider.add_account(
            fee_token,
            ExtendedAccount::new(0, U256::ZERO).extend_storage([(
                tip20_slots::TRANSFER_POLICY_ID.into(),
                transfer_policy_id_packed,
            )]),
        );

        let mut state = provider.latest().unwrap();
        assert!(get_recipient_policy_ids(&mut state, fee_token, TempoHardfork::T8).is_none());
    }

    #[test]
    fn exceeds_spending_limit_returns_true_when_cost_exceeds_remaining() {
        let account = Address::random();
        let key_id = Address::random();
        let fee_token = Address::random();
        let subject = KeychainSubject {
            account,
            key_id,
            fee_token,
        };

        let mut state = provider_with_spending_limit(
            account,
            key_id,
            fee_token,
            alloy_primitives::U256::from(100),
        );

        assert!(exceeds_spending_limit(
            &mut state,
            &subject,
            alloy_primitives::U256::from(200),
            0,
            TempoHardfork::default(),
        ));
    }

    #[test]
    fn exceeds_spending_limit_returns_false_when_cost_within_limit() {
        let account = Address::random();
        let key_id = Address::random();
        let fee_token = Address::random();
        let subject = KeychainSubject {
            account,
            key_id,
            fee_token,
        };

        let mut state = provider_with_spending_limit(
            account,
            key_id,
            fee_token,
            alloy_primitives::U256::from(500),
        );

        assert!(!exceeds_spending_limit(
            &mut state,
            &subject,
            alloy_primitives::U256::from(200),
            0,
            TempoHardfork::default(),
        ));
    }

    #[test]
    fn exceeds_spending_limit_returns_true_when_no_limit_set() {
        let account = Address::random();
        let key_id = Address::random();
        let fee_token = Address::random();
        let subject = KeychainSubject {
            account,
            key_id,
            fee_token,
        };

        // Provider with AuthorizedKey (enforce_limits=true) but no spending limit slot
        let provider = MockEthProvider::default().with_chain_spec(std::sync::Arc::unwrap_or_clone(
            tempo_chainspec::spec::MODERATO.clone(),
        ));
        provider
            .setup_storage(TempoHardfork::default(), || {
                AccountKeychain::new().keys[account][key_id].write(AuthorizedKey {
                    signature_type: StoredSignatureType::Secp256k1,
                    expiry: u64::MAX,
                    enforce_limits: true,
                    is_revoked: false,
                    is_admin: false,
                })
            })
            .unwrap();

        assert!(exceeds_spending_limit(
            &mut provider.latest().unwrap(),
            &subject,
            U256::ONE,
            0,
            TempoHardfork::default(),
        ));
    }

    #[test]
    fn exceeds_spending_limit_returns_false_when_limits_not_enforced() {
        let account = Address::random();
        let key_id = Address::random();
        let fee_token = Address::random();
        let subject = KeychainSubject {
            account,
            key_id,
            fee_token,
        };

        // Provider with AuthorizedKey (enforce_limits=false)
        let provider = MockEthProvider::default().with_chain_spec(std::sync::Arc::unwrap_or_clone(
            tempo_chainspec::spec::MODERATO.clone(),
        ));
        provider
            .setup_storage(TempoHardfork::default(), || {
                AccountKeychain::new().keys[account][key_id].write(AuthorizedKey {
                    signature_type: StoredSignatureType::Secp256k1,
                    expiry: u64::MAX,
                    enforce_limits: false,
                    is_revoked: false,
                    is_admin: false,
                })
            })
            .unwrap();

        assert!(!exceeds_spending_limit(
            &mut provider.latest().unwrap(),
            &subject,
            U256::ONE,
            0,
            TempoHardfork::default(),
        ));
    }

    #[test]
    fn exceeds_spending_limit_uses_period_reset_after_rollover() {
        let account = Address::random();
        let key_id = Address::random();
        let fee_token = Address::random();
        let subject = KeychainSubject {
            account,
            key_id,
            fee_token,
        };

        let mut state = provider_with_spending_limit_state(
            account,
            key_id,
            fee_token,
            SpendingLimitState {
                remaining: alloy_primitives::U256::ZERO,
                max: 100,
                period: 60,
                period_end: 10,
            },
            TempoHardfork::T3,
        );

        assert!(!exceeds_spending_limit(
            &mut state,
            &subject,
            alloy_primitives::U256::from(50),
            10,
            TempoHardfork::T3,
        ));
        assert!(exceeds_spending_limit(
            &mut state,
            &subject,
            alloy_primitives::U256::from(150),
            10,
            TempoHardfork::T3,
        ));
    }

    #[test_case::test_case(U256::ZERO; "protocol")]
    #[test_case::test_case(U256::ONE; "2d")]
    fn aa_removals_report_discarded_to_transaction_listener(nonce_key: U256) {
        type TestPool = TempoTransactionPool<MockEthProvider<TempoPrimitives, TempoChainSpec>>;
        type Removed = Vec<Arc<ValidPoolTransaction<TempoPooledTransaction>>>;
        let removals: [fn(&TestPool, Address, TxHash) -> Removed; 3] = [
            |pool, _, hash| pool.remove_transactions(vec![hash]),
            |pool, _, hash| pool.remove_transactions_and_descendants(vec![hash]),
            |pool, sender, _| pool.remove_transactions_by_sender(sender),
        ];
        let pool = create_test_pool(create_provider_with_tip());
        for remove in removals {
            let sender = Address::random();
            let tx = TxBuilder::aa(sender).nonce_key(nonce_key).build();
            let (hash, result) = add_aa_2d(&pool, tx);
            assert!(result.is_ok());
            let mut events = pool
                .transaction_event_listener(hash)
                .expect("a pooled transaction has a listener");

            assert_eq!(tx_hashes(&remove(&pool, sender, hash)), [hash]);

            assert_eq!(
                events.next().now_or_never().flatten(),
                Some(TransactionEvent::Discarded)
            );
            assert!(pool.transaction_event_listener(hash).is_none());
        }
    }

    #[test]
    fn aa_2d_queued_eviction_rejects_self_and_emits_discarded() {
        let pool = create_test_pool(create_provider_with_tip());
        *pool.aa_2d_pool.write() = AA2dPool::new(AA2dPoolConfig {
            queued_limit: SubPoolLimit {
                max_txs: 1,
                max_size: usize::MAX,
            },
            ..Default::default()
        });
        let mut events = pool.all_transactions_event_listener();
        let add_queued = |priority_fee| {
            let tx = TxBuilder::aa(Address::random())
                .nonce_key(U256::ONE)
                .nonce(1)
                .max_priority_fee(priority_fee)
                .build();
            add_aa_2d(&pool, tx)
        };

        let (queued, result) = add_queued(2_000_000_000);
        assert!(result.is_ok());
        let (self_evicted, result) = add_queued(1_000_000_000);
        assert!(matches!(
            result.unwrap_err().kind,
            PoolErrorKind::DiscardedOnInsert
        ));
        let (displacing, result) = add_queued(3_000_000_000);
        assert!(result.is_ok());

        assert!(!pool.contains(&queued));
        assert!(!pool.contains(&self_evicted));
        assert!(pool.contains(&displacing));
        assert_eq!(discarded_hashes(&mut events), [self_evicted, queued]);
    }

    #[test]
    fn aa_2d_promoted_then_evicted_transaction_ends_discarded() {
        let pool = create_test_pool(create_provider_with_tip());
        *pool.aa_2d_pool.write() = AA2dPool::new(AA2dPoolConfig {
            pending_limit: SubPoolLimit {
                max_txs: 1,
                max_size: usize::MAX,
            },
            ..Default::default()
        });
        let mut events = pool.all_transactions_event_listener();
        let sender = Address::random();
        let lane_tx = |nonce, priority_fee| {
            TxBuilder::aa(sender)
                .nonce_key(U256::ONE)
                .nonce(nonce)
                .max_priority_fee(priority_fee)
                .build()
        };

        let (promoted, result) = add_aa_2d(&pool, lane_tx(1, 1_000_000_000));
        assert!(result.is_ok());
        // Filling the gap promotes the queued transaction, which the pending limit then evicts.
        let (head, result) = add_aa_2d(&pool, lane_tx(0, 3_000_000_000));
        assert!(result.is_ok());
        assert!(pool.contains(&head));
        assert!(!pool.contains(&promoted));

        let last_event = std::iter::from_fn(|| events.next().now_or_never().flatten())
            .filter(|event| {
                matches!(
                    event,
                    FullTransactionEvent::Pending(hash)
                        | FullTransactionEvent::Queued(hash, _)
                        | FullTransactionEvent::Discarded(hash)
                        if *hash == promoted
                )
            })
            .last();
        assert!(
            matches!(last_event, Some(FullTransactionEvent::Discarded(hash)) if hash == promoted)
        );
    }

    #[test]
    fn aa_2d_self_evicted_replacement_discards_replaced_transaction() {
        let sender = Address::random();
        let lane_tx = TxBuilder::aa(sender).nonce_key(U256::ONE).nonce(1);
        let replaced = lane_tx.clone().build();
        let pool = create_test_pool(create_provider_with_tip());
        *pool.aa_2d_pool.write() = AA2dPool::new(AA2dPoolConfig {
            queued_limit: SubPoolLimit {
                max_txs: usize::MAX,
                max_size: replaced.size(),
            },
            ..Default::default()
        });
        let mut events = pool.all_transactions_event_listener();

        let (replaced, result) = add_aa_2d(&pool, replaced);
        assert!(result.is_ok());
        // A larger replacement pushes the queued subpool over its size limit and evicts itself.
        let replacement = lane_tx
            .max_fee(40_000_000_000)
            .max_priority_fee(2_000_000_000)
            .calls(vec![Call::new(Address::random(), vec![0; 256])])
            .build();
        let (replacement, result) = add_aa_2d(&pool, replacement);
        assert!(matches!(
            result.unwrap_err().kind,
            PoolErrorKind::DiscardedOnInsert
        ));

        assert!(!pool.contains(&replaced));
        assert!(!pool.contains(&replacement));
        assert_eq!(discarded_hashes(&mut events), [replacement, replaced]);
    }

    /// Adds `tx` with an on-chain nonce of 0 and returns its hash with the insert result.
    fn add_aa_2d(
        pool: &TempoTransactionPool<MockEthProvider<TempoPrimitives, TempoChainSpec>>,
        tx: TempoPooledTransaction,
    ) -> (TxHash, PoolResult<AddedTransactionOutcome>) {
        let hash = *tx.hash();
        let outcome = TransactionValidationOutcome::Valid {
            balance: *tx.cost(),
            state_nonce: 0,
            bytecode_hash: None,
            transaction: ValidTransaction::new(tx, None),
            propagate: true,
            authorities: None,
        };
        (
            hash,
            pool.add_validated_transaction(TransactionOrigin::External, outcome),
        )
    }

    /// Returns the first lifecycle event received so far for `hash`, skipping other transactions'.
    fn next_event_for(
        events: &mut AllTransactionsEvents<TempoPooledTransaction>,
        hash: TxHash,
    ) -> Option<FullTransactionEvent<TempoPooledTransaction>> {
        std::iter::from_fn(|| events.next().now_or_never().flatten()).find(|event| {
            matches!(
                event,
                FullTransactionEvent::Pending(h)
                    | FullTransactionEvent::Queued(h, _)
                    | FullTransactionEvent::Discarded(h)
                    | FullTransactionEvent::Invalid(h)
                    | FullTransactionEvent::Mined { tx_hash: h, .. }
                    if *h == hash
            )
        })
    }

    /// Returns the hashes of the `Discarded` events received so far, in order.
    fn discarded_hashes(events: &mut AllTransactionsEvents<TempoPooledTransaction>) -> Vec<TxHash> {
        std::iter::from_fn(|| events.next().now_or_never().flatten())
            .filter_map(|event| match event {
                FullTransactionEvent::Discarded(hash) => Some(hash),
                _ => None,
            })
            .collect()
    }

    fn now_secs() -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs()
    }

    /// Moves the validator's tip to a block at `timestamp`.
    fn set_tip(
        pool: &TempoTransactionPool<MockEthProvider<TempoPrimitives, TempoChainSpec>>,
        timestamp: u64,
    ) {
        pool.reth_pool
            .validator()
            .validator()
            .on_new_head_block(&SealedBlock::seal_slow(Block {
                header: TempoHeader {
                    inner: Header {
                        timestamp,
                        gas_limit: TEMPO_T1_TX_GAS_LIMIT_CAP,
                        excess_blob_gas: Some(0),
                        base_fee_per_gas: Some(TEMPO_T0_BASE_FEE),
                        ..Default::default()
                    },
                    ..Default::default()
                },
                body: Default::default(),
            }));
    }

    /// Returns a pool that fully validates transactions, with `sender` funded in pathUSD and
    /// the tip at `tip`. Must run inside a Tokio runtime, which drives validation.
    fn create_validating_pool(
        sender: Address,
        tip: u64,
        delayed_config: DelayedPoolConfig,
    ) -> (
        MockEthProvider<TempoPrimitives, TempoChainSpec>,
        TempoTransactionPool<MockEthProvider<TempoPrimitives, TempoChainSpec>>,
    ) {
        let provider = create_provider_with_tip();
        provider.add_account(sender, ExtendedAccount::new(0, U256::ZERO));
        set_fee_token_balance(
            &provider,
            PATH_USD_ADDRESS,
            sender,
            U256::from(1_000_000_000_000u64),
        );

        let inner = EthTransactionValidatorBuilder::new(
            provider.clone(),
            TempoEvmConfig::new(provider.chain_spec()),
        )
        .with_custom_tx_type(TempoTxType::AA as u8)
        .disable_balance_check()
        .build(InMemoryBlobStore::default());
        let amm_cache =
            AmmLiquidityCache::new(provider.clone()).expect("failed to setup AmmLiquidityCache");
        let validator = TempoTransactionValidator::new(
            inner,
            crate::validator::DEFAULT_AA_VALID_AFTER_MAX_SECS,
            crate::validator::DEFAULT_MAX_TEMPO_AUTHORIZATIONS,
            amm_cache,
        );
        let (executor, task) = TransactionValidationTaskExecutor::new(validator);
        tokio::spawn(task.run());

        let pool = TempoTransactionPool::new(
            Pool::new(
                executor,
                TempoTipOrdering::default(),
                InMemoryBlobStore::default(),
                PoolConfig::default(),
            ),
            AA2dPool::new(Default::default()),
        )
        .with_delayed_pool_config(delayed_config);
        set_tip(&pool, tip);
        (provider, pool)
    }

    /// Takes the delayed transactions due at the tip and resubmits them, as pool maintenance does.
    async fn release_due(
        pool: &TempoTransactionPool<MockEthProvider<TempoPrimitives, TempoChainSpec>>,
    ) {
        let due = pool
            .take_due_delayed_transactions()
            .into_iter()
            .map(|tx| (tx.origin, tx.transaction.with_discarded_caches()))
            .collect();
        pool.add_transactions_with_origins(due).await;
    }

    /// Returns a builder for an expiring nonce transaction from `sender` that the pool delays
    /// while the tip is at `tip`. Released from a tip of `tip + 20`.
    fn delayed_tx(sender: Address, tip: u64) -> TxBuilder {
        TxBuilder::aa(sender)
            .nonce_key(U256::MAX)
            .valid_after(tip + 20)
            .valid_before(tip + 28)
    }

    #[tokio::test]
    async fn delayed_transaction_can_be_subscribed() {
        let sender = Address::random();
        let tip = now_secs();
        let (_provider, pool) = create_validating_pool(sender, tip, Default::default());
        let tx = delayed_tx(sender, tip).build();
        let hash = *tx.hash();

        let _events = pool
            .add_transaction_and_subscribe(TransactionOrigin::External, tx)
            .await
            .expect("delayed transaction should be subscribable");
        assert!(pool.delayed_pool.read().contains(&hash));
    }

    #[tokio::test]
    async fn delayed_transaction_is_visible() {
        let sender = Address::random();
        let tip = now_secs();
        let (_provider, pool) = create_validating_pool(sender, tip, Default::default());
        let mut pending = pool.pending_transactions_listener_for(TransactionListenerKind::All);
        let mut new_transactions = pool.new_transactions_listener_for(TransactionListenerKind::All);
        let tx = delayed_tx(sender, tip).build();
        let hash = *tx.hash();

        let outcome = pool
            .add_transaction(TransactionOrigin::External, tx.clone())
            .await
            .expect("transaction should be delayed");
        assert!(outcome.is_queued());
        assert!(pool.delayed_pool.read().contains(&hash));
        assert!(!pool.aa_2d_pool.read().contains(&hash));
        assert!(pool.pending_transactions().is_empty());

        assert!(pool.contains(&hash));
        assert!(pool.get(&hash).is_some());
        assert_eq!(tx_hashes(&pool.get_all(vec![hash])), vec![hash]);
        assert_eq!(pool.all_transaction_hashes(), vec![hash]);
        assert_eq!(tx_hashes(&pool.all_transactions().queued), vec![hash]);
        assert_eq!(
            tx_hashes(&pool.all_transactions_by_sender(sender).queued),
            vec![hash]
        );
        assert_eq!(
            tx_hashes(&pool.get_transactions_by_sender(sender)),
            vec![hash]
        );
        assert!(
            pool.queued_transactions().is_empty()
                && pool.get_queued_transactions_by_sender(sender).is_empty(),
            "delayed transactions must stay out of reth's stale-queued eviction"
        );
        assert_eq!(pool.pending_and_queued_txn_count(), (0, 1));
        assert_eq!(pool.pooled_transaction_hashes(), vec![hash]);
        assert_eq!(pool.pooled_transaction_hashes_max(1), vec![hash]);
        assert_eq!(
            pool.get_pooled_transaction_elements(vec![hash], GetPooledTransactionLimit::None)
                .len(),
            1
        );
        assert!(pool.get_pooled_transaction_element(hash).is_some());
        let size = pool.pool_size();
        assert_eq!((size.pending, size.queued, size.total), (0, 1, 1));
        assert_eq!(size.queued_size, InMemorySize::size(&tx));

        assert!(pool.pending_transactions().is_empty());
        assert!(pool.best_transactions().next().is_none());
        assert_eq!(pending.try_recv(), Ok(hash));
        let event = new_transactions.try_recv().expect("new transaction event");
        assert_eq!(event.subpool, SubPool::Queued);
        assert_eq!(*event.transaction.hash(), hash);

        let err = pool
            .add_transaction(TransactionOrigin::External, tx)
            .await
            .expect_err("delayed transaction is already imported");
        assert!(matches!(err.kind, PoolErrorKind::AlreadyImported));
    }

    #[test_case::test_case(U256::ZERO; "protocol")]
    #[test_case::test_case(U256::ONE; "2d")]
    #[tokio::test]
    async fn future_transaction_with_sequential_nonce_is_delayed(nonce_key: U256) {
        let sender = Address::random();
        let tip = now_secs();
        let (_provider, pool) = create_validating_pool(sender, tip, Default::default());
        let tx = TxBuilder::aa(sender)
            .nonce_key(nonce_key)
            .valid_after(tip + 60)
            .build();
        let hash = *tx.hash();

        pool.add_transaction(TransactionOrigin::External, tx)
            .await
            .expect("transaction should be delayed");
        assert!(pool.delayed_pool.read().contains(&hash));
        assert!(!pool.aa_2d_pool.read().contains(&hash));

        // Released through normal admission into the 2D pool, which holds every nonce key.
        set_tip(&pool, tip + 60);
        release_due(&pool).await;
        assert!(!pool.delayed_pool.read().contains(&hash));
        assert!(pool.aa_2d_pool.read().contains(&hash));
    }

    /// The pending nonce reth's RPC reports comes from the highest consecutive transaction. A
    /// delayed transaction with a protocol nonce counts, so a wallet doesn't reuse its nonce.
    #[tokio::test]
    async fn delayed_protocol_nonce_transaction_counts_toward_pending_nonce() {
        let sender = Address::random();
        let tip = now_secs();
        let (_provider, pool) = create_validating_pool(sender, tip, Default::default());
        let nonces = |pool: &TempoTransactionPool<_>| {
            (
                pool.get_highest_consecutive_transaction_by_sender(sender, 0)
                    .map(|tx| tx.nonce()),
                pool.get_transaction_by_sender_and_nonce(sender, 0)
                    .map(|tx| *tx.hash()),
            )
        };
        assert_eq!(nonces(&pool), (None, None));

        let delayed = TxBuilder::aa(sender).nonce(0).valid_after(tip + 60).build();
        let delayed_hash = *delayed.hash();
        pool.add_transaction(TransactionOrigin::External, delayed)
            .await
            .expect("transaction should be delayed");
        assert!(pool.delayed_pool.read().contains(&delayed_hash));
        assert_eq!(nonces(&pool), (Some(0), Some(delayed_hash)));

        // Its successor waits in the protocol pool and extends the sequence.
        pool.add_transaction(
            TransactionOrigin::External,
            TxBuilder::aa(sender).nonce(1).build(),
        )
        .await
        .expect("transaction should be admitted");
        assert_eq!(nonces(&pool), (Some(1), Some(delayed_hash)));
    }

    #[tokio::test]
    async fn transaction_valid_at_the_tip_enters_live_pool() {
        let sender = Address::random();
        let tip = now_secs();
        let (_provider, pool) = create_validating_pool(sender, tip, Default::default());
        let tx = delayed_tx(sender, tip).valid_after(tip).build();
        let hash = *tx.hash();

        pool.add_transaction(TransactionOrigin::External, tx)
            .await
            .expect("transaction should be admitted");

        assert_eq!(pool.delayed_pool.read().len(), 0);
        assert_eq!(tx_hashes(&pool.pending_transactions()), vec![hash]);
    }

    #[tokio::test]
    async fn release_moves_due_transaction_into_live_pool() {
        let sender = Address::random();
        let tip = now_secs();
        let (_provider, pool) = create_validating_pool(sender, tip, Default::default());
        let tx = delayed_tx(sender, tip).build();
        let hash = *tx.hash();
        pool.add_transaction(TransactionOrigin::External, tx)
            .await
            .expect("transaction should be delayed");
        let mut events = pool.all_transactions_event_listener();

        set_tip(&pool, tip + 19);
        release_due(&pool).await;
        assert!(pool.delayed_pool.read().contains(&hash));

        set_tip(&pool, tip + 20);
        release_due(&pool).await;
        assert!(!pool.delayed_pool.read().contains(&hash));
        assert_eq!(tx_hashes(&pool.pending_transactions()), vec![hash]);
        assert!(matches!(
            next_event_for(&mut events, hash),
            Some(FullTransactionEvent::Pending(_))
        ));
    }

    #[tokio::test]
    async fn release_drops_transaction_failing_revalidation() {
        let sender = Address::random();
        let tip = now_secs();
        let (provider, pool) = create_validating_pool(sender, tip, Default::default());
        let tx = delayed_tx(sender, tip).build();
        let hash = *tx.hash();
        pool.add_transaction(TransactionOrigin::External, tx)
            .await
            .expect("transaction should be delayed");
        let mut events = pool.all_transactions_event_listener();

        // The sender can no longer pay its fee when the transaction is released.
        set_fee_token_balance(&provider, PATH_USD_ADDRESS, sender, U256::ZERO);
        set_tip(&pool, tip + 20);
        release_due(&pool).await;

        assert!(!pool.contains(&hash));
        assert!(matches!(
            next_event_for(&mut events, hash),
            Some(FullTransactionEvent::Invalid(_))
        ));
    }

    #[tokio::test]
    async fn removal_and_expiry_cover_delayed_transactions() {
        let sender = Address::random();
        let tip = now_secs();
        let (_provider, pool) = create_validating_pool(sender, tip, Default::default());
        let txs = [
            delayed_tx(sender, tip).build(),
            delayed_tx(sender, tip).valid_before(tip + 22).build(),
            delayed_tx(sender, tip).build(),
        ];
        let [removed, expiring, by_sender] = [0, 1, 2].map(|i| *txs[i].hash());
        for tx in txs {
            pool.add_transaction(TransactionOrigin::External, tx)
                .await
                .expect("transaction should be delayed");
        }
        assert_eq!(pool.delayed_pool.read().len(), 3);

        assert_eq!(
            tx_hashes(&pool.remove_transactions(vec![removed])),
            vec![removed]
        );

        let all = pool.all_transactions();
        assert_eq!(
            tx_hashes(
                &pool
                    .evict_invalidated_transactions_from(
                        &crate::TempoPoolUpdates::new(),
                        all.iter(),
                        Some(tip + 22),
                    )
                    .evicted
            ),
            vec![expiring]
        );

        assert_eq!(
            tx_hashes(&pool.remove_transactions_by_sender(sender)),
            vec![by_sender]
        );
        assert_eq!(pool.delayed_pool.read().len(), 0);
    }

    #[tokio::test]
    async fn delayed_transactions_take_no_sequential_nonce() {
        let sender = Address::random();
        let tip = now_secs();
        let (_provider, pool) = create_validating_pool(sender, tip, Default::default());
        let delayed = delayed_tx(sender, tip).build();
        let delayed_hash = *delayed.hash();
        pool.add_transaction(TransactionOrigin::External, delayed)
            .await
            .expect("transaction should be delayed");

        assert!(
            pool.get_transaction_by_sender_and_nonce(sender, 0)
                .is_none()
        );
        assert!(pool.get_highest_transaction_by_sender(sender).is_none());

        let live = TxBuilder::aa(sender).build();
        let live_hash = *live.hash();
        pool.add_transaction(TransactionOrigin::External, live)
            .await
            .expect("protocol nonce 0 is free");
        assert_eq!(
            pool.get_transaction_by_sender_and_nonce(sender, 0)
                .map(|tx| *tx.hash()),
            Some(live_hash)
        );

        // Removing the delayed transaction leaves the sender's live transaction alone.
        assert_eq!(
            tx_hashes(&pool.remove_transactions_and_descendants(vec![delayed_hash])),
            vec![delayed_hash]
        );
        assert!(pool.contains(&live_hash));
    }

    #[tokio::test]
    async fn full_delayed_pool_evicts_lower_fee_transaction() {
        let sender = Address::random();
        let tip = now_secs();
        let (provider, pool) = create_validating_pool(
            sender,
            tip,
            DelayedPoolConfig {
                max_count: std::num::NonZeroUsize::MIN,
                ..Default::default()
            },
        );
        let cheap = delayed_tx(sender, tip).build();
        let cheap_hash = *cheap.hash();
        pool.add_transaction(TransactionOrigin::External, cheap)
            .await
            .expect("transaction should be delayed");
        let mut events = pool.all_transactions_event_listener();

        let other = Address::random();
        provider.add_account(other, ExtendedAccount::new(0, U256::ZERO));
        set_fee_token_balance(
            &provider,
            PATH_USD_ADDRESS,
            other,
            U256::from(1_000_000_000_000u64),
        );
        let expensive = delayed_tx(other, tip)
            .max_priority_fee(2_000_000_000)
            .build();
        let expensive_hash = *expensive.hash();
        pool.add_transaction(TransactionOrigin::External, expensive)
            .await
            .expect("a higher fee evicts the cheaper delayed transaction");

        assert!(!pool.contains(&cheap_hash));
        assert!(pool.delayed_pool.read().contains(&expensive_hash));
        assert!(matches!(
            next_event_for(&mut events, cheap_hash),
            Some(FullTransactionEvent::Discarded(_))
        ));
    }

    #[test]
    fn pool_insert_does_not_register_reth_sender_ids() {
        let pool = create_test_pool(create_provider_with_tip());
        let sender = Address::random();
        let authority = Address::random();

        let live = TxBuilder::aa(sender).nonce(0).build();
        let validated = TransactionValidationOutcome::Valid {
            balance: U256::MAX,
            state_nonce: 0,
            bytecode_hash: None,
            transaction: ValidTransaction::Valid(live),
            propagate: true,
            authorities: Some(vec![authority]),
        };
        pool.add_validated_transaction(TransactionOrigin::External, validated)
            .expect("live transaction should be admitted");

        let delayed_sender = Address::random();
        let delayed = TxBuilder::aa(delayed_sender).valid_after(100).build();
        pool.add_delayed_transaction(TransactionOrigin::External, delayed, true)
            .expect("delayed transaction should be admitted");

        assert_eq!(pool.reth_pool.inner().sender_id(&sender), None);
        assert_eq!(pool.reth_pool.inner().sender_id(&authority), None);
        assert_eq!(pool.reth_pool.inner().sender_id(&delayed_sender), None);
    }
}
