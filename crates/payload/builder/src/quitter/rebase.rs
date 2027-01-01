//! Imports worker reads into the ordered overlay. Only proven additive precompile
//! writes can move across a conflict. All other conflicts require re-execution.

use alloy_primitives::{Address, U256, map::hash_map::Entry};
use evm2::evm::Cache;
use tempo_evm::{TempoEvmEnv, TempoTxResult};
use tempo_precompiles::{
    NONCE_PRECOMPILE_ADDRESS, TIP_FEE_MANAGER_ADDRESS,
    storage::{FeeHook, StorageAction},
    tip_fee_manager::TipFeeManager,
    tip20::TIP20Token,
};
use tempo_primitives::TempoAddressExt;
use tempo_transaction_pool::best::BestTransaction;

/// A slot that changed since speculation, before any of this transaction's writes.
#[derive(Clone, Copy, Debug)]
struct Conflict {
    address: Address,
    key: U256,
    observed: U256,
    current: U256,
}

/// Protocol keys derived from the worker's actual fee hook, not transaction hints.
/// Resolve the nested mapping hashes before entering the ordered import loop.
pub(super) struct FeeSlots {
    /// Account charged by the fee hook.
    payer: Address,
    /// Actual token selected by execution.
    fee_token: Address,
    /// Manager balance in this token.
    custody: U256,
    /// Sponsor or sender balance.
    balance: U256,
    /// Proposer credit for this token.
    payout: U256,
}

impl FeeSlots {
    pub(super) fn from_actions(actions: &[StorageAction], env: &TempoEvmEnv) -> Option<Self> {
        let (payer, fee_token) = actions.iter().find_map(|action| match action {
            StorageAction::Marker(FeeHook::PreTx { payer, token, .. }) => Some((*payer, *token)),
            _ => None,
        })?;
        let token = TIP20Token::from_address_unchecked(fee_token);
        let custody = token.balances[TIP_FEE_MANAGER_ADDRESS].slot();
        let balance = token.balances[payer].slot();
        let payout = TipFeeManager::new().collected_fees[env.block.beneficiary][fee_token].slot();
        Some(Self {
            payer,
            fee_token,
            custody,
            balance,
            payout,
        })
    }
}

/// Imports parent reads even on a conflict, but never overwrites a preceding commit.
/// The input cache includes reads on reverted paths and untracked protocol lookups.
pub(super) fn import(
    cache: &mut Cache,
    reads: &mut super::Inputs,
    tx: &BestTransaction,
    result: Option<TempoTxResult>,
    actions: Option<&[StorageAction]>,
    reason: &mut usize,
) -> Option<TempoTxResult> {
    let mut valid = true;
    for (address, info) in reads.accounts.drain(..) {
        match cache.accounts.entry(address) {
            Entry::Vacant(entry) => {
                entry.insert(info);
            }
            Entry::Occupied(entry) => {
                valid &= *entry.get() == info;
            }
        }
    }
    let mut conflicts = Vec::new();
    // Keep the slot keys and their original values for a possible worker retry.
    let mut slots = reads.slots.iter().copied();
    for &(address, count) in &reads.storage {
        let view = cache.storage.entry(address).or_default();
        for (key, observed) in slots.by_ref().take(count) {
            let current = if view.wiped {
                view.slots.get(&key).copied().unwrap_or_default()
            } else {
                *view.slots.entry(key).or_insert(observed)
            };
            if observed != current && conflicts.len() <= 8 {
                conflicts.push(Conflict {
                    address,
                    key,
                    observed,
                    current,
                });
            }
        }
    }
    // These are immutable within a parent: hashes name code, and the hash of the
    // parent fixes all headers in the BLOCKHASH window.
    cache.contracts.extend(reads.contracts.drain(..));
    cache.block_hashes.extend(reads.block_hashes.drain(..));
    *reason = if valid { 2 } else { 1 };
    if !valid || conflicts.len() > 8 {
        return None;
    }
    *reason = 3;
    let result = result?;
    if conflicts.is_empty() {
        return Some(result);
    }
    result.try_rebase(|state| {
        *reason = 5;
        let actions = actions?;
        *reason = 6;
        let FeeSlots { payer, fee_token, custody, balance, payout } = reads.fees.take()?;
        for slot in conflicts {
            let protocol = (slot.address == fee_token && slot.key == custody)
                || (slot.address == TIP_FEE_MANAGER_ADDRESS && slot.key == payout);
            // A shared sponsor is movable only if the fee hooks were the sole
            // observers. Even a reverted balanceOf in a nested call forbids this.
            let sponsor = slot.address == fee_token
                && slot.key == balance
                && payer != tx.sender()
                && !tx.transaction.is_payment_v3()
                && !slot.observed.is_zero()
                && !slot.current.is_zero();
            if !protocol
                && !sponsor
                && (!tx.transaction.is_payment_v3() || !slot.address.is_tip20())
            {
                *reason = if slot.address == fee_token && slot.key == balance {
                    7
                } else if slot.address.is_tip20() {
                    8
                } else if slot.address == NONCE_PRECOMPILE_ADDRESS {
                    9
                } else {
                    if tx.transaction.is_payment_v3() && slot.key.byte(0) & 31 == 0 {
                        tracing::debug!(target:"payload_builder::quitter", prefix=slot.address[0], suffix=slot.address[19], manager=slot.address == TIP_FEE_MANAGER_ADDRESS, "sampled payment conflict");
                    }
                    10
                };
                return None;
            }
            *reason = 11;
            // Never rebase a fallback-token choice or change fee affordability.
            if slot.address == fee_token
                && slot.key == balance
                && (tx.transaction.inner().fee_token() != Some(fee_token)
                    || slot.current < tx.transaction.fee_token_cost())
            {
                return None;
            }
            *reason = 12;
            let pending = state
                .account_changes_for(&slot.address)?
                .storage
                .slots
                .get(&slot.key)?;
            if pending.value.original != slot.observed {
                return None;
            }
            *reason = if protocol { 13 } else { 14 };
            let value = slot.apply(actions, protocol || sponsor, pending.value.current)?;
            state.insert_storage(slot.address, slot.key, slot.current, value);
        }
        Some(())
    })
}

impl Conflict {
    /// Replay only arithmetic on this one key. Every intermediate operation must still
    /// succeed, and a metered write must have the same zero/nonzero and refund behavior.
    fn apply(&self, actions: &[StorageAction], protocol: bool, expected: U256) -> Option<U256> {
        let mut before = self.observed;
        let mut after = self.current;
        let mut in_fee = false;
        let mut changed = false;
        for action in actions {
            let (address, key) = match action {
                StorageAction::Sinc(address, key, ..)
                | StorageAction::Sdec(address, key, ..)
                | StorageAction::Sstore(address, key, ..)
                | StorageAction::Sload(address, key, ..)
                | StorageAction::FeeTokenBalanceCheck(address, key, ..) => (address, key),
                StorageAction::Marker(marker) => {
                    in_fee = !matches!(marker, FeeHook::End);
                    continue;
                }
                _ => continue,
            };
            // The low limb is only a rejection filter; collisions still require an exact match.
            if key.as_limbs()[0] != self.key.as_limbs()[0]
                || *key != self.key
                || *address != self.address
            {
                continue;
            }
            match action {
                StorageAction::Sinc(_, _, original, delta)
                | StorageAction::Sdec(_, _, original, delta) => {
                    if *original != before || protocol && !in_fee {
                        return None;
                    }
                    if !in_fee && (before.is_zero() || after.is_zero()) {
                        return None;
                    }
                    if matches!(action, StorageAction::Sinc(..)) {
                        before = before.checked_add(*delta)?;
                        after = after.checked_add(*delta)?;
                    } else {
                        before = before.checked_sub(*delta)?;
                        after = after.checked_sub(*delta)?;
                    }
                }
                // Unmetered fee hooks record zero -> nonzero increments as an exact
                // load/store pair. Only the two known fee credits have this semantics.
                StorageAction::Sload(_, _, original) => {
                    if !protocol || !in_fee || !original.is_zero() || !before.is_zero() {
                        return None;
                    }
                    continue;
                }
                StorageAction::Sstore(_, _, original, value) => {
                    if !protocol || !in_fee || !original.is_zero() || !before.is_zero() {
                        return None;
                    }
                    before = *value;
                    after = after.checked_add(*value)?;
                }
                StorageAction::FeeTokenBalanceCheck(..) => {
                    return None;
                }
                _ => continue,
            }
            if !in_fee && (before.is_zero() || after.is_zero()) {
                return None;
            }
            if (before == self.observed) != (after == self.current) {
                return None;
            }
            changed = true;
        }
        (changed && before == expected).then_some(after)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::quitter::{Draft, Parent, Prediction, Queue, Work, execute_batch};
    use alloy_consensus::{
        Header, TxReceipt,
        proofs::{calculate_receipt_root, calculate_transaction_root},
    };
    use alloy_eips::eip2935::{HISTORY_STORAGE_ADDRESS, HISTORY_STORAGE_CODE};
    use alloy_primitives::{B256, Bytes, Signature};
    use evm2::{
        bytecode::Bytecode,
        evm::{AccountInfo, InMemoryDB},
    };
    use reth_evm::{BlockExecutor, BlockExecutorFactory, ConfigureEvm, NextBlockEnvAttributes};
    use reth_primitives_traits::{SealedHeader, SignedTransaction};
    use reth_storage_api::noop::NoopProvider;
    use reth_tasks::TaskExecutor;
    use reth_transaction_pool::{
        TransactionOrigin, ValidPoolTransaction, identifier::TransactionId,
    };
    use std::{
        num::NonZeroU64,
        sync::{
            Arc,
            atomic::{AtomicBool, Ordering},
        },
        time::{Duration, Instant},
    };
    use tempo_chainspec::{TempoChainSpec, spec::DEV};
    use tempo_evm::{
        TempoBlockExecutor, TempoEvmConfig, TempoNextBlockEnvAttributes, alloy_sol_types::SolCall,
        expiring_nonces::staged_key,
    };
    use tempo_payload_types::TempoPayloadAttributes;
    use tempo_precompiles::{
        PATH_USD_ADDRESS, STORAGE_CREDITS_ADDRESS, TIP403_REGISTRY_ADDRESS, storage::StorageCtx,
        tip20::ITIP20,
    };
    use tempo_primitives::{
        TempoHeader, TempoPrimitives, TempoTransaction, TempoTxEnvelope,
        transaction::{Call, TEMPO_EXPIRING_NONCE_KEY, calc_gas_balance_spending},
    };
    use tempo_transaction_pool::transaction::TempoPooledTransaction;
    use test_case::test_case;

    const INITIAL: U256 = U256::from_limbs([1_000_000, 0, 0, 0]);
    const TRANSFER: U256 = U256::from_limbs([100, 0, 0, 0]);

    fn fee_fixture() -> (TempoEvmConfig, Parent, Cache, [BestTransaction; 3]) {
        let config = TempoEvmConfig::new(DEV.clone());
        let timestamp = 10_000;
        let header = SealedHeader::seal_slow(TempoHeader {
            inner: Header {
                timestamp: timestamp - 1,
                gas_limit: 30_000_000,
                base_fee_per_gas: Some(1_000_000_000),
                ..Default::default()
            },
            ..Default::default()
        });
        let sets = config.expiring_nonce_sets();
        sets.insert(header.hash(), 0, sets.empty().for_block(true));
        let parent = Parent {
            spending: Default::default(),
            previous: None,
            reads: Default::default(),
            base: header.hash(),
            header,
            attrs: TempoNextBlockEnvAttributes {
                inner: NextBlockEnvAttributes {
                    timestamp,
                    suggested_fee_recipient: Address::repeat_byte(3),
                    prev_randao: B256::ZERO,
                    gas_limit: 30_000_000,
                    parent_beacon_block_root: Some(B256::ZERO),
                    withdrawals: Some(Default::default()),
                    extra_data: Default::default(),
                    slot_number: None,
                },
                general_gas_limit: 10_000_000,
                shared_gas_limit: 0,
                timestamp_millis_part: 0,
                consensus_context: None,
            },
            overlay: None,
        };
        let env = config.next_evm_env(&parent.header, &parent.attrs).unwrap();
        let gas_price = env.block.basefee.to::<u128>();
        // Recover and fund the actual signers of the fixture signatures, including the sponsor.
        let make_tx = |nonce, call, fee_payer_signature| -> BestTransaction {
            let tx = TempoTransaction {
                chain_id: env.version.chain_id,
                fee_token: Some(PATH_USD_ADDRESS),
                gas_limit: 1_000_000,
                max_fee_per_gas: gas_price,
                nonce_key: TEMPO_EXPIRING_NONCE_KEY,
                nonce,
                valid_before: NonZeroU64::new(timestamp + 30),
                calls: vec![call],
                fee_payer_signature,
                ..Default::default()
            };
            let envelope = TempoTxEnvelope::AA(tx.into_signed(Signature::test_signature().into()));
            Arc::new(ValidPoolTransaction {
                transaction_id: TransactionId::new(nonce.into(), nonce),
                transaction: TempoPooledTransaction::new(envelope.try_into_recovered().unwrap()),
                propagate: true,
                timestamp: Instant::now(),
                origin: TransactionOrigin::External,
                authority_ids: None,
            })
        };
        let sponsored = make_tx(
            2,
            Call::new(Address::with_last_byte(4), Bytes::new()),
            Some(Signature::test_signature()),
        );
        let payer = sponsored.transaction.fee_payer().unwrap();
        assert_ne!(payer, sponsored.sender());
        assert!(!sponsored.transaction.is_payment_v3());
        let transfer = ITIP20::transferCall {
            to: payer,
            amount: TRANSFER,
        };
        let funding = make_tx(1, Call::new(PATH_USD_ADDRESS, transfer.abi_encode()), None);
        let query = ITIP20::balanceOfCall {
            account: TIP_FEE_MANAGER_ADDRESS,
        };
        let observer = make_tx(3, Call::new(PATH_USD_ADDRESS, query.abi_encode()), None);

        let mut setup =
            BlockExecutorFactory::evm_with_env(&config, InMemoryDB::default(), env.clone());
        for address in [
            STORAGE_CREDITS_ADDRESS,
            TIP_FEE_MANAGER_ADDRESS,
            TIP403_REGISTRY_ADDRESS,
            funding.sender(),
            sponsored.sender(),
            observer.sender(),
            payer,
        ] {
            setup
                .overlay_db_mut()
                .insert_account_info(&address, AccountInfo::default().with_nonce(1));
        }
        StorageCtx::enter_evm_without_tip1060_accounting(&mut setup, || {
            let mut token = TIP20Token::from_address(PATH_USD_ADDRESS).unwrap();
            let admin = funding.sender();
            token
                .initialize(admin, "pathUSD", "pathUSD", "USD", Address::ZERO, admin)
                .unwrap();
            for address in [admin, payer, observer.sender()] {
                token.increment_balance(address, INITIAL).unwrap();
            }
        });
        setup.state_mut().commit_transaction();
        setup.state_mut().clear_transaction_state();
        let cache = std::mem::take(&mut setup.overlay_db_mut().cache);
        drop(setup);
        (config, parent, cache, [funding, sponsored, observer])
    }

    fn fee_executor<'a>(
        config: &'a TempoEvmConfig,
        parent: &Parent,
        cache: &Cache,
        attrs: &TempoNextBlockEnvAttributes,
    ) -> TempoBlockExecutor<'a> {
        let env = config.next_evm_env(&parent.header, attrs).unwrap();
        let mut evm = BlockExecutorFactory::evm_with_env(config, InMemoryDB::default(), env);
        evm.overlay_db_mut().cache = cache.clone();
        let ctx = config
            .context_for_next_block(&parent.header, attrs.clone())
            .unwrap();
        let mut executor = config.create_executor(evm, ctx);
        executor.enable_block_access_list_builder();
        executor.apply_pre_execution_changes().unwrap();
        executor
    }

    #[test_case(false)]
    #[test_case(true)]
    fn fee_rebase_matches_serial_execution(redirect: bool) {
        let (config, parent, cache, [funding, sponsored, observer]) = fee_fixture();
        let provider = NoopProvider::<TempoChainSpec, TempoPrimitives>::new(DEV.clone());
        let env = config.next_evm_env(&parent.header, &parent.attrs).unwrap();
        let gas_price = env.block.basefee.to::<u128>();
        let timestamp = parent.attrs.timestamp;
        let payer = sponsored.transaction.fee_payer().unwrap();
        let sets = config.expiring_nonce_sets();
        let make_executor = || fee_executor(&config, &parent, &cache, &parent.attrs);
        let mut ordered = make_executor();
        let snapshot = ordered.evm().overlay_db().cache.clone();
        let mut worker = crate::quitter::WorkerState::default();
        let mut speculate = |tx: &BestTransaction| {
            let mut work = None;
            let prediction = if redirect {
                Prediction::Redirect(Queue::default(), snapshot.clone())
            } else {
                Prediction::Window(Queue::default(), snapshot.clone())
            };
            let mut buffered = execute_batch(
                &mut worker,
                &provider,
                &parent,
                &config,
                &env,
                vec![tx.clone()],
                &AtomicBool::new(false),
                prediction,
                |item| {
                    work = Some(item);
                    true
                },
            )
            .unwrap();
            let work = if redirect {
                assert!(work.is_none());
                assert_eq!(buffered.len(), 1);
                buffered.pop().unwrap()
            } else {
                assert!(buffered.is_empty());
                work.unwrap()
            };
            assert!(work.result.as_ref().unwrap().result().status);
            work
        };
        let try_import = |cache: &mut Cache, mut work: Work| {
            let mut reason = 0;
            let result = import(
                cache,
                &mut work.reads,
                &work.tx,
                work.result,
                work.actions.as_deref(),
                &mut reason,
            );
            assert!(!work.reads.slots.is_empty());
            assert_eq!(
                work.reads.slots.len(),
                work.reads.storage.iter().map(|(_, n)| n).sum::<usize>()
            );
            (result, reason)
        };

        // The transfer changes the sponsor balance, fee manager custody and proposer credit.
        let work = speculate(&sponsored);
        let fees = work.reads.fees.as_ref().unwrap();
        assert_eq!(fees.payer, payer);
        ordered
            .execute_transaction(funding.transaction.executable())
            .unwrap();
        let live = &mut ordered.evm_mut().overlay_db_mut().cache;
        let balances = &live.storage[&PATH_USD_ADDRESS].slots;
        assert_eq!(balances[&fees.balance], INITIAL + TRANSFER);
        assert!(balances[&fees.custody] > U256::ZERO);
        assert_eq!(
            live.storage[&TIP_FEE_MANAGER_ADDRESS].slots[&fees.payout],
            balances[&fees.custody]
        );

        // The sponsor has to cover the upfront charge, not just the net fee after refunds.
        let mut short = live.clone();
        short
            .storage
            .get_mut(&PATH_USD_ADDRESS)
            .unwrap()
            .slots
            .insert(
                fees.balance,
                sponsored.transaction.fee_token_cost() - U256::ONE,
            );
        let (result, reason) = try_import(&mut short, speculate(&sponsored));
        assert!(result.is_none());
        assert_eq!(reason, 11);

        let (result, reason) = try_import(live, work);
        let rebased = result.unwrap_or_else(|| panic!("rebase rejected: {reason}"));
        assert!(rebased.validator_fee() > U256::ZERO);
        assert_eq!(
            rebased.validator_fee(),
            calc_gas_balance_spending(rebased.result().tx_gas_used(), gas_price)
        );
        ordered.commit_transaction(rebased).unwrap();

        // The call itself observed custody. Re-execute it after handing the prefix to the proposer.
        let observed = speculate(&observer);
        let custody = observed.reads.fees.as_ref().unwrap().custody;
        assert!(
            observed
                .actions
                .as_ref()
                .unwrap()
                .contains(&StorageAction::Sload(
                    PATH_USD_ADDRESS,
                    custody,
                    observer.transaction.fee_token_cost(),
                ))
        );
        let (result, reason) = try_import(&mut ordered.evm_mut().overlay_db_mut().cache, observed);
        assert!(result.is_none());
        assert_eq!(reason, 13);
        let mut proposer = make_executor();
        let mut prefix = proposer.prepare_execution();
        ordered.swap_execution(&mut prefix);
        proposer.swap_execution(&mut prefix);
        proposer
            .execute_transaction(observer.transaction.executable())
            .unwrap();

        let txs = [&funding, &sponsored, &observer];
        let mut serial = make_executor();
        for tx in txs {
            serial
                .execute_transaction(tx.transaction.executable())
                .unwrap();
        }
        let key = staged_key(parent.base, timestamp, &txs.map(|tx| *tx.hash()));
        let expected = serial.finish_with_block_access_list().unwrap();
        assert_eq!(expected.0.receipts.len(), txs.len());
        assert!(expected.0.receipts.iter().all(|receipt| receipt.success));
        assert!(expected.1.is_some());
        let root = sets.staged_root(key).unwrap();
        assert!(sets.promote(key, || B256::repeat_byte(1)));
        assert_eq!(proposer.finish_with_block_access_list().unwrap(), expected);
        assert_eq!(sets.staged_root(key), Some(root));
    }

    #[test_case(false)]
    #[test_case(true)]
    #[tokio::test]
    async fn replay_cut_at_second_rollover_matches_serial_tail(limited: bool) {
        let (config, parent, initial, [funding, sponsored, observer]) = fee_fixture();
        let mut history = InMemoryDB::default();
        history.cache = initial;
        history.insert_account_info(
            &HISTORY_STORAGE_ADDRESS,
            AccountInfo::default().with_code(Bytecode::new_raw(HISTORY_STORAGE_CODE.clone())),
        );
        let cache = history.cache;

        let runtime = TaskExecutor::test();
        let (roots_tx, roots_rx) = crate::spawn_roots_task(&runtime);
        let mut scratch = fee_executor(&config, &parent, &cache, &parent.attrs);
        let mut writer = fee_executor(&config, &parent, &cache, &parent.attrs);
        let closed = Arc::new(AtomicBool::new(false));
        let mut draft = Draft {
            claimed: false,
            prefix_limit: crate::MAX_RLP_BLOCK_SIZE,
            parent: parent.base,
            environment: *scratch.evm().block(),
            pre_execution: scratch.evm().state().bal_builder().cloned(),
            closed: closed.clone(),
            in_flight: Arc::new(AtomicBool::new(true)),
            execution: scratch.prepare_execution(),
            updates: Default::default(),
            roots_tx,
            roots_rx,
            hashes: Some(Vec::new()),
            count: 0,
            gas: 0,
            state_gas: 0,
            general_gas: 0,
            payments: 0,
            reverted: 0,
            fees: U256::ZERO,
            tx_bytes: 0,
            slh: 0,
            bal_budget: 0,
            reused: 0,
            retried: 0,
            misses: 0,
        };
        let mut run_ahead = |tx: &BestTransaction| {
            let result = scratch
                .execute_transaction_without_commit(tx.transaction.executable())
                .unwrap();
            assert!(result.result().status);
            scratch
                .evm_mut()
                .overlay_db_mut()
                .commit_pending(result.pending_state());
            result
        };
        let prefix = [&funding, &sponsored];
        for tx in prefix {
            assert!(
                draft
                    .append(&mut writer, tx.clone(), run_ahead(tx), true)
                    .unwrap()
            );
        }
        // The scratch overlay has already charged the duplicate and a subsequent
        // observer. Neither result may reach the frozen state or either ordered root.
        let duplicate = run_ahead(&funding);
        let speculative_observer = run_ahead(&observer);
        assert!(
            !draft
                .append(&mut writer, funding.clone(), duplicate, true)
                .unwrap()
        );
        let custody = TIP20Token::from_address_unchecked(PATH_USD_ADDRESS).balances
            [TIP_FEE_MANAGER_ADDRESS]
            .slot();
        let dirty = speculative_observer
            .pending_state()
            .account_changes_for(&PATH_USD_ADDRESS)
            .unwrap()
            .storage
            .slots[&custody]
            .value
            .original;
        assert!(dirty > draft.execution.overlay().storage[&PATH_USD_ADDRESS].slots[&custody]);
        drop(speculative_observer);
        if limited {
            draft.prefix_limit = draft.tx_bytes;
        }
        let queue = Queue::default();
        *queue.0.draft.lock() = Some(draft);
        let timestamp = parent.attrs.timestamp;
        let mut attrs = TempoPayloadAttributes::new(None, timestamp + 1, 100, Bytes::new(), None);
        let mut pacing = Duration::ZERO;
        let mut take = |header: &SealedHeader<TempoHeader>| {
            queue.take(
                header,
                &mut attrs,
                &DEV,
                |current, elapsed| limited && current.is_some() && elapsed.is_zero(),
                &mut pacing,
                |updates| assert!(limited && updates.is_empty()),
            )
        };
        let sibling = SealedHeader::seal_slow(TempoHeader {
            inner: Header {
                extra_data: Bytes::from_static(b"sibling"),
                ..parent.header.inner.clone()
            },
            ..Default::default()
        });
        assert!(take(&sibling).is_none());
        assert!(!closed.load(Ordering::Relaxed));
        // At the byte limit the writer may have stopped before the proposal request.
        closed.store(limited, Ordering::Relaxed);
        let mut frozen = take(&parent.header).unwrap();
        assert!(closed.load(Ordering::Relaxed));
        assert!(take(&parent.header).is_none());
        assert_eq!(!pacing.is_zero(), limited);
        assert_eq!(attrs.timestamp_millis(), timestamp * 1000 + 999);
        assert_eq!(frozen.count, 2);
        assert_eq!(frozen.hashes.take().unwrap(), prefix.map(|tx| *tx.hash()));

        let mut final_attrs = parent.attrs.clone();
        final_attrs.inner.timestamp = attrs.timestamp;
        final_attrs.timestamp_millis_part = attrs.timestamp_millis_part();
        let env = config.next_evm_env(&parent.header, &final_attrs).unwrap();
        assert!(frozen.matches(&env, 0));
        let mut proposer = fee_executor(&config, &parent, &cache, &final_attrs);
        assert_eq!(
            frozen.pre_execution.as_ref(),
            proposer.evm().state().bal_builder()
        );
        proposer.swap_execution(&mut frozen.execution);
        let mut serial = fee_executor(&config, &parent, &cache, &final_attrs);
        for tx in prefix {
            serial
                .execute_transaction(tx.transaction.executable())
                .unwrap();
        }
        assert_eq!(proposer.receipts(), serial.receipts());
        drop(frozen.roots_tx);
        let roots = tokio::time::timeout(Duration::from_secs(5), frozen.roots_rx)
            .await
            .unwrap()
            .unwrap();
        let transactions = prefix.map(|tx| tx.transaction.inner().clone().into_parts().0);
        let receipts: Vec<_> = serial
            .receipts()
            .iter()
            .map(|r| r.with_bloom_ref())
            .collect();
        assert_eq!(roots.transactions.len(), prefix.len());
        assert_eq!(
            roots.transactions_root,
            calculate_transaction_root(&transactions)
        );
        assert_eq!(roots.receipts_root, calculate_receipt_root(&receipts));

        // Execute the discarded observer on the retained prefix, not on the
        // speculative overlay. Both histories must stage the same TIP-1173 root.
        serial
            .execute_transaction(observer.transaction.executable())
            .unwrap();
        proposer
            .execute_transaction(observer.transaction.executable())
            .unwrap();
        let hashes = [*funding.hash(), *sponsored.hash(), *observer.hash()];
        let key = staged_key(parent.base, timestamp, &hashes);
        let sets = config.expiring_nonce_sets();
        let expected = serial.finish_with_block_access_list().unwrap();
        assert_eq!(
            expected
                .0
                .state
                .storage(&HISTORY_STORAGE_ADDRESS, U256::ZERO),
            Some(U256::from_be_bytes(parent.base.0))
        );
        assert!(expected.1.is_some());
        let root = sets.staged_root(key).unwrap();
        assert!(sets.promote(key, || B256::repeat_byte(1)));
        assert_eq!(proposer.finish_with_block_access_list().unwrap(), expected);
        assert_eq!(sets.staged_root(key), Some(root));
    }

    #[test_case(10, 9, 7, Some(2))]
    #[test_case(10, 5, 7, None)]
    #[test_case(10, 7, 7, None)]
    #[test_case(10, 0, 7, None)]
    fn metered_debits_preserve_success_and_gas_class(
        observed: u64,
        current: u64,
        amount: u64,
        expected: Option<u64>,
    ) {
        let key = U256::ONE;
        let address = Address::ZERO;
        let observed = U256::from(observed);
        let amount = U256::from(amount);
        let slot = Conflict {
            address,
            key,
            observed,
            current: U256::from(current),
        };
        let debit = StorageAction::Sdec(address, key, observed, amount);
        assert_eq!(
            slot.apply(&[debit], false, observed - amount),
            expected.map(U256::from)
        );
        let read = StorageAction::Sload(address, key, observed);
        assert_eq!(slot.apply(&[read, debit], false, observed - amount), None);
    }

    #[test]
    fn conflict_requires_both_the_full_key_and_the_account() {
        let slot = Conflict {
            address: Address::ZERO,
            key: U256::ONE,
            observed: U256::from(10),
            current: U256::from(20),
        };
        let other_key = U256::from_limbs([1, 0, 0, 1]);
        let unrelated = [
            StorageAction::Sload(Address::repeat_byte(1), slot.key, slot.observed),
            StorageAction::Sload(slot.address, other_key, slot.observed),
        ];
        let debit = StorageAction::Sdec(slot.address, slot.key, slot.observed, U256::ONE);
        assert_eq!(slot.apply(&unrelated, false, slot.observed), None);
        assert_eq!(
            slot.apply(&[unrelated[0], debit, unrelated[1]], false, U256::from(9)),
            Some(U256::from(19))
        );
    }

    #[test]
    fn sponsor_debit_cannot_move_across_an_observation() {
        let address = Address::repeat_byte(9);
        let key = U256::ONE;
        let payer = Address::repeat_byte(8);
        let amount = U256::from(10);
        let slot = Conflict {
            address,
            key,
            observed: U256::from(99),
            current: U256::from(85),
        };
        let pre = StorageAction::Marker(FeeHook::PreTx {
            payer,
            token: address,
            amount,
        });
        let end = StorageAction::Marker(FeeHook::End);
        let debit = StorageAction::Sdec(address, key, slot.observed, amount);
        let read = StorageAction::Sload(address, key, U256::from(89));
        assert_eq!(
            slot.apply(&[pre, debit, end], true, U256::from(89)),
            Some(U256::from(75))
        );
        assert_eq!(
            slot.apply(&[pre, debit, end, read], true, U256::from(89)),
            None
        );
        assert_eq!(slot.apply(&[debit], true, U256::from(89)), None);
        assert_eq!(
            Conflict {
                current: U256::ONE,
                ..slot
            }
            .apply(&[pre, debit, end], true, U256::from(89)),
            None
        );
    }

    #[test]
    fn fee_credit_requires_unobserved_hook_and_checked_add() {
        let address = TIP_FEE_MANAGER_ADDRESS;
        let key = U256::ONE;
        let slot = Conflict {
            address,
            key,
            observed: U256::ZERO,
            current: U256::from(5),
        };
        let amount = U256::from(7);
        let read = StorageAction::Sload(address, key, U256::ZERO);
        let store = StorageAction::Sstore(address, key, U256::ZERO, amount);
        let start = StorageAction::Marker(FeeHook::PostTx {
            refund: U256::ZERO,
            log: 0,
        });
        let end = StorageAction::Marker(FeeHook::End);
        let actions = [start, read, store, end];
        assert_eq!(slot.apply(&actions, true, amount), Some(U256::from(12)));
        assert_eq!(slot.apply(&[read, store], true, amount), None);
        assert_eq!(
            slot.apply(&[start, read, store, end, read], true, amount),
            None
        );
        assert_eq!(
            Conflict {
                current: U256::MAX,
                ..slot
            }
            .apply(&actions, true, amount),
            None
        );
    }
}
