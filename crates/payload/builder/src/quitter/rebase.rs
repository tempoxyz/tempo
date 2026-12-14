//! Check the actual worker inputs against the ordered overlay. Only two operations
//! are movable: the protocol's expiring-nonce ring reservation and proven additive
//! precompile writes. Any other difference requires a later cache-only execution.

use alloy_primitives::{Address, B256, U256, map::hash_map::Entry};
use evm2::evm::{Cache, PendingState};
use tempo_evm::{TempoEvmEnv, TempoTxResult};
use tempo_precompiles::{
    NONCE_PRECOMPILE_ADDRESS, TIP_FEE_MANAGER_ADDRESS,
    nonce::NonceManager,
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
    reads: super::Inputs,
    ring: Option<U256>,
    tx: &BestTransaction,
    result: Option<TempoTxResult>,
    actions: Option<&[StorageAction]>,
    env: &TempoEvmEnv,
    reason: &mut usize,
) -> Option<TempoTxResult> {
    let mut valid = true;
    for (address, info) in reads.accounts {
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
    let mut position = None;
    let mut slots = reads.slots.into_iter();
    for (address, count) in reads.storage {
        let view = cache.storage.entry(address).or_default();
        for (key, observed) in slots.by_ref().take(count) {
            let pointer = address == NONCE_PRECOMPILE_ADDRESS
                && ring.is_some()
                && key == NonceManager::new().expiring_nonce_ring_ptr.slot();
            let base = if pointer {
                ring.unwrap_or(observed)
            } else {
                observed
            };
            let current = if view.wiped {
                view.slots.get(&key).copied().unwrap_or_default()
            } else {
                *view.slots.entry(key).or_insert(base)
            };
            if observed != current || pointer && reads.reservation.is_some() {
                if pointer {
                    position = Some(current);
                } else if conflicts.len() <= 8 {
                    conflicts.push(Conflict {
                        address,
                        key,
                        observed,
                        current,
                    });
                }
            }
        }
    }
    // These are immutable within a parent: hashes name code, and the hash of the
    // parent fixes all headers in the BLOCKHASH window.
    cache.contracts.extend(reads.contracts);
    cache.block_hashes.extend(reads.block_hashes);
    *reason = if valid { 2 } else { 1 };
    if !valid || conflicts.len() > 8 {
        return None;
    }
    *reason = 3;
    let result = result?;
    // A detached result is never publishable without the ordered ring write.
    if reads.reservation.is_some() && position.is_none() {
        return None;
    }
    if conflicts.is_empty() && position.is_none() {
        return Some(result);
    }
    result.try_rebase(|state| {
        if let Some(to) = position {
            *reason = 4;
            move_nonce(&mut conflicts, state, cache, reads.reservation?, to, env)?;
        }
        if !conflicts.is_empty() {
            *reason = 5;
            let actions = actions?;
            *reason = 6;
            let FeeSlots { payer, fee_token, custody, balance, payout } = reads.fees?;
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
                // The fee-affordability read in resolve_fee_context is deliberately
                // outside action recording. Never rebase a fallback-token choice.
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

/// Ring inputs removed by a worker. Only the ordered consumer knows the final index.
#[derive(Clone, Copy)]
pub(super) struct Reservation {
    /// Predicted victim slot to exclude from the relocated read set.
    old_slot: Option<U256>,
    /// Seen key for that victim, absent when the ring slot was empty.
    old_eviction: Option<U256>,
    /// Transaction-specific nonce identifier checked by the worker.
    hash: B256,
}

/// A worker that never touched the ring has no provisional writes to strip.
/// Refuse a normal (already reserved) result or a missing sender mark.
pub(super) fn deferred(state: &PendingState, hash: B256) -> Option<Reservation> {
    let nonce = NonceManager::new();
    let storage = state
        .account_changes_for(&NONCE_PRECOMPILE_ADDRESS)?
        .storage;
    let seen = nonce.expiring_nonce_seen[hash].slot();
    if storage.wiped
        || storage
            .slots
            .contains_key(&nonce.expiring_nonce_ring_ptr.slot())
        || storage.slots.get(&seen)?.value.current.is_zero()
    {
        return None;
    }
    Some(Reservation {
        old_slot: None,
        old_eviction: None,
        hash,
    })
}

/// Move the expensive copy out of the ordered loop. On failure leave the
/// original result intact: it can still be used at the exact predicted index.
pub(super) fn detach(state: &mut PendingState, hash: B256, from: U256) -> Option<Reservation> {
    let nonce = NonceManager::new();
    let pointer = nonce.expiring_nonce_ring_ptr.slot();
    let old_slot = nonce.expiring_nonce_ring[u32::try_from(from).ok()?].slot();
    let seen = nonce.expiring_nonce_seen[hash].slot();
    let address = NONCE_PRECOMPILE_ADDRESS;
    let original = state.account_changes_for(&address)?.storage;
    let victim = original.slots.get(&old_slot)?.value;
    if B256::from(victim.current) != hash || !original.slots.contains_key(&seen) {
        return None;
    }
    let old_eviction = (!victim.original.is_zero())
        .then(|| nonce.expiring_nonce_seen[B256::from(victim.original)].slot());
    if old_eviction == Some(seen) || original.slots.get(&pointer)?.value.original != from {
        return None;
    }
    let mut moved = PendingState::default();
    // PendingState doesn't expose slot removal. Never lose a create, wipe or
    // selfdestruct flag by copying such an account into a plain overlay.
    for account in state.account_changes() {
        if account.created || account.selfdestructed || account.storage.wiped {
            return None;
        }
        moved.insert_account(
            account.address,
            account.original.cloned(),
            account.current.cloned(),
        );
        for (&key, value) in &account.storage.slots {
            if account.address == address
                && (key == pointer || key == old_slot || Some(key) == old_eviction)
            {
                continue;
            }
            moved.insert_storage(
                account.address,
                key,
                value.value.original,
                value.value.current,
            );
        }
    }
    *state = moved;
    Some(Reservation {
        old_slot: Some(old_slot),
        old_eviction,
        hash,
    })
}

/// Reassign a speculative expiring nonce to the next available ring entry. The
/// sender-scoped seen-key and validity checks still come from full EVM execution.
/// The ring isn't observable through the nonce ABI (only getNonce is exposed).
/// Missing eviction data, including the old hash's expiry, is a cache miss.
fn move_nonce(
    conflicts: &mut Vec<Conflict>,
    state: &mut PendingState,
    cache: &Cache,
    reservation: Reservation,
    to: U256,
    env: &TempoEvmEnv,
) -> Option<()> {
    let nonce = NonceManager::new();
    let capacity = env.spec.expiring_nonce_set_capacity();
    let index = u32::try_from(to).ok()?;
    if index >= capacity {
        return None;
    }
    let pointer = nonce.expiring_nonce_ring_ptr.slot();
    let Reservation {
        old_slot,
        old_eviction,
        hash,
    } = reservation;
    let address = NONCE_PRECOMPILE_ADDRESS;
    let slot = nonce.expiring_nonce_ring[index].slot();
    let slots = &cache.storage.get(&address)?.slots;
    let occupant = *slots.get(&slot)?;
    if B256::from(occupant) == hash {
        return None;
    }
    if !occupant.is_zero() {
        let eviction = nonce.expiring_nonce_seen[B256::from(occupant)].slot();
        let expiry = *slots.get(&eviction)?;
        if expiry > env.block.timestamp {
            return None;
        }
        state.insert_storage(address, eviction, expiry, U256::ZERO);
    }
    state.insert_storage(address, slot, occupant, hash.into());
    state.insert_storage(
        address,
        pointer,
        to,
        U256::from(index.checked_add(1)? % capacity),
    );
    // An earlier completion may have consumed our predicted ring position.
    // Neither that position nor its eviction survives the move. Keep every
    // other conflict, especially the sender's seen key and the new victim.
    conflicts.retain(|slot| {
        slot.address != address || (Some(slot.key) != old_slot && Some(slot.key) != old_eviction)
    });
    Some(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use reth_evm::ConfigureEvm;
    use tempo_chainspec::spec::DEV;
    use tempo_evm::TempoEvmConfig;
    use tempo_primitives::TempoHeader;
    use test_case::test_case;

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

    #[test]
    fn detach_is_atomic_and_restores_an_unchanged_reservation() {
        let env = TempoEvmConfig::new(DEV.clone())
            .evm_env(&TempoHeader::default())
            .unwrap();
        let address = NONCE_PRECOMPILE_ADDRESS;
        let nonce = NonceManager::new();
        let hash = B256::repeat_byte(7);
        let pointer = nonce.expiring_nonce_ring_ptr.slot();
        let slot = nonce.expiring_nonce_ring[0].slot();
        let seen = nonce.expiring_nonce_seen[hash].slot();
        let mut state = PendingState::default();
        state.insert_account(address, Some(Default::default()), Some(Default::default()));
        state.insert_storage(address, pointer, U256::ZERO, U256::ONE);
        state.insert_storage(address, slot, U256::ZERO, hash.into());
        assert!(detach(&mut state, hash, U256::ZERO).is_none());
        assert_eq!(
            state
                .account_changes_for(&address)
                .unwrap()
                .storage
                .slots
                .len(),
            2
        );
        state.insert_storage(address, seen, U256::ZERO, U256::from(17));
        assert!(deferred(&state, hash).is_none());
        let reservation = detach(&mut state, hash, U256::ZERO).unwrap();
        assert!(deferred(&state, hash).is_some());
        let mut cache = Cache::default();
        cache
            .storage
            .entry(address)
            .or_default()
            .slots
            .insert(slot, U256::ZERO);
        move_nonce(
            &mut Vec::new(),
            &mut state,
            &cache,
            reservation,
            U256::ZERO,
            &env,
        )
        .unwrap();
        let slots = &state.account_changes_for(&address).unwrap().storage.slots;
        assert_eq!(slots.len(), 3);
        assert_eq!(slots[&pointer].value.current, U256::ONE);
        assert_eq!(slots[&slot].value.current, U256::from_be_bytes(hash.0));
        assert_eq!(slots[&seen].value.current, U256::from(17));
    }

    #[test]
    fn ring_wrap_requires_resident_expired_victim() {
        let mut env = TempoEvmConfig::new(DEV.clone())
            .evm_env(&TempoHeader::default())
            .unwrap();
        env.block.timestamp = U256::from(100);
        let address = NONCE_PRECOMPILE_ADDRESS;
        let nonce = NonceManager::new();
        let from = 5;
        let to = env.spec.expiring_nonce_set_capacity() - 1;
        let hash = B256::repeat_byte(7);
        let old = B256::repeat_byte(0x11);
        let victim = B256::repeat_byte(0x22);
        let eviction = nonce.expiring_nonce_seen[victim].slot();
        let slot = nonce.expiring_nonce_ring[to].slot();
        let pointer = nonce.expiring_nonce_ring_ptr.slot();
        let mut state = PendingState::default();
        state.insert_account(address, Some(Default::default()), Some(Default::default()));
        state.insert_storage(address, pointer, U256::from(from), U256::from(from + 1));
        state.insert_storage(
            address,
            nonce.expiring_nonce_ring[from].slot(),
            old.into(),
            hash.into(),
        );
        state.insert_storage(
            address,
            nonce.expiring_nonce_seen[old].slot(),
            U256::ONE,
            U256::ZERO,
        );
        state.insert_storage(
            address,
            nonce.expiring_nonce_seen[hash].slot(),
            U256::ZERO,
            U256::from(110),
        );
        let mut cache = Cache::default();
        let mut conflicts = [
            nonce.expiring_nonce_ring[from].slot(),
            nonce.expiring_nonce_seen[old].slot(),
            nonce.expiring_nonce_seen[hash].slot(),
            eviction,
        ]
        .map(|key| Conflict {
            address,
            key,
            observed: U256::ZERO,
            current: U256::ONE,
        })
        .to_vec();
        let reservation = detach(&mut state, hash, U256::from(from)).unwrap();
        assert_eq!(
            state
                .account_changes_for(&address)
                .unwrap()
                .storage
                .slots
                .len(),
            1
        );
        let mut delayed = state.clone();
        let unassigned = deferred(&delayed, hash).unwrap();
        let mut delayed_conflicts = conflicts.clone();
        let mut adjust = |state: &mut PendingState, cache: &Cache| {
            move_nonce(
                &mut conflicts,
                state,
                cache,
                reservation,
                U256::from(to),
                &env,
            )
        };
        assert_eq!(adjust(&mut state, &cache), None);
        cache
            .storage
            .entry(address)
            .or_default()
            .slots
            .insert(slot, victim.into());
        assert_eq!(adjust(&mut state, &cache), None);
        cache
            .storage
            .get_mut(&address)
            .unwrap()
            .slots
            .insert(eviction, U256::from(101));
        assert_eq!(adjust(&mut state, &cache), None);
        cache
            .storage
            .get_mut(&address)
            .unwrap()
            .slots
            .insert(eviction, U256::from(100));
        assert_eq!(adjust(&mut state, &cache), Some(()));
        move_nonce(
            &mut delayed_conflicts,
            &mut delayed,
            &cache,
            unassigned,
            U256::from(to),
            &env,
        )
        .unwrap();
        assert_eq!(delayed, state);
        // A worker with no original reservation cannot mask any prior reads.
        assert_eq!(delayed_conflicts.len(), 4);
        assert_eq!(conflicts.len(), 2);
        assert_eq!(conflicts[0].key, nonce.expiring_nonce_seen[hash].slot());
        assert_eq!(conflicts[1].key, eviction);
        let slots = &state.account_changes_for(&address).unwrap().storage.slots;
        assert_eq!(slots.len(), 4);
        assert_eq!(slots[&slot].value.original, U256::from_be_bytes(victim.0));
        assert_eq!(slots[&slot].value.current, U256::from_be_bytes(hash.0));
        assert_eq!(slots[&eviction].value.current, U256::ZERO);
        assert_eq!(slots[&pointer].value.current, U256::ZERO);
        assert_eq!(
            slots[&nonce.expiring_nonce_seen[hash].slot()].value.current,
            U256::from(110)
        );
    }
}
