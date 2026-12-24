//! Protocol fee hooks of one transaction, read from the storage actions it recorded.
//!
//! The handler marks where each fee hook starts and ends. Application writes may touch the same
//! slots, and fee paths outside these hooks are not tracked.

use alloy_primitives::{Address, U256};
use tempo_contracts::precompiles::{ACCOUNT_KEYCHAIN_ADDRESS, TIP_FEE_MANAGER_ADDRESS};
use tempo_precompiles::{
    storage::{FeeHook, StorageAction, StorageKey},
    tip_fee_manager::amm::{Pool, compute_amount_out},
    tip20::tip20_slots,
};

/// The post-transaction fee hook, if it returned, with the pre-transaction charge it settles.
pub(super) struct PostTxFee<'a> {
    /// Account the fee is charged to.
    pub(super) payer: Address,
    /// Token the fee is paid in.
    pub(super) token: Address,
    /// The most the pre-transaction hook charged.
    pub(super) max: U256,
    /// What the fee came to after the refund.
    pub(super) charged: U256,
    /// Index of its fee transfer log.
    pub(super) log: usize,
    /// Actions recorded by its pre-transaction hook, in order.
    pub(super) pre_actions: &'a [StorageAction],
    /// Actions recorded by its post-transaction hook, in order.
    pub(super) actions: &'a [StorageAction],
}

/// The fee hooks in `actions` that returned, with the marker that started each and the actions it
/// recorded, in order. A hook that failed has no end marker and is skipped.
fn fee_hooks(actions: &[StorageAction]) -> impl Iterator<Item = (FeeHook, &[StorageAction])> {
    actions.iter().enumerate().filter_map(|(at, action)| {
        let StorageAction::Marker(start @ (FeeHook::PreTx { .. } | FeeHook::PostTx { .. })) =
            *action
        else {
            return None;
        };
        let rest = &actions[at + 1..];
        let end = rest
            .iter()
            .position(|action| matches!(action, StorageAction::Marker(_)))?;
        matches!(rest[end], StorageAction::Marker(FeeHook::End)).then(|| (start, &rest[..end]))
    })
}

/// The post-transaction fee hook, if both fee hooks returned.
pub(super) fn post_tx_fee(actions: &[StorageAction]) -> Option<PostTxFee<'_>> {
    let mut hooks = fee_hooks(actions);
    let (
        FeeHook::PreTx {
            payer,
            token,
            amount,
        },
        pre_actions,
    ) = hooks.next()?
    else {
        return None;
    };
    let (FeeHook::PostTx { refund, log }, post_actions) = hooks.next()? else {
        return None;
    };
    Some(PostTxFee {
        payer,
        token,
        max: amount,
        charged: amount.checked_sub(refund)?,
        log,
        pre_actions,
        actions: post_actions,
    })
}

/// Whether a fee hook wrote `slot` of `address`.
pub(super) fn fee_wrote(actions: &[StorageAction], address: Address, slot: U256) -> bool {
    fee_hooks(actions).any(|(_, actions)| {
        actions
            .iter()
            .any(|action| written_slot(action) == Some((address, slot)))
    })
}

/// The slot a write action changes. `None` for reads, checks and markers.
fn written_slot(action: &StorageAction) -> Option<(Address, U256)> {
    match *action {
        StorageAction::Sstore(_, key, ..)
        | StorageAction::Sinc(_, key, ..)
        | StorageAction::Sdec(_, key, ..)
        | StorageAction::FeeAmmSwap(key, ..) => Some((action.address(), key)),
        StorageAction::Sload(..)
        | StorageAction::FeeTokenBalanceCheck(..)
        | StorageAction::FeeAmmLiquidityCheck(..)
        | StorageAction::ConfigCommitment(..)
        | StorageAction::Marker(_) => None,
    }
}

/// Derives a slot's entry and exit values across all completed fee hooks in `actions`.
pub(super) fn fee_hooks_slot_change(
    actions: &[StorageAction],
    address: Address,
    slot: U256,
) -> Option<(U256, U256)> {
    fee_hook_slot_change(fee_hooks(actions).flat_map(|(_, a)| a), address, slot)
}

/// Allows missing post-hook writes for zero-refund balances and account-keychain pre-hook slots.
pub(super) fn post_tx_fee_slot_change(
    fee: &PostTxFee<'_>,
    address: Address,
    slot: U256,
    no_write_value: U256,
) -> Option<(U256, U256)> {
    if fee
        .actions
        .iter()
        .any(|action| written_slot(action) == Some((address, slot)))
    {
        fee_hook_slot_change(fee.actions, address, slot)
    } else {
        let balance_slot = address == fee.token
            && (slot == fee.payer.mapping_slot(tip20_slots::BALANCES)
                || slot == TIP_FEE_MANAGER_ADDRESS.mapping_slot(tip20_slots::BALANCES));
        let spending_limit_slot = address == ACCOUNT_KEYCHAIN_ADDRESS
            && fee
                .pre_actions
                .iter()
                .any(|action| written_slot(action) == Some((address, slot)));
        (fee.max == fee.charged && (balance_slot || spending_limit_slot))
            .then_some((no_write_value, no_write_value))
    }
}

/// Derives a slot's entry and exit values from ordered writes.
/// Rejects discontinuous writes rather than attributing them to fees.
fn fee_hook_slot_change<'a>(
    actions: impl IntoIterator<Item = &'a StorageAction>,
    address: Address,
    slot: U256,
) -> Option<(U256, U256)> {
    let mut change: Option<(U256, U256)> = None;
    for action in actions {
        if written_slot(action) != Some((address, slot)) {
            continue;
        }
        let (before, after) = match *action {
            StorageAction::Sstore(_, _, before, after) => (before, after),
            StorageAction::Sinc(_, _, before, delta) => (before, before.checked_add(delta)?),
            StorageAction::Sdec(_, _, before, delta) => (before, before.checked_sub(delta)?),
            StorageAction::FeeAmmSwap(_, before, amount_in) => {
                let mut pool = Pool::decode_from_slot(before);
                pool.apply_swap(amount_in, compute_amount_out(amount_in).ok()?)
                    .ok()?;
                (before, pool.encode_to_slot().ok()?)
            }
            _ => continue,
        };
        let initial = match change {
            Some((initial, current)) if current == before => initial,
            Some(_) => return None,
            None => before,
        };
        change = Some((initial, after));
    }
    change
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempo_contracts::precompiles::TIP_FEE_MANAGER_ADDRESS;

    #[test]
    fn fee_hook_writes_require_continuity() {
        let address = Address::repeat_byte(1);
        let slot = U256::from(2);
        let actions = [
            StorageAction::Sinc(address, slot, U256::from(10), U256::from(5)),
            StorageAction::Sdec(address, slot, U256::from(15), U256::from(2)),
        ];
        assert_eq!(
            fee_hook_slot_change(&actions, address, slot),
            Some((U256::from(10), U256::from(13)))
        );
        assert_eq!(fee_hook_slot_change(&actions, address, U256::from(3)), None);
        let bad = [
            actions[0],
            StorageAction::Sdec(address, slot, U256::from(14), U256::from(2)),
        ];
        assert_eq!(fee_hook_slot_change(&bad, address, slot), None);
    }

    #[test]
    fn fee_hook_swap_uses_the_packed_pool_transition() {
        let pool = Pool {
            reserve_user_token: 100,
            reserve_validator_token: 200,
        };
        let old = pool.encode_to_slot().unwrap();
        let slot = U256::from(2);
        let amount = U256::from(10);
        let mut expected = pool;
        expected
            .apply_swap(amount, compute_amount_out(amount).unwrap())
            .unwrap();
        assert_eq!(
            fee_hook_slot_change(
                &[StorageAction::FeeAmmSwap(slot, old, amount)],
                TIP_FEE_MANAGER_ADDRESS,
                slot,
            ),
            Some((old, expected.encode_to_slot().unwrap()))
        );
    }

    #[test]
    fn missing_post_fee_write_requires_zero_refund_balance_slot() {
        let actions = [];
        let payer = Address::repeat_byte(1);
        let token = Address::repeat_byte(2);
        let fee = |charged| PostTxFee {
            payer,
            token,
            max: U256::from(10),
            charged,
            log: 0,
            pre_actions: &actions,
            actions: &actions,
        };
        assert_eq!(
            post_tx_fee_slot_change(
                &fee(U256::from(10)),
                token,
                payer.mapping_slot(tip20_slots::BALANCES),
                U256::from(7)
            ),
            Some((U256::from(7), U256::from(7)))
        );
        assert_eq!(
            post_tx_fee_slot_change(
                &fee(U256::from(10)),
                token,
                TIP_FEE_MANAGER_ADDRESS.mapping_slot(tip20_slots::BALANCES),
                U256::from(7)
            ),
            Some((U256::from(7), U256::from(7)))
        );
        assert_eq!(
            post_tx_fee_slot_change(
                &fee(U256::from(10)),
                TIP_FEE_MANAGER_ADDRESS,
                U256::ZERO,
                U256::from(7)
            ),
            None
        );
        assert_eq!(
            post_tx_fee_slot_change(
                &fee(U256::from(9)),
                token,
                payer.mapping_slot(tip20_slots::BALANCES),
                U256::from(7)
            ),
            None
        );
    }

    #[test]
    fn missing_zero_refund_spending_limit_write_is_identity() {
        let payer = Address::repeat_byte(1);
        let token = Address::repeat_byte(2);
        let slot = U256::from(3);
        let pre_actions = [StorageAction::Sstore(
            ACCOUNT_KEYCHAIN_ADDRESS,
            slot,
            U256::from(100),
            U256::from(90),
        )];
        let fee = PostTxFee {
            payer,
            token,
            max: U256::from(10),
            charged: U256::from(10),
            log: 0,
            pre_actions: &pre_actions,
            actions: &[],
        };

        assert_eq!(
            post_tx_fee_slot_change(&fee, ACCOUNT_KEYCHAIN_ADDRESS, slot, U256::from(90)),
            Some((U256::from(90), U256::from(90)))
        );
        assert_eq!(
            post_tx_fee_slot_change(
                &fee,
                ACCOUNT_KEYCHAIN_ADDRESS,
                slot + U256::ONE,
                U256::from(90)
            ),
            None
        );
    }

    #[test]
    fn hooks_are_the_actions_between_their_markers() {
        let address = Address::repeat_byte(1);
        let write =
            |slot: u64| StorageAction::Sstore(address, U256::from(slot), U256::ZERO, U256::ONE);
        let actions = [
            StorageAction::Marker(FeeHook::PreTx {
                payer: address,
                token: address,
                amount: U256::from(10),
            }),
            write(1),
            StorageAction::Marker(FeeHook::End),
            write(2),
            StorageAction::Marker(FeeHook::PostTx {
                refund: U256::from(3),
                log: 3,
            }),
            write(3),
            StorageAction::Marker(FeeHook::End),
        ];
        let post = post_tx_fee(&actions).unwrap();
        assert_eq!(
            (post.payer, post.max, post.charged, post.log),
            (address, U256::from(10), U256::from(7), 3)
        );
        assert_eq!(post.actions, &[write(3)]);
        assert_eq!(
            [1, 2, 3].map(|slot| fee_wrote(&actions, address, U256::from(slot))),
            [true, false, true],
            "slot 2 is written by the call"
        );

        // A hook that failed has no end marker and counts for nothing.
        let failed = &actions[..6];
        assert!(post_tx_fee(failed).is_none());
        assert_eq!(
            [1, 3].map(|slot| fee_wrote(failed, address, U256::from(slot))),
            [true, false]
        );
    }
}
