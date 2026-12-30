//! Converts authenticated TIP-20 movements into account-ledger effects.

use alloy_primitives::U256;

use super::{AccountKey, BalanceChange, Effect, LiabilityKind};
use crate::{
    l1::{L1BlockEvidence, L1PortalEvent},
    l2::{
        DepositResult, L2BlockEvidence, L2BridgeAction, TokenTransfer, WithdrawalBounceBackStatus,
        WithdrawalOrigin,
    },
};

/// Convert canonical transfers after their protocol provenance has been authenticated.
fn from_transfers(transfers: impl IntoIterator<Item = TokenTransfer>) -> Vec<Effect> {
    let mut effects = Vec::new();
    for transfer in transfers {
        if transfer.amount.is_zero() || transfer.from == transfer.to {
            continue;
        }
        if !transfer.from.is_zero() {
            effects.push(Effect::Account {
                key: AccountKey::new(transfer.token, transfer.from),
                change: BalanceChange::Debit(transfer.amount),
            });
        }
        if !transfer.to.is_zero() {
            effects.push(Effect::Account {
                key: AccountKey::new(transfer.token, transfer.to),
                change: BalanceChange::Credit(transfer.amount),
            });
        }
    }
    effects
}

/// Derive liability changes from one authenticated Tempo block.
pub(crate) fn from_tempo(block: &L1BlockEvidence) -> Vec<Effect> {
    from_tempo_events(block.portal_events())
}

/// Derive liability changes from authenticated Tempo Portal events.
fn from_tempo_events<'a>(events: impl IntoIterator<Item = &'a L1PortalEvent>) -> Vec<Effect> {
    let mut effects = Vec::new();
    for event in events {
        match *event {
            L1PortalEvent::TokenEnabled { token } => {
                effects.push(Effect::EnableToken(token));
            }
            L1PortalEvent::DepositMade {
                token, net_amount, ..
            } => effects.push(Effect::Liability {
                token,
                kind: LiabilityKind::Deposit,
                change: BalanceChange::Credit(U256::from(net_amount)),
            }),
            L1PortalEvent::WithdrawalProcessed {
                token,
                amount,
                callback_success: true,
                ..
            } => {
                effects.push(Effect::Liability {
                    token,
                    kind: LiabilityKind::Withdrawal,
                    change: BalanceChange::Debit(U256::from(amount)),
                });
            }
            L1PortalEvent::DepositBounceBack {
                token,
                amount,
                bounceback_fee,
            } => effects.push(Effect::Liability {
                token,
                kind: LiabilityKind::Deposit,
                change: BalanceChange::Debit(U256::from(amount) + U256::from(bounceback_fee)),
            }),
            L1PortalEvent::DepositBounceBackPending {
                token,
                amount,
                bounceback_fee,
            } => {
                effects.push(Effect::Liability {
                    token,
                    kind: LiabilityKind::Deposit,
                    change: BalanceChange::Debit(U256::from(amount) + U256::from(bounceback_fee)),
                });
                effects.push(Effect::Liability {
                    token,
                    kind: LiabilityKind::TempoRefund,
                    change: BalanceChange::Credit(U256::from(amount)),
                });
            }
            L1PortalEvent::RefundClaimed { amount: 0, .. } => {}
            L1PortalEvent::RefundClaimed { token, amount, .. } => {
                effects.push(Effect::Liability {
                    token,
                    kind: LiabilityKind::TempoRefund,
                    change: BalanceChange::Debit(U256::from(amount)),
                });
            }
            L1PortalEvent::WithdrawalBounceBack { token, amount } => {
                let amount = U256::from(amount);
                effects.push(Effect::Liability {
                    token,
                    kind: LiabilityKind::Withdrawal,
                    change: BalanceChange::Debit(amount),
                });
                effects.push(Effect::Liability {
                    token,
                    kind: LiabilityKind::ZoneRefund,
                    change: BalanceChange::Credit(amount),
                });
            }
            L1PortalEvent::WithdrawalProcessed { .. } => {}
            L1PortalEvent::DistributionQueued {
                payout_token,
                funding,
            } => {
                // A cancellation without a payout names no payout token.
                if !funding.is_zero() {
                    effects.push(Effect::Liability {
                        token: payout_token,
                        kind: LiabilityKind::Deposit,
                        change: BalanceChange::Credit(funding),
                    });
                }
            }
            L1PortalEvent::IssuerPayout {
                token,
                amount,
                paid,
            } => {
                let amount = U256::from(amount);
                effects.push(Effect::Liability {
                    token,
                    kind: LiabilityKind::Deposit,
                    change: BalanceChange::Debit(amount),
                });
                if !paid {
                    effects.push(Effect::Liability {
                        token,
                        kind: LiabilityKind::TempoRefund,
                        change: BalanceChange::Credit(amount),
                    });
                }
            }
        }
    }
    effects
}

/// Derive account and liability changes from authenticated Zone evidence.
pub(crate) fn from_zone(block: &L2BlockEvidence) -> Vec<Effect> {
    let mut effects = from_transfers(block.token_transfers());
    effects.extend(from_zone_actions(block.bridge_actions()));
    effects
}

/// Derive liability changes from authenticated Zone actions.
///
/// What the Zone sends back itself is a deposit liability until the Portal pays it: a failed
/// deposit never stops being one, and everything else turns into one here.
fn from_zone_actions<'a>(actions: impl Iterator<Item = &'a L2BridgeAction>) -> Vec<Effect> {
    let mut effects = Vec::new();
    for action in actions {
        match *action {
            L2BridgeAction::Deposit {
                token,
                amount,
                result: DepositResult::Processed { .. },
            } => effects.push(Effect::Liability {
                token,
                kind: LiabilityKind::Deposit,
                change: BalanceChange::Debit(amount),
            }),
            L2BridgeAction::WithdrawalRequested {
                origin: WithdrawalOrigin::User { .. },
                token,
                principal,
                ..
            } => effects.push(Effect::Liability {
                token,
                kind: LiabilityKind::Withdrawal,
                change: BalanceChange::Credit(principal),
            }),
            L2BridgeAction::WithdrawalBounceBack {
                token,
                amount,
                status: WithdrawalBounceBackStatus::Processed,
                ..
            } => {
                effects.push(Effect::Liability {
                    token,
                    kind: LiabilityKind::ZoneRefund,
                    change: BalanceChange::Debit(amount),
                });
            }
            L2BridgeAction::RefundClaimed { token, amount, .. } => {
                effects.push(Effect::Liability {
                    token,
                    kind: LiabilityKind::ZoneRefund,
                    change: BalanceChange::Debit(amount),
                });
            }
            L2BridgeAction::RefundWithdrawn { token, amount } => effects.extend([
                Effect::Liability {
                    token,
                    kind: LiabilityKind::ZoneRefund,
                    change: BalanceChange::Debit(amount),
                },
                Effect::Liability {
                    token,
                    kind: LiabilityKind::Deposit,
                    change: BalanceChange::Credit(amount),
                },
            ]),
            L2BridgeAction::DistributionApplied {
                asset,
                payout_token,
                kept,
                returned,
            } => {
                if !kept.is_zero() {
                    effects.push(Effect::Liability {
                        token: payout_token,
                        kind: LiabilityKind::Deposit,
                        change: BalanceChange::Debit(kept),
                    });
                }
                if !returned.is_zero() {
                    effects.extend([
                        Effect::CancelAsset {
                            token: asset,
                            supply: returned,
                        },
                        Effect::Liability {
                            token: asset,
                            kind: LiabilityKind::Deposit,
                            change: BalanceChange::Credit(returned),
                        },
                    ]);
                }
            }
            L2BridgeAction::ForcedWithdrawalApplied {
                asset,
                debited,
                parked,
            } => {
                if !debited.is_zero() {
                    effects.extend([
                        Effect::Liability {
                            token: asset,
                            kind: LiabilityKind::ZoneRefund,
                            change: BalanceChange::Debit(parked),
                        },
                        Effect::Liability {
                            token: asset,
                            kind: LiabilityKind::Deposit,
                            change: BalanceChange::Credit(debited),
                        },
                    ]);
                }
            }
            L2BridgeAction::Deposit { .. }
            | L2BridgeAction::WithdrawalRequested { .. }
            | L2BridgeAction::WithdrawalBounceBack { .. } => {}
        }
    }
    effects
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy_primitives::{Address, B256};
    use tempo_contracts::zones::ZONE_ISSUER_ACTIONS_ADDRESS;
    use test_case::test_case;

    fn zone_effects(transfers: &[TokenTransfer], actions: &[L2BridgeAction]) -> Vec<Effect> {
        let mut effects = from_transfers(transfers.iter().copied());
        effects.extend(from_zone_actions(actions.iter()));
        effects
    }

    fn state_with_token(token: Address) -> crate::accounting::State {
        let mut state = crate::accounting::State::default();
        state.apply(&[Effect::EnableToken(token)]).unwrap();
        state
    }

    #[test]
    fn classifies_mints_burns_and_transfers() {
        let token = Address::repeat_byte(1);
        let alice = Address::repeat_byte(2);
        let bob = Address::repeat_byte(3);
        let amount = U256::from(10);

        assert_eq!(
            from_transfers([
                TokenTransfer {
                    token,
                    from: Address::ZERO,
                    to: alice,
                    amount,
                },
                TokenTransfer {
                    token,
                    from: alice,
                    to: Address::ZERO,
                    amount,
                },
                TokenTransfer {
                    token,
                    from: alice,
                    to: bob,
                    amount,
                },
            ]),
            vec![
                Effect::Account {
                    key: AccountKey::new(token, alice),
                    change: BalanceChange::Credit(amount),
                },
                Effect::Account {
                    key: AccountKey::new(token, alice),
                    change: BalanceChange::Debit(amount),
                },
                Effect::Account {
                    key: AccountKey::new(token, alice),
                    change: BalanceChange::Debit(amount),
                },
                Effect::Account {
                    key: AccountKey::new(token, bob),
                    change: BalanceChange::Credit(amount),
                },
            ]
        );
    }

    #[test]
    fn deposit_bounce_back_does_not_create_withdrawal_liability() {
        let action = L2BridgeAction::WithdrawalRequested {
            withdrawal_index: 0,
            origin: WithdrawalOrigin::DepositBounceBack,
            token: Address::repeat_byte(1),
            principal: U256::from(10),
            fee: U256::ZERO,
        };

        assert!(from_zone_actions([&action].into_iter()).is_empty());
    }

    #[test]
    fn failed_withdrawal_returns_through_zone_bounce_back() {
        let token = Address::repeat_byte(1);
        let recipient = Address::repeat_byte(2);
        let amount = U256::from(10);
        let mut state = state_with_token(token);
        state
            .apply(&[Effect::Liability {
                token,
                kind: LiabilityKind::Withdrawal,
                change: BalanceChange::Credit(amount),
            }])
            .unwrap();
        let enqueued = L1PortalEvent::WithdrawalBounceBack { token, amount: 10 };
        let failed = L1PortalEvent::WithdrawalProcessed {
            sender_tag: B256::ZERO,
            token,
            amount: 10,
            callback_success: false,
        };
        state
            .apply(&from_tempo_events([&enqueued, &failed]))
            .unwrap();
        let token_state = state.token(token).unwrap();
        assert_eq!(token_state.pending_withdrawals, U256::ZERO);
        assert_eq!(token_state.pending_zone_refunds, amount);
        assert_eq!(token_state.liability().unwrap(), amount);

        let bounce_back = L2BridgeAction::WithdrawalBounceBack {
            recipient,
            token,
            amount,
            status: WithdrawalBounceBackStatus::Processed,
        };
        state
            .apply(&zone_effects(
                &[TokenTransfer {
                    token,
                    from: Address::ZERO,
                    to: recipient,
                    amount,
                }],
                &[bounce_back],
            ))
            .unwrap();

        let token_state = state.token(token).unwrap();
        assert_eq!(token_state.pending_zone_refunds, U256::ZERO);
        assert_eq!(token_state.account_total, amount);
        assert_eq!(token_state.liability().unwrap(), amount);
        assert_eq!(
            state.account(AccountKey::new(token, recipient)),
            Some(amount)
        );
    }

    #[test]
    fn pending_zone_refund_stays_liability_until_claimed() {
        let token = Address::repeat_byte(1);
        let recipient = Address::repeat_byte(2);
        let amount = U256::from(10);
        let mut state = state_with_token(token);
        state
            .apply(&[Effect::Liability {
                token,
                kind: LiabilityKind::Withdrawal,
                change: BalanceChange::Credit(amount),
            }])
            .unwrap();
        let enqueued = L1PortalEvent::WithdrawalBounceBack { token, amount: 10 };
        let failed = L1PortalEvent::WithdrawalProcessed {
            sender_tag: B256::ZERO,
            token,
            amount: 10,
            callback_success: false,
        };
        state
            .apply(&from_tempo_events([&enqueued, &failed]))
            .unwrap();

        let pending = L2BridgeAction::WithdrawalBounceBack {
            recipient,
            token,
            amount,
            status: WithdrawalBounceBackStatus::Pending,
        };
        state
            .apply(&from_zone_actions([&pending].into_iter()))
            .unwrap();
        let token_state = state.token(token).unwrap();
        assert_eq!(token_state.pending_zone_refunds, amount);
        assert_eq!(token_state.liability().unwrap(), amount);

        let claimed = L2BridgeAction::RefundClaimed {
            recipient,
            token,
            amount,
        };
        state
            .apply(&zone_effects(
                &[TokenTransfer {
                    token,
                    from: Address::ZERO,
                    to: recipient,
                    amount,
                }],
                &[claimed],
            ))
            .unwrap();

        let token_state = state.token(token).unwrap();
        assert_eq!(token_state.pending_zone_refunds, U256::ZERO);
        assert_eq!(token_state.account_total, amount);
        assert_eq!(token_state.liability().unwrap(), amount);
    }

    #[test]
    fn tempo_refund_replaces_failed_deposit_liability_until_claimed() {
        let token = Address::repeat_byte(1);
        let amount = U256::from(10);
        let fee = U256::ONE;
        let mut state = crate::accounting::State::default();
        state
            .apply(&[
                Effect::EnableToken(token),
                Effect::Liability {
                    token,
                    kind: LiabilityKind::Deposit,
                    change: BalanceChange::Credit(amount + fee),
                },
            ])
            .unwrap();

        let pending = L1PortalEvent::DepositBounceBackPending {
            token,
            amount: 10,
            bounceback_fee: 1,
        };
        state.apply(&from_tempo_events([&pending])).unwrap();
        let token_state = state.token(token).unwrap();
        assert_eq!(token_state.pending_deposits, U256::ZERO);
        assert_eq!(token_state.pending_tempo_refunds, amount);
        assert_eq!(token_state.liability().unwrap(), amount);

        let claimed = L1PortalEvent::RefundClaimed { token, amount: 10 };
        state.apply(&from_tempo_events([&claimed])).unwrap();
        let token_state = state.token(token).unwrap();
        assert_eq!(token_state.pending_tempo_refunds, U256::ZERO);
        assert_eq!(token_state.liability().unwrap(), U256::ZERO);
    }

    const ASSET: Address = Address::repeat_byte(1);
    const PAYOUT: Address = Address::repeat_byte(2);
    const ALICE: Address = Address::repeat_byte(3);
    const BOB: Address = Address::repeat_byte(4);

    fn transfer(token: Address, from: Address, to: Address, amount: u64) -> TokenTransfer {
        TokenTransfer {
            token,
            from,
            to,
            amount: U256::from(amount),
        }
    }

    /// State in which Alice holds 60 and Bob 40 of `ASSET`, and nobody holds `PAYOUT`.
    fn state_with_holders() -> crate::accounting::State {
        let mut state = state_with_token(ASSET);
        let mut effects = vec![Effect::EnableToken(PAYOUT)];
        effects.extend(from_transfers([
            transfer(ASSET, Address::ZERO, ALICE, 60),
            transfer(ASSET, Address::ZERO, BOB, 40),
        ]));
        state.apply(&effects).unwrap();
        state
    }

    /// Applies the evidence of one Zone block and checks that `custody`, what the Portal holds after
    /// it, is exactly what it has to cover.
    fn verify_block(
        state: &mut crate::accounting::State,
        tempo: &[L1PortalEvent],
        transfers: &[TokenTransfer],
        actions: &[L2BridgeAction],
        custody: &[(Address, u64)],
    ) {
        let mut effects = from_tempo_events(tempo);
        effects.extend(zone_effects(transfers, actions));
        state.apply(&effects).unwrap();
        for &(token, custody) in custody {
            let custody = U256::from(custody);
            state.verify_portal_balances([(token, custody)]).unwrap();
            assert_eq!(state.token(token).unwrap().liability(), Ok(custody));
        }
    }

    // A deposit address that does not resolve fails without an event.
    #[test_case(true, true; "announced and paid")]
    #[test_case(true, false; "announced and parked")]
    #[test_case(false, true; "silent and paid")]
    #[test_case(false, false; "silent and parked")]
    fn failed_deposit_stays_covered_until_tempo_pays_it(announced: bool, paid: bool) {
        let mut state = state_with_token(ASSET);
        let amount = U256::from(10);
        let failed = L2BridgeAction::Deposit {
            token: ASSET,
            amount,
            result: DepositResult::Failed,
        };
        let returned = L2BridgeAction::WithdrawalRequested {
            withdrawal_index: 0,
            origin: WithdrawalOrigin::DepositBounceBack,
            token: ASSET,
            principal: amount,
            fee: U256::ZERO,
        };
        let deposited = L1PortalEvent::DepositMade {
            token: ASSET,
            net_amount: 10,
        };
        let actions = if announced {
            vec![returned, failed]
        } else {
            vec![returned]
        };
        verify_block(&mut state, &[deposited], &[], &actions, &[(ASSET, 10)]);

        if paid {
            let refund = L1PortalEvent::DepositBounceBack {
                token: ASSET,
                amount: 9,
                bounceback_fee: 1,
            };
            verify_block(&mut state, &[refund], &[], &[], &[(ASSET, 0)]);
        } else {
            let refund = L1PortalEvent::DepositBounceBackPending {
                token: ASSET,
                amount: 9,
                bounceback_fee: 1,
            };
            verify_block(&mut state, &[refund], &[], &[], &[(ASSET, 9)]);
            let claimed = L1PortalEvent::RefundClaimed {
                token: ASSET,
                amount: 9,
            };
            verify_block(&mut state, &[claimed], &[], &[], &[(ASSET, 0)]);
        }
    }

    #[test]
    fn distribution_funding_stays_covered_until_it_is_held_or_refunded() {
        let mut state = state_with_holders();
        let queued = L1PortalEvent::DistributionQueued {
            payout_token: PAYOUT,
            funding: U256::from(65),
        };
        // The Zone reaches the entry one block later.
        verify_block(
            &mut state,
            &[queued],
            &[],
            &[],
            &[(ASSET, 100), (PAYOUT, 65)],
        );
        let applied = L2BridgeAction::DistributionApplied {
            asset: ASSET,
            payout_token: PAYOUT,
            kept: U256::from(50),
            returned: U256::ZERO,
        };
        verify_block(
            &mut state,
            &[],
            &[transfer(
                PAYOUT,
                Address::ZERO,
                ZONE_ISSUER_ACTIONS_ADDRESS,
                50,
            )],
            &[applied],
            &[(ASSET, 100), (PAYOUT, 65)],
        );
        assert_eq!(
            state.token(PAYOUT).unwrap().pending_deposits,
            U256::from(15)
        );

        // The Portal pays a part of the refund and parks the rest.
        let payout = |amount, paid| L1PortalEvent::IssuerPayout {
            token: PAYOUT,
            amount,
            paid,
        };
        let claim = transfer(PAYOUT, ZONE_ISSUER_ACTIONS_ADDRESS, ALICE, 30);
        verify_block(
            &mut state,
            &[payout(10, true), payout(5, false)],
            &[claim],
            &[],
            &[(PAYOUT, 55)],
        );
        let claimed = L1PortalEvent::RefundClaimed {
            token: PAYOUT,
            amount: 5,
        };
        verify_block(&mut state, &[claimed], &[], &[], &[(PAYOUT, 50)]);
        assert_eq!(
            state.account(AccountKey::new(PAYOUT, ALICE)),
            Some(U256::from(30))
        );
    }

    #[test]
    fn cancelled_supply_stays_covered_until_it_is_back_on_tempo() {
        let mut state = state_with_holders();
        // A cancellation without a payout names no payout token.
        let queued = L1PortalEvent::DistributionQueued {
            payout_token: Address::ZERO,
            funding: U256::ZERO,
        };
        let applied = L2BridgeAction::DistributionApplied {
            asset: ASSET,
            payout_token: Address::ZERO,
            kept: U256::ZERO,
            returned: U256::from(110),
        };
        // A deposit in the same block came before the cancellation.
        let deposited = L1PortalEvent::DepositMade {
            token: ASSET,
            net_amount: 10,
        };
        let minted = L2BridgeAction::Deposit {
            token: ASSET,
            amount: U256::from(10),
            result: DepositResult::Processed { recipient: BOB },
        };
        verify_block(
            &mut state,
            &[deposited, queued],
            &[transfer(ASSET, Address::ZERO, BOB, 10)],
            &[minted, applied],
            &[(ASSET, 110)],
        );
        assert_eq!(state.accounts().count(), 0);
        assert_eq!(state.token(ASSET).unwrap().account_total, U256::ZERO);

        let paid = L1PortalEvent::IssuerPayout {
            token: ASSET,
            amount: 110,
            paid: true,
        };
        verify_block(&mut state, &[paid], &[], &[], &[(ASSET, 0)]);
    }

    #[test]
    fn forced_withdrawal_takes_the_balance_and_the_parked_refund() {
        let mut state = state_with_holders();
        state
            .apply(&[Effect::Liability {
                token: ASSET,
                kind: LiabilityKind::ZoneRefund,
                change: BalanceChange::Credit(U256::from(8)),
            }])
            .unwrap();
        let applied = L2BridgeAction::ForcedWithdrawalApplied {
            asset: ASSET,
            debited: U256::from(65),
            parked: U256::from(5),
        };
        verify_block(
            &mut state,
            &[],
            &[transfer(ASSET, ALICE, Address::ZERO, 60)],
            &[applied],
            &[(ASSET, 108)],
        );
        let token_state = state.token(ASSET).unwrap();
        assert_eq!(token_state.account_total, U256::from(40));
        assert_eq!(token_state.pending_zone_refunds, U256::from(3));

        let paid = L1PortalEvent::IssuerPayout {
            token: ASSET,
            amount: 65,
            paid: true,
        };
        verify_block(&mut state, &[paid], &[], &[], &[(ASSET, 43)]);

        // Nothing to take, also for a token that the Zone does not have.
        let nothing = L2BridgeAction::ForcedWithdrawalApplied {
            asset: Address::repeat_byte(9),
            debited: U256::ZERO,
            parked: U256::ZERO,
        };
        verify_block(&mut state, &[], &[], &[nothing], &[(ASSET, 43)]);
    }

    #[test]
    fn withdrawn_refund_stays_covered_until_tempo_pays_it() {
        let mut state = state_with_token(ASSET);
        let refund = U256::from(7);
        state
            .apply(&[Effect::Liability {
                token: ASSET,
                kind: LiabilityKind::ZoneRefund,
                change: BalanceChange::Credit(refund),
            }])
            .unwrap();
        let withdrawn = L2BridgeAction::RefundWithdrawn {
            token: ASSET,
            amount: refund,
        };
        verify_block(&mut state, &[], &[], &[withdrawn], &[(ASSET, 7)]);
        assert_eq!(state.token(ASSET).unwrap().pending_zone_refunds, U256::ZERO);

        let paid = L1PortalEvent::DepositBounceBack {
            token: ASSET,
            amount: 6,
            bounceback_fee: 1,
        };
        verify_block(&mut state, &[paid], &[], &[], &[(ASSET, 0)]);
    }

    #[test]
    fn handles_tempo_refunds_for_unknown_tokens_by_amount() {
        let token = Address::repeat_byte(1);
        let refund = |amount| L1PortalEvent::RefundClaimed { token, amount };
        let mut state = crate::accounting::State::default();

        let zero_refund = from_tempo_events([&refund(0)]);
        assert!(zero_refund.is_empty());
        state.apply(&zero_refund).unwrap();

        let nonzero_refund = from_tempo_events([&refund(1)]);
        assert_eq!(
            state.apply(&nonzero_refund),
            Err(crate::accounting::AccountingError::UnknownToken { token }),
        );
        assert_eq!(state, crate::accounting::State::default());
    }
}
