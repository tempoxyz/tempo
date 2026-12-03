//! TIP-20: a token's supply and supply cap, its role-gated calls, and the balances and supply a step
//! wrote against the `Transfer` events it emitted, all read from its storage.

use alloy_primitives::{Address, Log, LogData, U256};
use alloy_sol_types::{SolEvent, SolType};
use tempo_precompiles::tip20::TIP20Token;
use tempo_primitives::is_tip20_prefix;

use crate::model::{Reader, Scope};

use tempo_contracts::precompiles::{
    IReceivePolicyGuard::{ClaimReceiptV1, TransferBlocked},
    ITIP20::{Burn, BurnAt, BurnBlocked, Mint},
    RECEIVE_POLICY_GUARD_ADDRESS,
};

pub use tempo_contracts::precompiles::ITIP20::{self, Transfer};

mod checks;
pub mod roles;

pub use checks::{CHECKS, DIFF_CHECKS, SUPPLY_BALANCES, SUPPLY_CAP, TRANSFER_EVENTS};
pub use roles::{ROLE_AUTHZ, Roles};

/// Checks the supply cap of each token the step wrote (each token the scope selects, for a state
/// checked on its own) and, when the step's calls were traced, the roles its committed privileged
/// calls into any token needed, as calls such as a pause and an unpause can leave its state as it
/// was.
pub(crate) fn check<R: Reader>(reader: &mut R, scope: &Scope<'_>) {
    let tokens: Vec<Address> = match scope.diff {
        Some(diff) => diff.contracts().filter(|&c| is_tip20_prefix(c)).collect(),
        None => scope
            .tokens
            .iter()
            .copied()
            .filter(|token| (scope.selected)(token))
            .collect(),
    };
    for token in tokens {
        let handler = TIP20Token::from_address_unchecked(token);
        if let (Some(supply), Some(supply_cap)) = (
            reader.read(&handler.total_supply),
            reader.read(&handler.supply_cap),
        ) {
            let ledger = Ledger {
                token,
                supply,
                supply_cap,
            };
            reader.run(CHECKS, &ledger);
        }
    }
    if let Some(diff) = scope.diff {
        for &token in scope.tokens {
            roles::check(reader, token, diff);
        }
    }
}

/// A token's supply and supply cap, as stored.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ledger {
    pub token: Address,
    pub supply: U256,
    pub supply_cap: U256,
}

/// What one of a token's `Transfer` events moved: `amount` from `from` to `to`, `None` being the
/// supply, which a mint comes from and a burn goes to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Move {
    from: Option<Address>,
    to: Option<Address>,
    amount: U256,
}

/// The `Transfer`s in a token's `logs`, in order. A `Transfer` from the zero address is a mint and
/// one to it a burn, except that one from and to it is a (-T3) mint to the zero address' balance or
/// a burn from it, which only the `Mint` or `Burn*` event to or from the zero address that follows
/// it, before the next `Transfer`, tells apart.
pub(crate) fn moves<'a>(logs: impl IntoIterator<Item = &'a Log>) -> Vec<Move> {
    let logs: Vec<&LogData> = logs.into_iter().map(|log| &log.data).collect();
    let account = |address: Address| (!address.is_zero()).then_some(address);
    logs.iter()
        .enumerate()
        .filter_map(|(i, log)| {
            let Transfer { from, to, amount } = transfer(log)?;
            let (from, to) = if from.is_zero() && to.is_zero() {
                logs[i + 1..]
                    .iter()
                    .take_while(|log| transfer(log).is_none())
                    .find_map(|log| {
                        if Mint::decode_log_data(log).is_ok_and(|e| e.to.is_zero()) {
                            Some((None, Some(Address::ZERO)))
                        } else if Burn::decode_log_data(log).is_ok_and(|e| e.from.is_zero())
                            || BurnBlocked::decode_log_data(log).is_ok_and(|e| e.from.is_zero())
                            || BurnAt::decode_log_data(log).is_ok_and(|e| e.from.is_zero())
                        {
                            Some((Some(Address::ZERO), None))
                        } else {
                            None
                        }
                    })
                    .unwrap_or((None, None))
            } else {
                (account(from), account(to))
            };
            Some(Move { from, to, amount })
        })
        .collect()
}

/// Decodes a `Transfer` event. Returns `None` for any other log, including
/// one with `Transfer`'s signature that does not decode.
pub fn transfer(log: &LogData) -> Option<Transfer> {
    // ABI decoding ignores trailing bytes, and `Transfer`'s data is one word.
    (log.data.len() == 32)
        .then(|| Transfer::decode_log_data(log).ok())
        .flatten()
}

/// Whether `logs` pay `amount` of `token` from `from` to `to`: a `Transfer` to it, or to the
/// receive policy guard with a `TransferBlocked` whose receipt holds it for `to`, which may be
/// virtual: the event's `receiver` is its resolved master.
pub(crate) fn pays(logs: &[Log], from: Address, to: Address, token: Address, amount: U256) -> bool {
    let transferred = |recipient: Address| {
        logs.iter().any(|log| {
            log.address == token
                && transfer(&log.data)
                    .is_some_and(|t| (t.from, t.to, t.amount) == (from, recipient, amount))
        })
    };
    transferred(to)
        || transferred(RECEIVE_POLICY_GUARD_ADDRESS)
            && logs.iter().any(|log| {
                log.address == RECEIVE_POLICY_GUARD_ADDRESS
                    && TransferBlocked::decode_log_data(&log.data).is_ok_and(|b| {
                        (b.token, b.amount) == (token, amount)
                            && ClaimReceiptV1::abi_decode(&b.receipt)
                                .is_ok_and(|r| r.recipient == to)
                    })
            })
}

/// What `from` sent `to` of `token` in `logs`: its transfers to it, plus those the receive policy
/// guard holds for it, each receipt counted only against an earlier transfer to the guard that
/// funds it.
pub(crate) fn received(logs: &[Log], from: Address, to: Address, token: Address) -> U256 {
    let mut sum = U256::ZERO;
    let mut funded = Vec::new();
    for log in logs {
        if log.address == token
            && let Some(t) = transfer(&log.data)
            && t.from == from
        {
            if t.to == to {
                sum = sum.saturating_add(t.amount);
            } else if t.to == RECEIVE_POLICY_GUARD_ADDRESS {
                funded.push(t.amount);
            }
        } else if log.address == RECEIVE_POLICY_GUARD_ADDRESS
            && let Ok(b) = TransferBlocked::decode_log_data(&log.data)
            && b.token == token
            && ClaimReceiptV1::abi_decode(&b.receipt)
                .is_ok_and(|r| (r.originator, r.recipient) == (from, to))
            && let Some(i) = funded.iter().position(|&amount| amount == b.amount)
        {
            sum = sum.saturating_add(funded.swap_remove(i));
        }
    }
    sum
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::{cell::RefCell, iter};

    use alloy_primitives::address;
    use invariants_core::{Effects, SlotChange};
    use tempo_precompiles::{storage::slot_keys, tip20::TIP20Token};
    use test_case::test_case;

    use crate::{Ran, Report, storage::Diff, tx};

    const TOKEN: Address = address!("0x20C0000000000000000000000000000000000000");
    const HOLDER: Address = address!("0x0000000000000000000000000000000000001234");
    const OTHER: Address = address!("0x0000000000000000000000000000000000005678");

    fn log(event: &impl SolEvent) -> Log {
        Log {
            address: TOKEN,
            data: event.encode_log_data(),
        }
    }

    fn transfer(from: Address, to: Address, amount: u64) -> Transfer {
        Transfer {
            from,
            to,
            amount: U256::from(amount),
        }
    }

    /// A step that emitted `logs` and moved `TOKEN`'s supply and the `balances` from 10 by the
    /// amounts given, in a transaction when `tx`.
    fn diff(tx: bool, logs: Vec<Log>, supply: i64, balances: &[(Address, i64)]) -> Diff {
        let token = TIP20Token::from_address_unchecked(TOKEN);
        let keys = RefCell::default();
        let changes = slot_keys::record(&keys, || {
            iter::once((token.total_supply.slot(), supply))
                .chain(
                    balances
                        .iter()
                        .map(|&(holder, by)| (token.balances[holder].slot(), by)),
                )
                .filter(|(_, by)| *by != 0)
                .map(|(slot, by)| SlotChange {
                    address: TOKEN,
                    slot,
                    before: U256::from(10),
                    after: U256::from(10u64.checked_add_signed(by).unwrap()),
                })
                .collect()
        });
        let ran = if tx {
            Ran::Tx(tx::tests::tx(21_000, 21_000))
        } else {
            Ran::PostBlock
        };
        let effects = Effects {
            changes,
            logs,
            calls: None,
            ran,
        };
        Diff::new(effects, &keys.into_inner(), |_| true)
    }

    /// (armed, fired) of the diff check `id` on `diff`.
    fn judged(id: &str, diff: &Diff) -> (u64, u64) {
        let mut report = Report::default();
        report.run(DIFF_CHECKS, diff, None);
        let counts = report.counts[id];
        (counts.armed, counts.fired)
    }

    #[test_case(true, vec![log(&transfer(Address::ZERO, HOLDER, 4)), log(&Mint { to: HOLDER, amount: U256::from(4) }), log(&transfer(HOLDER, Address::ZERO, 3)), log(&Burn { from: HOLDER, amount: U256::from(3) })], 1, &[(HOLDER, 1)] => (1, 0) ; "mint burn")]
    #[test_case(true, vec![log(&transfer(HOLDER, OTHER, 3))], 0, &[(HOLDER, -3), (OTHER, 3)] => (1, 0) ; "transfer")]
    #[test_case(true, vec![], 0, &[(HOLDER, -3), (OTHER, 3)] => (1, 1) ; "transfer without event")]
    #[test_case(true, vec![log(&transfer(HOLDER, OTHER, 3))], 0, &[] => (1, 1) ; "event without transfer")]
    #[test_case(true, vec![log(&transfer(HOLDER, OTHER, 3))], 0, &[(HOLDER, -3), (OTHER, 2)] => (1, 1) ; "wrong amount")]
    #[test_case(true, vec![log(&transfer(Address::ZERO, HOLDER, 4))], 3, &[(HOLDER, 4)] => (1, 1) ; "wrong supply")]
    #[test_case(true, vec![log(&transfer(Address::ZERO, Address::ZERO, 1)), log(&Mint { to: Address::ZERO, amount: U256::from(1) })], 1, &[(Address::ZERO, 1)] => (1, 0) ; "mint to zero")]
    #[test_case(true, vec![log(&transfer(Address::ZERO, Address::ZERO, 2)), log(&Burn { from: Address::ZERO, amount: U256::from(2) })], -2, &[(Address::ZERO, -2)] => (1, 0) ; "burn from zero")]
    #[test_case(true, vec![log(&transfer(Address::ZERO, Address::ZERO, 2)), log(&BurnBlocked { from: Address::ZERO, amount: U256::from(2) })], -2, &[(Address::ZERO, -2)] => (1, 0) ; "burn blocked from zero")]
    #[test_case(true, vec![log(&transfer(Address::ZERO, Address::ZERO, 2)), log(&BurnAt { burner: HOLDER, from: Address::ZERO, amount: U256::from(2) })], -2, &[(Address::ZERO, -2)] => (1, 0) ; "burn at from zero")]
    // The `Mint` belongs to the second `Transfer`, so the first stays a plain one.
    #[test_case(true, vec![log(&transfer(Address::ZERO, Address::ZERO, 1)), log(&transfer(Address::ZERO, HOLDER, 1)), log(&Mint { to: Address::ZERO, amount: U256::from(1) })], 1, &[(HOLDER, 1)] => (1, 0) ; "mint after zero transfer")]
    #[test_case(true, vec![log(&transfer(OTHER, HOLDER, 10)), log(&transfer(HOLDER, OTHER, 13))], 0, &[(HOLDER, -3), (OTHER, 3)] => (1, 0) ; "credit before debit")]
    #[test_case(true, vec![log(&transfer(HOLDER, OTHER, 13)), log(&transfer(OTHER, HOLDER, 10))], 0, &[(HOLDER, -3), (OTHER, 3)] => (1, 1) ; "debit overdraws before credit")]
    #[test_case(true, vec![log(&transfer(HOLDER, Address::ZERO, 10)), log(&transfer(Address::ZERO, HOLDER, 2)), log(&transfer(OTHER, Address::ZERO, 2))], -10, &[(HOLDER, -8), (OTHER, -2)] => (1, 0) ; "mint before burn")]
    #[test_case(true, vec![log(&transfer(HOLDER, Address::ZERO, 10)), log(&transfer(OTHER, Address::ZERO, 2)), log(&transfer(Address::ZERO, HOLDER, 2))], -10, &[(HOLDER, -8), (OTHER, -2)] => (1, 1) ; "burn below zero supply before mint")]
    #[test_case(true, vec![log(&Transfer { from: Address::ZERO, to: HOLDER, amount: U256::MAX }), log(&Transfer { from: HOLDER, to: Address::ZERO, amount: U256::MAX - U256::ONE })], 1, &[(HOLDER, 1)] => (1, 1) ; "mint above max")]
    // An unchanged balance has no value to replay from, so only its net counts.
    #[test_case(true, vec![log(&transfer(HOLDER, OTHER, 13)), log(&transfer(OTHER, HOLDER, 13))], 0, &[] => (1, 0) ; "unchanged balances")]
    #[test_case(true, vec![log(&ITIP20::Approval { owner: HOLDER, spender: OTHER, amount: U256::from(3) })], 0, &[] => (0, 0) ; "approval")]
    #[test_case(false, vec![], 0, &[(HOLDER, -3), (OTHER, 3)] => (0, 0) ; "system step")]
    fn balances_and_supply_move_by_their_events(
        tx: bool,
        logs: Vec<Log>,
        supply: i64,
        balances: &[(Address, i64)],
    ) -> (u64, u64) {
        judged(TRANSFER_EVENTS, &diff(tx, logs, supply, balances))
    }

    /// (armed, fired) when the supply moves by `supply` and `HOLDER`'s balance by `balance`.
    #[test_case(0, 0 => (0, 0))]
    #[test_case(5, 5 => (1, 0))]
    #[test_case(5, 4 => (1, 1))]
    #[test_case(0, 4 => (1, 1))]
    fn the_supply_moves_by_the_balances_moves(supply: i64, balance: i64) -> (u64, u64) {
        judged(
            SUPPLY_BALANCES,
            &diff(false, Vec::new(), supply, &[(HOLDER, balance)]),
        )
    }
}
