//! TIP-1126: the actions of token issuers in the deposit queue.

use super::*;

use alloy_primitives::{Log, uint};
use proptest::prelude::*;
use std::collections::HashMap;
use tempo_contracts::zones::{IZoneIssuerActions, IZoneOutbox, TEMPO_STATE_ADDRESS};
use tempo_precompiles::{
    TIP_FEE_MANAGER_ADDRESS,
    tip20::{PAUSE_ROLE, tip20_slots},
};
use test_case::test_case;

/// Number of queue entries the zone processed before the test.
const PROCESSED: u64 = 41;
/// Where the issuer receives tokens on Tempo.
const ISSUER: Address = Address::repeat_byte(0x15);
const LEDGER: Address = ZONE_ISSUER_ACTIONS_ADDRESS;
/// A token address that the zone has no token at.
const UNKNOWN: Address = address!("0x20c0000000000000000000000000000000001126");
pub(super) const ONE: U256 = uint!(1_000_000_000_000_000_000_U256);

/// A token that the inbox and the outbox can mint and burn, as after `enableToken`.
pub(super) fn bridged(name: &'static str, salt: u8) -> TIP20Setup {
    TIP20Setup::create(name, name, ALICE)
        .with_salt(B256::with_last_byte(salt))
        .with_issuer(ALICE)
        .with_issuer(ZONE_INBOX_ADDRESS)
        .with_issuer(ZONE_OUTBOX_ADDRESS)
}

/// A zone with pathUSD and the stock ACME, of which Alice holds 100 and Bob 50.
fn stock_zone(hardfork: TempoHardfork) -> eyre::Result<(ZoneEnv, Address)> {
    let mut env = ZoneSpec { hardfork, ..spec() }.apply()?;
    let acme = env.with_storage(|| -> tempo_precompiles::Result<_> {
        ZoneInbox::new().processed_deposit_number.write(PROCESSED)?;
        bridged("ACME", 1)
            .with_mint(ALICE, U256::from(100))
            .with_mint(BOB, U256::from(50))
            .apply()
    })?;
    env.write_portal(env.child_header.inner.number, |portal| {
        portal.deposit_count.write(PROCESSED)
    });
    Ok((env, acme.address()))
}

/// A payout of `rate` pathUSD for each unit of `asset`. A rate of zero names no payout token.
pub(super) fn distribution(asset: Address, rate: U256, funding: u64, cancel: bool) -> Distribution {
    Distribution {
        asset,
        payoutToken: if rate.is_zero() {
            Address::ZERO
        } else {
            PATH_USD_ADDRESS
        },
        rate,
        funding: U256::from(funding),
        cancelAsset: cancel,
        refundRecipient: ISSUER,
    }
}

pub(super) fn forced_withdrawal(
    asset: Address,
    account: Address,
    amount: U256,
) -> ForcedWithdrawal {
    ForcedWithdrawal {
        asset,
        account,
        amount,
        to: ISSUER,
    }
}

pub(super) fn queue_distribution(env: &ZoneEnv, distribution: Distribution) -> QueuedDeposit {
    env.queue_deposit(DepositType::Distribution, distribution)
}

pub(super) fn queue_forced_withdrawal(
    env: &ZoneEnv,
    withdrawal: ForcedWithdrawal,
) -> QueuedDeposit {
    env.queue_deposit(DepositType::ForcedWithdrawal, withdrawal)
}

/// Queues a withdrawal that failed on Tempo and comes back to `recipient`.
pub(super) fn queue_bounce_back(
    env: &mut ZoneEnv,
    token: Address,
    recipient: Address,
    amount: u128,
    nonce: u64,
) -> eyre::Result<QueuedDeposit> {
    env.with_storage(|| ZoneOutbox::new().seed_fallback_recipient(nonce, recipient))?;
    Ok(env.queue_deposit(
        DepositType::WithdrawalBounceBack,
        WithdrawalBounceBackDeposit {
            token,
            to: Address::left_padding_from(&nonce.to_be_bytes()),
            amount,
        },
    ))
}

/// Processes `entries` and returns the logs of the tokens, the outbox and the ledger.
fn process(env: &mut ZoneEnv, entries: Vec<QueuedDeposit>) -> eyre::Result<Vec<Log>> {
    let earlier = env.ctx.logs().len();
    let output = env.advance_tempo(entries, Vec::new(), Vec::new())?;
    assert!(output.is_success(), "{output:?}");
    Ok(env.ctx.logs()[earlier..]
        .iter()
        .filter(|log| log.address != ZONE_INBOX_ADDRESS && log.address != TEMPO_STATE_ADDRESS)
        .cloned()
        .collect())
}

fn log(address: Address, event: impl SolEvent) -> Log {
    Log {
        address,
        data: event.encode_log_data(),
    }
}

fn transfer(token: Address, from: Address, to: Address, amount: u64) -> Log {
    let amount = U256::from(amount);
    log(token, ITIP20::Transfer { from, to, amount })
}

fn burn(token: Address, from: Address, amount: u64) -> Log {
    let amount = U256::from(amount);
    log(token, ITIP20::Burn { from, amount })
}

/// A withdrawal that the zone itself asks for. `id` is zero for a deposit bounce-back.
fn withdrawal(index: u64, token: Address, to: Address, amount: u128, id: u64) -> Log {
    log(
        ZONE_OUTBOX_ADDRESS,
        IZoneOutbox::WithdrawalRequested {
            withdrawalIndex: index,
            sender: Address::ZERO,
            token,
            to,
            amount,
            fee: 0,
            memo: U256::from(id).into(),
            gasLimit: 0,
            fallbackNonce: 0,
            data: Bytes::new(),
            revealTo: Bytes::new(),
        },
    )
}

fn applied(id: u64, entry: &Distribution, rate: U256, supply: u64, refund: U256) -> Log {
    log(
        LEDGER,
        IZoneIssuerActions::DistributionApplied {
            id: U256::from(id),
            asset: entry.asset,
            payoutToken: entry.payoutToken,
            rate,
            supplyAtRecord: U256::from(supply),
            refund,
        },
    )
}

fn claimed(account: Address, asset: Address, amount: u64) -> Log {
    log(
        LEDGER,
        IZoneIssuerActions::DistributionClaimed {
            account,
            asset,
            payoutToken: PATH_USD_ADDRESS,
            amount: U256::from(amount),
        },
    )
}

fn withdrawn(id: u64, account: Address, asset: Address, debited: u64) -> Log {
    log(
        LEDGER,
        IZoneIssuerActions::ForcedWithdrawalApplied {
            account,
            asset,
            id: U256::from(id),
            debited: U256::from(debited),
        },
    )
}

fn parked(env: &mut ZoneEnv, token: Address, account: Address) -> eyre::Result<u128> {
    Ok(env.with_storage(|| ZoneInbox::new().withdrawal_bounce_backs[token][account].read())?)
}

fn supply(env: &mut ZoneEnv, token: Address) -> eyre::Result<U256> {
    Ok(env.with_storage(|| TIP20Token::from_address(token)?.total_supply())?)
}

fn pending(env: &mut ZoneEnv, asset: Address, account: Address) -> eyre::Result<U256> {
    Ok(env.with_storage(|| {
        ZoneIssuerActions::new().pending_distribution(asset, PATH_USD_ADDRESS, account)
    })?)
}

#[test]
fn a_distribution_returns_the_funding_the_zone_does_not_need() -> eyre::Result<()> {
    let (mut env, acme) = stock_zone(TempoHardfork::T17)?;
    let rate = ONE / U256::from(4);
    // Four times 37.5 for the 150 units in the zone, and the rest for units that are elsewhere.
    let exact = distribution(acme, rate, 100, false);
    let lowered = distribution(acme, ONE, 30, false);

    let entries = vec![
        queue_distribution(&env, exact.clone()),
        queue_distribution(&env, lowered.clone()),
    ];
    let logs = process(&mut env, entries)?;

    assert_eq!(
        logs,
        [
            transfer(PATH_USD_ADDRESS, Address::ZERO, LEDGER, 38),
            withdrawal(0, PATH_USD_ADDRESS, ISSUER, 62, PROCESSED + 1),
            applied(PROCESSED + 1, &exact, rate, 150, U256::from(62)),
            // No withdrawal if nothing is left. The event names the rate that was paid.
            transfer(PATH_USD_ADDRESS, Address::ZERO, LEDGER, 30),
            applied(
                PROCESSED + 2,
                &lowered,
                ONE / U256::from(5),
                150,
                U256::ZERO
            ),
        ]
    );
    assert_eq!(pending(&mut env, acme, ALICE)?, U256::from(45));
    Ok(())
}

#[test_case(ONE, 200, 150; "with a payout")]
#[test_case(U256::ZERO, 0, 0; "without a payout")]
fn a_cancelled_asset_goes_back_to_its_issuer(
    rate: U256,
    funding: u64,
    kept: u64,
) -> eyre::Result<()> {
    let (mut env, acme) = stock_zone(TempoHardfork::T17)?;
    let entry = distribution(acme, rate, funding, true);
    let queued = queue_distribution(&env, entry.clone());

    let logs = process(&mut env, vec![queued])?;

    let id = PROCESSED + 1;
    let mut expected = Vec::new();
    if kept != 0 {
        expected.push(transfer(PATH_USD_ADDRESS, Address::ZERO, LEDGER, kept));
        expected.push(withdrawal(0, PATH_USD_ADDRESS, ISSUER, 50, id));
    }
    expected.push(withdrawal(u64::from(kept != 0), acme, ISSUER, 150, id));
    let refund = U256::from(funding - kept);
    expected.push(applied(id, &entry, rate, 150, refund));
    assert_eq!(logs, expected);

    assert_eq!(supply(&mut env, acme)?, U256::ZERO);
    assert_eq!(pending(&mut env, acme, BOB)?, U256::from(kept / 3));
    Ok(())
}

/// The zone would stop for good if one of these made the call fail.
#[test_case(|entry, _| entry.asset = ALICE; "asset is no token")]
#[test_case(|entry, _| entry.asset = UNKNOWN; "asset is not in the zone")]
#[test_case(|entry, cancelled| entry.asset = cancelled; "asset is cancelled")]
#[test_case(|entry, _| entry.payoutToken = ALICE; "payout token is no token")]
#[test_case(|entry, _| entry.payoutToken = UNKNOWN; "payout token is not in the zone")]
#[test_case(|entry, cancelled| entry.payoutToken = cancelled; "payout token is cancelled")]
#[test_case(|entry, _| { entry.payoutToken = entry.asset; entry.cancelAsset = true }; "asset becomes itself")]
#[test_case(|entry, _| entry.rate = ONE * U256::from(2); "payout exceeds the supply cap")]
fn a_distribution_that_cannot_be_applied_is_refunded(
    break_entry: fn(&mut Distribution, Address),
) -> eyre::Result<()> {
    let (mut env, acme) = stock_zone(TempoHardfork::T17)?;
    let cancelled = env.with_storage(|| -> tempo_precompiles::Result<_> {
        // Only 200 more pathUSD fit under the supply cap.
        path_usd()
            .with_mint(BOB, U256::from(u128::MAX - 200))
            .apply()?;
        let token = bridged("OLD", 2).with_mint(BOB, U256::from(7)).apply()?;
        ZoneIssuerActions::new().apply_distribution(&distribution(
            token.address(),
            U256::ZERO,
            0,
            true,
        ))?;
        Ok(token.address())
    })?;
    let mut broken = distribution(acme, ONE, 500, false);
    break_entry(&mut broken, cancelled);
    let good = distribution(acme, ONE, 150, false);
    let entries = vec![
        queue_distribution(&env, broken.clone()),
        queue_distribution(&env, good.clone()),
    ];

    let logs = process(&mut env, entries)?;

    let id = PROCESSED + 1;
    assert_eq!(
        logs,
        [
            withdrawal(0, broken.payoutToken, ISSUER, 500, id),
            applied(id, &broken, broken.rate, 0, broken.funding),
            transfer(PATH_USD_ADDRESS, Address::ZERO, LEDGER, 150),
            applied(id + 1, &good, ONE, 150, U256::ZERO),
        ]
    );
    Ok(())
}

/// Whoever holds the asset at the entry's place in the queue is paid, whatever comes later in the
/// same block.
#[test]
fn the_queue_order_decides_who_is_paid() -> eyre::Result<()> {
    let (mut env, acme) = stock_zone(TempoHardfork::T17)?;
    let fixture = EncryptedDepositFixture::new();
    seed_encryption_key(&env, &fixture);
    let (deposit, decryption) = encrypted_deposit(&fixture, BOB, 100);
    let deposit = Deposit {
        token: acme,
        ..deposit
    };
    let entries = vec![
        env.queue_deposit(DepositType::Deposit, deposit.clone()),
        queue_distribution(&env, distribution(acme, ONE, 250, false)),
        env.queue_deposit(DepositType::Deposit, deposit),
        queue_forced_withdrawal(&env, forced_withdrawal(acme, ALICE, U256::MAX)),
        queue_distribution(&env, distribution(acme, ONE, 250, false)),
    ];

    let output = env.advance_tempo(entries, vec![decryption; 2], Vec::new())?;

    assert!(output.is_success(), "{output:?}");
    assert_eq!(env.balance(acme, BOB), U256::from(250));
    assert_eq!(pending(&mut env, acme, BOB)?, U256::from(150 + 250));
    // The issuer's withdrawal paid Alice before it took her stock.
    assert_eq!(env.balance(acme, ALICE), U256::ZERO);
    assert_eq!(env.balance(PATH_USD_ADDRESS, ALICE), U256::from(100));
    assert_eq!(pending(&mut env, acme, ALICE)?, U256::ZERO);
    Ok(())
}

/// Returns what was debited, the rest of the balance and the rest of the parked refunds of an
/// account with 100 tokens and 30 parked ones.
#[test_case(0 => (0, 100, 30); "nothing")]
#[test_case(60 => (60, 40, 30); "part of the balance")]
#[test_case(100 => (100, 0, 30); "whole balance")]
#[test_case(110 => (110, 0, 20); "balance and part of the refunds")]
#[test_case(130 => (130, 0, 0); "everything")]
#[test_case(u64::MAX => (130, 0, 0); "more than everything")]
fn a_forced_withdrawal_takes_the_balance_and_then_parked_refunds(amount: u64) -> (u64, u64, u128) {
    let (mut env, acme) = stock_zone(TempoHardfork::T17).unwrap();
    // Neither a pause nor the policy protects the account.
    env.with_storage(|| -> tempo_precompiles::Result<()> {
        ZoneInbox::new().withdrawal_bounce_backs[acme][ALICE].write(30)?;
        let mut token = TIP20Token::from_address(acme)?;
        token.change_transfer_policy_id(
            ALICE,
            ITIP20::changeTransferPolicyIdCall {
                newPolicyId: REJECT_ALL_POLICY_ID,
            },
        )?;
        token.grant_role_internal(ALICE, PAUSE_ROLE)?;
        token.pause(ALICE, ITIP20::pauseCall {})
    })
    .unwrap();
    let entry = queue_forced_withdrawal(&env, forced_withdrawal(acme, ALICE, U256::from(amount)));

    let logs = process(&mut env, vec![entry]).unwrap();

    let id = PROCESSED + 1;
    let burned = amount.min(100);
    let balance = env.balance(acme, ALICE).to();
    assert_eq!(supply(&mut env, acme).unwrap(), U256::from(150 - burned));
    let debited = burned + 30 - parked(&mut env, acme, ALICE).unwrap() as u64;
    let mut expected = Vec::new();
    if burned != 0 {
        expected.push(transfer(acme, ALICE, Address::ZERO, burned));
        expected.push(burn(acme, ALICE, burned));
        expected.push(withdrawal(0, acme, ISSUER, debited.into(), id));
    }
    expected.push(withdrawn(id, ALICE, acme, debited));
    assert_eq!(logs, expected);
    (debited, balance, parked(&mut env, acme, ALICE).unwrap())
}

#[test_case(false; "live asset")]
#[test_case(true; "cancelled asset")]
fn a_forced_withdrawal_first_pays_what_the_account_is_owed(cancel: bool) -> eyre::Result<()> {
    let (mut env, acme) = stock_zone(TempoHardfork::T17)?;
    env.with_storage(|| ZoneInbox::new().withdrawal_bounce_backs[acme][ALICE].write(30))?;
    let payout = distribution(acme, ONE, 150, cancel);
    let entries = vec![
        queue_distribution(&env, payout.clone()),
        queue_forced_withdrawal(&env, forced_withdrawal(acme, ALICE, U256::from(120))),
        // The issuer of the payout token can take what was just paid.
        queue_forced_withdrawal(
            &env,
            forced_withdrawal(PATH_USD_ADDRESS, ALICE, U256::from(120)),
        ),
    ];

    let logs = process(&mut env, entries)?;

    let id = PROCESSED + 1;
    let mut expected = vec![transfer(PATH_USD_ADDRESS, Address::ZERO, LEDGER, 150)];
    if cancel {
        expected.push(withdrawal(0, acme, ISSUER, 150, id));
    }
    expected.push(applied(id, &payout, ONE, 150, U256::ZERO));
    expected.push(transfer(PATH_USD_ADDRESS, LEDGER, ALICE, 100));
    expected.push(claimed(ALICE, acme, 100));
    if cancel {
        // The supply already went back. Parked refunds stay with their owner.
        expected.push(withdrawn(id + 1, ALICE, acme, 0));
    } else {
        expected.push(transfer(acme, ALICE, Address::ZERO, 100));
        expected.push(burn(acme, ALICE, 100));
        expected.push(withdrawal(0, acme, ISSUER, 120, id + 1));
        expected.push(withdrawn(id + 1, ALICE, acme, 120));
    }
    expected.push(transfer(PATH_USD_ADDRESS, ALICE, Address::ZERO, 100));
    expected.push(burn(PATH_USD_ADDRESS, ALICE, 100));
    expected.push(withdrawal(1, PATH_USD_ADDRESS, ISSUER, 100, id + 2));
    expected.push(withdrawn(id + 2, ALICE, PATH_USD_ADDRESS, 100));
    assert_eq!(logs, expected);
    assert_eq!(parked(&mut env, acme, ALICE)?, if cancel { 30 } else { 10 });
    Ok(())
}

/// An account that may not receive the payout token is paid only if it can't send it either. It could
/// spend what another issuer pushes to it otherwise. Whatever happens, the issuer gets the asset.
#[test_case(ALLOW_ALL_POLICY_ID, false; "account that may send it")]
#[test_case(REJECT_ALL_POLICY_ID, true; "account that may not send it")]
fn a_forced_withdrawal_pays_an_account_that_may_not_receive_the_payout(
    sender_policy: u64,
    paid: bool,
) -> eyre::Result<()> {
    let (mut env, acme) = stock_zone(TempoHardfork::T17)?;
    env.with_storage(|| {
        path_usd()
            .with_transfer_policy(TIP403Setup::compound(
                sender_policy,
                REJECT_ALL_POLICY_ID,
                REJECT_ALL_POLICY_ID,
            ))
            .apply()
    })?;
    let payout = distribution(acme, ONE, 150, false);
    let entries = vec![
        queue_distribution(&env, payout.clone()),
        queue_forced_withdrawal(&env, forced_withdrawal(acme, ALICE, U256::from(100))),
    ];

    let logs = process(&mut env, entries)?;

    let id = PROCESSED + 1;
    let mut expected = vec![
        transfer(PATH_USD_ADDRESS, Address::ZERO, LEDGER, 150),
        applied(id, &payout, ONE, 150, U256::ZERO),
    ];
    if paid {
        expected.push(transfer(PATH_USD_ADDRESS, LEDGER, ALICE, 100));
        expected.push(claimed(ALICE, acme, 100));
    }
    expected.push(transfer(acme, ALICE, Address::ZERO, 100));
    expected.push(burn(acme, ALICE, 100));
    expected.push(withdrawal(0, acme, ISSUER, 100, id + 1));
    expected.push(withdrawn(id + 1, ALICE, acme, 100));
    assert_eq!(logs, expected);
    let left = if paid { 0 } else { 100 };
    assert_eq!(pending(&mut env, acme, ALICE)?, U256::from(left));
    Ok(())
}

/// What the ledger holds belongs to the holders who have not claimed yet.
#[test_case(PATH_USD_ADDRESS, LEDGER; "ledger")]
#[test_case(PATH_USD_ADDRESS, Address::ZERO; "zero address")]
#[test_case(PATH_USD_ADDRESS, BOB; "account without tokens")]
#[test_case(UNKNOWN, ALICE; "token that is not in the zone")]
#[test_case(BOB, ALICE; "address of no token")]
fn a_forced_withdrawal_that_finds_nothing_is_only_logged(
    asset: Address,
    account: Address,
) -> eyre::Result<()> {
    let (mut env, acme) = stock_zone(TempoHardfork::T17)?;
    env.with_storage(|| {
        ZoneIssuerActions::new().apply_distribution(&distribution(acme, ONE, 150, false))
    })?;
    let entry = queue_forced_withdrawal(&env, forced_withdrawal(asset, account, U256::MAX));

    let logs = process(&mut env, vec![entry])?;

    assert_eq!(logs, [withdrawn(PROCESSED + 1, account, asset, 0)]);
    assert_eq!(env.balance(PATH_USD_ADDRESS, LEDGER), U256::from(150));
    Ok(())
}

/// A withdrawal of the asset that failed on Tempo can't be credited any more. Its owner gets the
/// tokens on Tempo.
#[test]
fn a_refund_of_a_cancelled_asset_is_claimed_on_tempo() -> eyre::Result<()> {
    let (mut env, acme) = stock_zone(TempoHardfork::T17)?;
    let entries = vec![
        queue_distribution(&env, distribution(acme, U256::ZERO, 0, true)),
        queue_bounce_back(&mut env, acme, BOB, 40, 7)?,
        // An asset is cancelled once.
        queue_distribution(&env, distribution(acme, U256::ZERO, 0, true)),
    ];
    let logs = process(&mut env, entries)?;
    let cancelled = distribution(acme, U256::ZERO, 0, true);
    assert_eq!(
        logs,
        [
            withdrawal(0, acme, ISSUER, 150, PROCESSED + 1),
            applied(PROCESSED + 1, &cancelled, U256::ZERO, 150, U256::ZERO),
            applied(PROCESSED + 3, &cancelled, U256::ZERO, 0, U256::ZERO),
        ]
    );
    assert_eq!(parked(&mut env, acme, BOB)?, 40);

    let claim = IZoneInbox::claimRefundCall { token: acme }.abi_encode();
    let earlier = env.ctx.logs().len();
    let output = env.call(BOB, ZONE_INBOX_ADDRESS, &claim)?;

    assert_eq!(output.bytes, 40u128.abi_encode());
    // The checker pairs the two events.
    assert_eq!(
        env.ctx.logs()[earlier..],
        [
            withdrawal(1, acme, BOB, 40, 0),
            log(
                ZONE_INBOX_ADDRESS,
                IZoneInbox::RefundClaimed {
                    recipient: BOB,
                    token: acme,
                    amount: 40,
                }
            ),
        ]
    );
    assert_eq!(parked(&mut env, acme, BOB)?, 0);
    let output = env.call(BOB, ZONE_INBOX_ADDRESS, claim)?;
    assert_eq!(output.bytes, IZoneInbox::NoRefund {}.abi_encode());
    Ok(())
}

/// Whoever withdraws picks the recipient of the refund. A supply above zero after the cancellation
/// would be backed by nothing, and the checker would report it as a loss of the zone.
#[test]
fn a_refund_to_the_ledger_cannot_revive_a_cancelled_asset() -> eyre::Result<()> {
    let (mut env, acme) = stock_zone(TempoHardfork::T17)?;
    let entries = vec![
        queue_distribution(&env, distribution(acme, U256::ZERO, 0, true)),
        queue_bounce_back(&mut env, acme, LEDGER, 40, 7)?,
    ];

    process(&mut env, entries)?;

    assert_eq!(supply(&mut env, acme)?, U256::ZERO);
    assert_eq!(parked(&mut env, acme, LEDGER)?, 40);
    Ok(())
}

/// The sequencer can bounce a virtual deposit with the flag, but not an issuer's action.
#[test]
fn the_sequencer_cannot_reject_an_issuer_action() -> eyre::Result<()> {
    let (mut env, acme) = stock_zone(TempoHardfork::T17)?;
    let entries = vec![
        QueuedDeposit {
            rejected: true,
            ..queue_distribution(&env, distribution(acme, ONE, 150, false))
        },
        QueuedDeposit {
            rejected: true,
            ..queue_forced_withdrawal(&env, forced_withdrawal(acme, ALICE, U256::MAX))
        },
    ];

    process(&mut env, entries)?;

    assert_eq!(env.balance(PATH_USD_ADDRESS, ALICE), U256::from(100));
    assert_eq!(env.balance(acme, ALICE), U256::ZERO);
    Ok(())
}

/// The organisations of a zone have no say in what an issuer does with its token.
#[test]
fn issuer_actions_ignore_zone_identity() -> eyre::Result<()> {
    let (mut env, acme) = stock_zone(TempoHardfork::T17)?;
    let block = env.child_header.inner.number;
    env.write_portal(block, |portal| portal.identity_enforced.write(true));
    let entries = vec![
        queue_distribution(&env, distribution(acme, ONE, 150, false)),
        queue_forced_withdrawal(&env, forced_withdrawal(acme, ALICE, U256::MAX)),
    ];

    process(&mut env, entries)?;

    assert_eq!(env.balance(PATH_USD_ADDRESS, ALICE), U256::from(100));
    assert_eq!(env.balance(acme, ALICE), U256::ZERO);
    Ok(())
}

/// The issuer renamed the token on Tempo after it was enabled for the zone. The mirrored slots
/// already hold the new values when the zone initializes the token, and must keep them.
#[test_case(TempoHardfork::T16, "Old"; "before t17")]
#[test_case(TempoHardfork::T17, "New"; "from t17")]
fn enabling_a_token_keeps_the_metadata_of_tempo(
    hardfork: TempoHardfork,
    expected: &str,
) -> eyre::Result<()> {
    let mut env = ZoneSpec { hardfork, ..spec() }.apply()?;
    // Short strings as Solidity stores them, and values that no enablement contains.
    let short = |text: &str| {
        let mut word = [0; 32];
        word[..text.len()].copy_from_slice(text.as_bytes());
        word[31] = 2 * text.len() as u8;
        U256::from_be_bytes(word)
    };
    let on_tempo = MIRRORED_METADATA_SLOTS.map(|slot| match slot {
        tip20_slots::NAME => (slot, short("New")),
        tip20_slots::SYMBOL => (slot, short("NEW")),
        _ => (slot, slot),
    });
    env.with_storage(|| {
        on_tempo
            .into_iter()
            .try_for_each(|(slot, value)| StorageCtx.sstore(UNKNOWN, slot, value))
    })?;
    let enabled = EnabledToken {
        token: UNKNOWN,
        name: "Old".into(),
        symbol: "OLD".into(),
        currency: "USD".into(),
    };
    env.queue_token_enablement(&enabled);

    let output = env.advance_tempo(Vec::new(), Vec::new(), vec![enabled])?;

    assert!(output.is_success(), "{output:?}");
    env.with_storage(|| -> eyre::Result<()> {
        let token = TIP20Token::from_address(UNKNOWN)?;
        assert!(token.is_initialized()?);
        assert_eq!(token.name()?, expected);
        assert_eq!(token.symbol()?, expected.to_uppercase());
        if hardfork.is_t17() {
            for (slot, value) in on_tempo {
                assert_eq!(StorageCtx.sload(UNKNOWN, slot)?, value);
            }
        }
        Ok(())
    })
}

/// Nobody can pay for the 252,300 gas of a new slot in a call whose size the protocol fixes.
#[test_case(TempoHardfork::T16 => true; "before t17")]
#[test_case(TempoHardfork::T17 => false; "from t17")]
fn advancing_uses_storage_credits(hardfork: TempoHardfork) -> bool {
    let mut env = ZoneSpec { hardfork, ..spec() }.apply().unwrap();
    // Two new slots: the balance and the supply.
    let deposit = queue_bounce_back(&mut env, PATH_USD_ADDRESS, BOB, 5, 7).unwrap();

    let output = env
        .advance_tempo(vec![deposit], Vec::new(), Vec::new())
        .unwrap();

    assert!(output.is_success(), "{output:?}");
    assert_eq!(env.balance(PATH_USD_ADDRESS, BOB), U256::from(5));
    output.gas_used > 2 * 245_000
}

/// Neither the ledger nor its rules exist before T17, whatever its storage says.
#[test]
fn a_refund_is_minted_before_t17() -> eyre::Result<()> {
    let (mut env, acme) = stock_zone(TempoHardfork::T16)?;
    env.with_storage(|| -> tempo_precompiles::Result<()> {
        ZoneInbox::new().withdrawal_bounce_backs[acme][BOB].write(40)?;
        ZoneIssuerActions::new().apply_distribution(&distribution(acme, U256::ZERO, 0, true))?;
        Ok(())
    })?;

    let claim = IZoneInbox::claimRefundCall { token: acme }.abi_encode();
    let output = env.call(BOB, ZONE_INBOX_ADDRESS, claim)?;

    assert_eq!(output.bytes, 40u128.abi_encode());
    assert_eq!(env.balance(acme, BOB), U256::from(90));
    assert!(env.pending_withdrawals().is_empty());
    Ok(())
}

/// A queue entry for the random test. Tokens and accounts are positions in its lists.
#[derive(Debug, Clone)]
enum Entry {
    Distribution {
        asset: usize,
        payout_token: usize,
        rate: U256,
        funding: u128,
        cancel: bool,
    },
    ForcedWithdrawal {
        asset: usize,
        account: usize,
        amount: U256,
    },
    Refund {
        token: usize,
        account: usize,
        amount: u64,
    },
    Deposit {
        token: usize,
        account: usize,
        amount: u64,
        decrypts: bool,
    },
}

/// The zone has the first three.
const TOKENS: usize = 5;
/// The zero address comes last, because a withdrawal can't name it for refunds.
const ACCOUNTS: [Address; 8] = [
    ALICE,
    BOB,
    LEDGER,
    ZONE_INBOX_ADDRESS,
    ZONE_OUTBOX_ADDRESS,
    TIP_FEE_MANAGER_ADDRESS,
    UNKNOWN,
    Address::ZERO,
];

fn random_entry() -> impl Strategy<Value = Entry> {
    let amount = || {
        prop_oneof![
            Just(U256::ZERO),
            Just(U256::ONE),
            (0..300u64).prop_map(U256::from),
            Just(U256::MAX),
        ]
    };
    let rate = prop_oneof![
        Just(U256::ZERO),
        Just(U256::ONE),
        any::<u64>().prop_map(U256::from),
        Just(ONE),
        Just(U256::MAX),
    ];
    let funding = prop_oneof![Just(0), 0..500u128, Just(u128::MAX)];
    prop_oneof![
        3 => (0..TOKENS, 0..TOKENS, rate, funding, prop::bool::weighted(0.2)).prop_map(
            |(asset, payout_token, rate, funding, cancel)| Entry::Distribution {
                asset,
                payout_token,
                rate,
                funding,
                cancel,
            }
        ),
        3 => (0..TOKENS, 0..ACCOUNTS.len(), amount()).prop_map(|(asset, account, amount)| {
            Entry::ForcedWithdrawal { asset, account, amount }
        }),
        2 => (0..3usize, 0..ACCOUNTS.len() - 1, 1..300u64).prop_map(|(token, account, amount)| {
            Entry::Refund { token, account, amount }
        }),
        1 => (0..3usize, 0..ACCOUNTS.len(), 1..300u64, any::<bool>()).prop_map(
            |(token, account, amount, decrypts)| Entry::Deposit {
                token,
                account,
                amount,
                decrypts,
            }
        ),
    ]
}

/// Returns what the zone owes for each token: its supply, the withdrawals that wait for a batch and
/// the refunds that nobody claimed.
fn owed(env: &mut ZoneEnv, tokens: &[Address]) -> HashMap<Address, U256> {
    let withdrawals = env.pending_withdrawals();
    tokens
        .iter()
        .map(|&token| {
            // An address without a token has no supply.
            let mut owed = supply(env, token).unwrap_or_default();
            for account in ACCOUNTS {
                owed += U256::from(parked(env, token, account).unwrap());
            }
            for withdrawal in withdrawals.iter().filter(|w| w.token == token) {
                owed += U256::from(withdrawal.amount);
            }
            (token, owed)
        })
        .collect()
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(64))]

    /// Whatever a queue contains, the zone processes it and accounts for every token: the zone would
    /// stop for good at an entry that fails, and nobody could withdraw a token that got lost.
    #[test]
    fn no_queue_stops_the_zone_or_loses_a_token(
        entries in prop::collection::vec(random_entry(), 1..16),
        policies in prop::array::uniform3(0..4usize),
        paused in prop::array::uniform3(any::<bool>()),
    ) {
        let mut env = ZoneSpec { hardfork: TempoHardfork::T17, ..spec() }.apply().unwrap();
        let mut tokens = env
            .with_storage(|| -> tempo_precompiles::Result<Vec<_>> {
                ZoneInbox::new().processed_deposit_number.write(PROCESSED)?;
                [path_usd(), bridged("ACME", 1), bridged("GOLD", 2)]
                    .into_iter()
                    .enumerate()
                    .map(|(i, token)| {
                        let token = token
                            .with_mint(ALICE, U256::from(100))
                            .with_mint(BOB, U256::from(33));
                        let (allow, reject) = (ALLOW_ALL_POLICY_ID, REJECT_ALL_POLICY_ID);
                        let mut token = match policies[i] {
                            0 => token,
                            1 => token.with_transfer_policy(TIP403Setup::whitelist(ALICE)),
                            2 => token
                                .with_transfer_policy(TIP403Setup::compound(allow, reject, reject)),
                            _ => token
                                .with_transfer_policy(TIP403Setup::compound(reject, allow, allow)),
                        }
                        .apply()?;
                        if paused[i] {
                            token.grant_role_internal(ALICE, PAUSE_ROLE)?;
                            token.pause(ALICE, ITIP20::pauseCall {})?;
                        }
                        Ok(token.address())
                    })
                    .collect()
            })
            .unwrap();
        tokens.extend([UNKNOWN, ALICE]);
        env.write_portal(env.child_header.inner.number, |portal| {
            portal.deposit_count.write(PROCESSED)
        });
        let fixture = EncryptedDepositFixture::new();
        seed_encryption_key(&env, &fixture);

        let mut expected = owed(&mut env, &tokens);
        let mut queue = Vec::new();
        let mut decryptions = Vec::new();
        for (nonce, entry) in entries.iter().enumerate() {
            queue.push(match *entry {
                Entry::Distribution { asset, payout_token, rate, funding, cancel } => {
                    let payout_token = tokens[payout_token];
                    *expected.get_mut(&payout_token).unwrap() += U256::from(funding);
                    queue_distribution(&env, Distribution {
                        asset: tokens[asset],
                        payoutToken: payout_token,
                        rate,
                        funding: U256::from(funding),
                        cancelAsset: cancel,
                        refundRecipient: ISSUER,
                    })
                }
                Entry::ForcedWithdrawal { asset, account, amount } => queue_forced_withdrawal(
                    &env,
                    forced_withdrawal(tokens[asset], ACCOUNTS[account], amount),
                ),
                Entry::Refund { token, account, amount } => {
                    *expected.get_mut(&tokens[token]).unwrap() += U256::from(amount);
                    let nonce = nonce as u64 + 1;
                    queue_bounce_back(
                        &mut env,
                        tokens[token],
                        ACCOUNTS[account],
                        amount.into(),
                        nonce,
                    )
                    .unwrap()
                }
                Entry::Deposit { token, account, amount, decrypts } => {
                    *expected.get_mut(&tokens[token]).unwrap() += U256::from(amount);
                    let (deposit, decryption) =
                        encrypted_deposit(&fixture, ACCOUNTS[account], amount.into());
                    decryptions.push(if decrypts { decryption } else { INVALID_DECRYPTION });
                    env.queue_deposit(
                        DepositType::Deposit,
                        Deposit { token: tokens[token], ..deposit },
                    )
                }
            });
        }

        let output = env.advance_tempo(queue, decryptions, Vec::new()).unwrap();

        prop_assert!(output.is_success(), "{output:?}");
        prop_assert_eq!(owed(&mut env, &tokens), expected);
        for &token in &tokens[..3] {
            let balances = ACCOUNTS.iter().map(|&account| env.balance(token, account)).sum::<U256>();
            let cancelled = env
                .with_storage(|| ZoneIssuerActions::new().is_asset_cancelled(token))
                .unwrap();
            // The balances of a cancelled asset stay in storage and count for nothing.
            let backed = if cancelled { U256::ZERO } else { balances };
            prop_assert_eq!(supply(&mut env, token).unwrap(), backed);
        }
        // Each action is logged once, with its place in the queue. The issuer can tell from the log
        // what became of the funding.
        let mut applied = env
            .ctx
            .logs()
            .iter()
            .filter_map(|log| IZoneIssuerActions::DistributionApplied::decode_log(log).ok());
        let mut withdrawn = env
            .ctx
            .logs()
            .iter()
            .filter_map(|log| IZoneIssuerActions::ForcedWithdrawalApplied::decode_log(log).ok());
        for (id, entry) in (PROCESSED + 1..).map(U256::from).zip(&entries) {
            match entry {
                Entry::Distribution { funding, .. } => {
                    let event = applied.next().unwrap();
                    prop_assert_eq!(event.id, id);
                    let kept = event.rate.checked_mul(event.supplyAtRecord).unwrap().div_ceil(ONE);
                    prop_assert_eq!(event.refund, U256::from(*funding) - kept);
                }
                Entry::ForcedWithdrawal { amount, .. } => {
                    let event = withdrawn.next().unwrap();
                    prop_assert_eq!(event.id, id);
                    prop_assert!(event.debited <= *amount);
                }
                Entry::Refund { .. } | Entry::Deposit { .. } => {}
            }
        }
        prop_assert!(applied.next().is_none() && withdrawn.next().is_none());
    }
}
