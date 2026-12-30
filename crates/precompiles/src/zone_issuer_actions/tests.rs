//! The ledger over the storage of a zone with real TIP-20 tokens.

use super::*;
use crate::{
    TIP_FEE_MANAGER_ADDRESS,
    storage::hashmap::HashMapStorageProvider,
    test_util::{TIP20Setup, TIP403Setup},
    tip20::{ITIP20, PAUSE_ROLE, TIP20Event},
    tip403_registry::{ALLOW_ALL_POLICY_ID, ITIP403Registry, REJECT_ALL_POLICY_ID},
};
use alloy::primitives::{U512, address, uint};
use proptest::prelude::*;
use std::collections::{BTreeMap, HashMap, HashSet};
use tempo_chainspec::hardfork::TempoHardfork;
use tempo_primitives::TempoEvmKind;
use test_case::test_case;

const ADMIN: Address = Address::repeat_byte(0xad);
const ALICE: Address = Address::repeat_byte(0xa1);
const BOB: Address = Address::repeat_byte(0xb0);
const ISSUER: Address = Address::repeat_byte(0x15);
const ONE: U256 = ACC_PRECISION;
const HALF: U256 = uint!(500_000_000_000_000_000_U256);

/// The storage of a zone at T17.
fn zone_storage() -> HashMapStorageProvider {
    HashMapStorageProvider::new_with_spec(1, TempoHardfork::T17).with_kind(TempoEvmKind::Zone)
}

/// Runs `f` in a zone at T17.
fn in_zone<R>(f: impl FnOnce() -> R) -> R {
    StorageCtx::enter(&mut zone_storage(), f)
}

/// Creates a token with these balances and forgets the events of its creation.
fn token(balances: &[(Address, u64)]) -> Result<TIP20Token> {
    balances
        .iter()
        .fold(
            TIP20Setup::create("Token", "TKN", ADMIN).with_issuer(ADMIN),
            |setup, &(holder, balance)| setup.with_mint(holder, U256::from(balance)),
        )
        .clear_events()
        .apply()
}

/// A distribution as the portal queues it. A `rate` of zero names no payout token.
fn distribution(
    asset: &TIP20Token,
    payout_token: &TIP20Token,
    rate: U256,
    funding: u64,
    cancel: bool,
) -> Distribution {
    Distribution {
        asset: asset.address(),
        payoutToken: if rate.is_zero() {
            Address::ZERO
        } else {
            payout_token.address()
        },
        rate,
        funding: U256::from(funding),
        cancelAsset: cancel,
        refundRecipient: ISSUER,
    }
}

fn applied(rate: U256, supply_at_record: u64, kept: u64, returned: u64) -> AppliedDistribution {
    AppliedDistribution {
        rate,
        supply_at_record: U256::from(supply_at_record),
        kept: U256::from(kept),
        returned: U256::from(returned),
    }
}

fn claimed(
    account: Address,
    asset: &TIP20Token,
    payout_token: &TIP20Token,
    amount: u64,
) -> ZoneIssuerActionsEvent {
    ZoneIssuerActionsEvent::distribution_claimed(
        account,
        asset.address(),
        payout_token.address(),
        U256::from(amount),
    )
}

#[test]
fn a_distribution_is_minted_once_and_paid_on_claim() -> eyre::Result<()> {
    in_zone(|| {
        let asset = token(&[(ALICE, 100), (BOB, 1)])?;
        let mut cash = token(&[])?;
        let mut ledger = ZoneIssuerActions::new();

        // 101 units at 0.5 are 50.5, rounded up.
        assert_eq!(
            ledger.apply_distribution(&distribution(&asset, &cash, HALF, 60, false))?,
            applied(HALF, 101, 51, 0)
        );
        cash.assert_emitted_events(vec![TIP20Event::transfer(
            Address::ZERO,
            ZONE_ISSUER_ACTIONS_ADDRESS,
            U256::from(51),
        )]);
        assert_eq!(cash.total_supply()?, U256::from(51));
        assert_eq!(ledger.payout_tokens(asset.address())?, vec![cash.address()]);

        // Bob's half unit is rounded down to nothing.
        for (holder, pending) in [(ALICE, 50), (BOB, 0)] {
            assert_eq!(
                ledger.pending_distribution(asset.address(), cash.address(), holder)?,
                U256::from(pending)
            );
        }

        cash.clear_emitted_events();
        for holder in [ALICE, BOB, ALICE] {
            ledger.claim(holder, asset.address(), false)?;
        }
        cash.assert_emitted_events(vec![TIP20Event::transfer(
            ZONE_ISSUER_ACTIONS_ADDRESS,
            ALICE,
            U256::from(50),
        )]);
        ledger.assert_emitted_events(vec![claimed(ALICE, &asset, &cash, 50)]);
        assert_eq!(cash.total_supply()?, U256::from(51));
        assert_eq!(cash.get_balance(ALICE)?, U256::from(50));
        assert_eq!(
            ledger.pending_distribution(asset.address(), cash.address(), ALICE)?,
            U256::ZERO
        );
        Ok(())
    })
}

#[test]
fn payouts_belong_to_whoever_held_the_asset_when_they_were_applied() -> eyre::Result<()> {
    in_zone(|| {
        let mut asset = token(&[(ALICE, 100)])?;
        let cash = token(&[])?;
        let mut ledger = ZoneIssuerActions::new();
        let payout = distribution(&asset, &cash, ONE, 100, false);

        ledger.apply_distribution(&payout)?;
        asset.transfer(
            ALICE,
            ITIP20::transferCall {
                to: BOB,
                amount: U256::from(60),
            },
        )?;
        ledger.apply_distribution(&payout)?;
        assert_eq!(ledger.active_payout_count(asset.address())?, 1);

        for (holder, pending) in [(ALICE, 140), (BOB, 60)] {
            assert_eq!(
                ledger.pending_distribution(asset.address(), cash.address(), holder)?,
                U256::from(pending)
            );
            ledger.claim(holder, asset.address(), false)?;
            assert_eq!(cash.get_balance(holder)?, U256::from(pending));
        }
        Ok(())
    })
}

#[test]
fn unclaimed_units_of_the_asset_earn_nothing() -> eyre::Result<()> {
    in_zone(|| {
        let asset = token(&[(ALICE, 100)])?;
        let mut ledger = ZoneIssuerActions::new();
        let interest = distribution(&asset, &asset, ONE / U256::from(10), 11, false);

        // The second payout ignores the 10 units that the ledger keeps for Alice.
        for _ in 0..2 {
            assert_eq!(
                ledger.apply_distribution(&interest)?,
                applied(interest.rate, 100, 10, 0)
            );
        }
        assert_eq!(asset.total_supply()?, U256::from(120));

        // Once claimed they earn like any other balance.
        ledger.claim(ALICE, asset.address(), false)?;
        assert_eq!(asset.get_balance(ALICE)?, U256::from(120));
        assert_eq!(
            ledger.apply_distribution(&interest)?,
            applied(U256::from(91_666_666_666_666_666_u64), 120, 11, 0),
            "the funding only covers a lower rate"
        );
        Ok(())
    })
}

#[test]
fn a_rate_that_the_funding_does_not_cover_is_lowered() -> eyre::Result<()> {
    in_zone(|| {
        let asset = token(&[(ALICE, 3)])?;
        let cash = token(&[])?;
        let mut ledger = ZoneIssuerActions::new();

        assert_eq!(
            ledger.apply_distribution(&distribution(&asset, &cash, ONE, 0, false))?,
            applied(U256::ZERO, 3, 0, 0)
        );
        assert!(ledger.payout_tokens(asset.address())?.is_empty());

        assert_eq!(
            ledger.apply_distribution(&distribution(&asset, &cash, ONE, 2, false))?,
            applied(U256::from(666_666_666_666_666_666_u64), 3, 2, 0)
        );

        // No rate is too high to be handled.
        assert_eq!(
            ledger.apply_distribution(&distribution(&asset, &cash, U256::MAX, 9, false))?,
            applied(ONE * U256::from(3), 3, 9, 0)
        );
        ledger.claim(ALICE, asset.address(), false)?;
        assert_eq!(cash.get_balance(ALICE)?, U256::from(10));
        // Rate times supply is 2^256 here, which must not wrap to a payout that costs nothing.
        let quarters = token(&[(ALICE, 4)])?;
        assert_eq!(
            ledger.apply_distribution(&distribution(
                &quarters,
                &cash,
                U256::ONE << 254,
                8,
                false
            ))?,
            applied(ONE * U256::from(2), 4, 8, 0)
        );

        // The zone keeps only what the lower rate needs: 33 for each of three whole tokens.
        let shares = 3_000_000_000_000_000_000;
        let stock = token(&[(ALICE, shares)])?;
        assert_eq!(
            ledger.apply_distribution(&distribution(&stock, &cash, U256::from(40), 100, false))?,
            applied(U256::from(33), shares, 99, 0)
        );
        Ok(())
    })
}

/// An entry that the zone cannot apply.
#[derive(Debug, Clone, Copy)]
enum Unusable {
    AssetIsNoToken,
    AssetIsNotInZone,
    AssetIsCancelled,
    PayoutTokenIsNotInZone,
    PayoutTokenIsCancelled,
    AssetBecomesItself,
    PayoutExceedsSupplyCap,
}

#[test_case(Unusable::AssetIsNoToken => TempoPrecompileError::from(TIP20Error::invalid_token()))]
#[test_case(Unusable::AssetIsNotInZone => TempoPrecompileError::from(TIP20Error::uninitialized()))]
#[test_case(Unusable::AssetIsCancelled => asset_cancelled())]
#[test_case(Unusable::PayoutTokenIsNotInZone => TempoPrecompileError::from(TIP20Error::uninitialized()))]
#[test_case(Unusable::PayoutTokenIsCancelled => asset_cancelled())]
#[test_case(Unusable::AssetBecomesItself => asset_cancelled())]
#[test_case(Unusable::PayoutExceedsSupplyCap => TempoPrecompileError::from(TIP20Error::supply_cap_exceeded()))]
fn a_distribution_that_cannot_be_applied_changes_nothing(case: Unusable) -> TempoPrecompileError {
    let unknown = address!("20c0000000000000000000000000000000001126");
    in_zone(|| -> Result<_> {
        let asset = token(&[(ALICE, 100)])?;
        let mut cash = token(&[(BOB, 7)])?;
        let mut ledger = ZoneIssuerActions::new();
        let mut entry = distribution(&asset, &cash, ONE, 100, true);
        match case {
            Unusable::AssetIsNoToken => entry.asset = ALICE,
            Unusable::AssetIsNotInZone => entry.asset = unknown,
            Unusable::PayoutTokenIsNotInZone => entry.payoutToken = unknown,
            Unusable::AssetBecomesItself => entry.payoutToken = asset.address(),
            Unusable::AssetIsCancelled => ledger.assets[asset.address()].cancelled.write(true)?,
            Unusable::PayoutTokenIsCancelled => {
                ledger.assets[cash.address()].cancelled.write(true)?
            }
            Unusable::PayoutExceedsSupplyCap => cash.set_supply_cap(
                ADMIN,
                ITIP20::setSupplyCapCall {
                    newSupplyCap: U256::from(106),
                },
            )?,
        }

        let error = ledger.apply_distribution(&entry).unwrap_err();

        assert!(!error.is_system_error(), "the zone would stop: {error:?}");
        assert_eq!(asset.total_supply()?, U256::from(100));
        assert_eq!(cash.total_supply()?, U256::from(7));
        assert_eq!(cash.get_balance(ZONE_ISSUER_ACTIONS_ADDRESS)?, U256::ZERO);
        let state = ledger.assets[asset.address()].read()?;
        assert_eq!(
            (state.cancelled, state.payout_count),
            (matches!(case, Unusable::AssetIsCancelled), 0)
        );
        // The next payout would add its rate to one that is left here.
        let payout = ledger.payouts[asset.address()][0].read()?;
        assert_eq!((payout.token, payout.index), (Address::ZERO, U256::ZERO));
        Ok(error)
    })
    .unwrap()
}

#[test]
fn cancelling_an_asset_converts_everything_its_holders_own() -> eyre::Result<()> {
    in_zone(|| {
        let mut asset = token(&[(ALICE, 100), (BOB, 50)])?;
        let cash = token(&[])?;
        let mut ledger = ZoneIssuerActions::new();
        ledger.apply_distribution(&distribution(
            &asset,
            &asset,
            ONE / U256::from(10),
            15,
            false,
        ))?;

        // 150 units of the holders and the 15 that they have not claimed.
        let merger = distribution(&asset, &cash, ONE * U256::from(2), 400, true);
        assert_eq!(
            ledger.apply_distribution(&merger)?,
            applied(merger.rate, 165, 330, 165)
        );
        assert!(ledger.is_asset_cancelled(asset.address())?);
        assert_eq!(asset.total_supply()?, U256::ZERO);
        assert_eq!(
            asset.transfer(
                ALICE,
                ITIP20::transferCall {
                    to: BOB,
                    amount: U256::ONE,
                },
            ),
            Err(asset_cancelled())
        );

        assert_eq!(ledger.payout_tokens(asset.address())?, vec![cash.address()]);
        for (holder, pending) in [(ALICE, 220), (BOB, 110)] {
            assert_eq!(
                ledger.pending_distribution(asset.address(), cash.address(), holder)?,
                U256::from(pending)
            );
            assert_eq!(
                ledger.pending_distribution(asset.address(), asset.address(), holder)?,
                U256::ZERO
            );
            ledger.claim(holder, asset.address(), false)?;
            // Raw balances never change again, so a second claim must find nothing.
            ledger.claim(holder, asset.address(), false)?;
            assert_eq!(cash.get_balance(holder)?, U256::from(pending));
        }
        ledger.assert_emitted_events(vec![
            claimed(ALICE, &asset, &cash, 20),
            claimed(ALICE, &asset, &cash, 200),
            claimed(BOB, &asset, &cash, 10),
            claimed(BOB, &asset, &cash, 100),
        ]);
        assert_eq!(cash.get_balance(ZONE_ISSUER_ACTIONS_ADDRESS)?, U256::ZERO);
        Ok(())
    })
}

#[test]
fn unclaimed_payouts_follow_cancelled_tokens() -> eyre::Result<()> {
    in_zone(|| {
        let asset = token(&[(ALICE, 7), (BOB, 3)])?;
        let [first, second, last, gone] = [token(&[])?, token(&[])?, token(&[])?, token(&[])?];
        let mut ledger = ZoneIssuerActions::new();
        for payout_token in [&first, &last, &gone] {
            ledger.apply_distribution(&distribution(&asset, payout_token, ONE, 10, false))?;
        }
        ledger.apply_distribution(&distribution(&first, &second, HALF, 5, true))?;
        ledger.apply_distribution(&distribution(&second, &last, HALF, 3, true))?;
        ledger.apply_distribution(&distribution(&gone, &gone, U256::ZERO, 0, true))?;

        // Every step rounds down: 7 -> 3 -> 1 and 3 -> 1 -> 0.
        assert_eq!(
            ledger.convert(first.address(), U256::from(7))?,
            Some((last.address(), U256::ONE))
        );
        assert_eq!(ledger.convert(gone.address(), U256::from(7))?, None);
        assert_eq!(
            ledger.payout_tokens(asset.address())?,
            vec![last.address()],
            "each token once, and none that is worth nothing"
        );
        for (holder, pending) in [(ALICE, 8), (BOB, 3)] {
            assert_eq!(
                ledger.pending_distribution(asset.address(), last.address(), holder)?,
                U256::from(pending)
            );
            ledger.claim(holder, asset.address(), false)?;
            assert_eq!(last.get_balance(holder)?, U256::from(pending));
            for position in 0..3 {
                assert_eq!(
                    ledger.positions[asset.address()][holder][position]
                        .claimable
                        .read()?,
                    U256::ZERO
                );
            }
        }
        ledger.assert_emitted_events(vec![
            claimed(ALICE, &asset, &last, 1),
            claimed(ALICE, &asset, &last, 7),
            claimed(BOB, &asset, &last, 3),
        ]);
        Ok(())
    })
}

#[test_case(false, true, true => true; "allowed holder")]
#[test_case(false, false, true => true; "holder who may only receive")]
#[test_case(false, true, false => false; "holder who may only send")]
#[test_case(false, false, false => false; "blocked holder")]
#[test_case(true, true, true => true; "issuer for allowed holder")]
#[test_case(true, true, false => false; "issuer for holder who may only send")]
#[test_case(true, false, false => true; "issuer for blocked holder")]
fn a_claim_asks_the_policy_of_the_token_it_pays(
    forced: bool,
    may_send: bool,
    may_receive: bool,
) -> bool {
    let policy = |allowed| {
        if allowed {
            ALLOW_ALL_POLICY_ID
        } else {
            REJECT_ALL_POLICY_ID
        }
    };
    let pays = |merged: bool| {
        in_zone(|| -> Result<_> {
            // The policy of the asset does not count, so its issuer cannot hold a payout back.
            let mut asset = token(&[(ALICE, 5)])?;
            asset.change_transfer_policy_id(
                ADMIN,
                ITIP20::changeTransferPolicyIdCall {
                    newPolicyId: REJECT_ALL_POLICY_ID,
                },
            )?;
            let cash = TIP20Setup::create("Cash", "USD", ADMIN)
                .with_transfer_policy(TIP403Setup::compound(
                    policy(may_send),
                    policy(may_receive),
                    ALLOW_ALL_POLICY_ID,
                ))
                .apply()?;
            let mut ledger = ZoneIssuerActions::new();
            if merged {
                // A token that was merged into another one usually refuses everybody.
                let old = TIP20Setup::create("Old", "OLD", ADMIN)
                    .with_transfer_policy(TIP403Setup::whitelist(ADMIN))
                    .apply()?;
                ledger.apply_distribution(&distribution(&asset, &old, ONE, 5, false))?;
                ledger.apply_distribution(&distribution(&old, &cash, ONE, 5, true))?;
            } else {
                ledger.apply_distribution(&distribution(&asset, &cash, ONE, 5, false))?;
            }

            let result = ledger.claim(ALICE, asset.address(), forced);

            let paid = result.is_ok();
            if !paid {
                assert_eq!(result, Err(TIP20Error::policy_forbids().into()));
            }
            let pending = ledger.pending_distribution(asset.address(), cash.address(), ALICE)?;
            assert_eq!(cash.get_balance(ALICE)?, U256::from(5 * u64::from(paid)));
            assert_eq!(pending, U256::from(5 * u64::from(!paid)));
            Ok(paid)
        })
        .unwrap()
    };
    let paid = pays(false);
    assert_eq!(pays(true), paid);
    paid
}

#[test]
fn a_refused_payout_does_not_stop_the_others() -> eyre::Result<()> {
    in_zone(|| {
        let asset = token(&[(ALICE, 5)])?;
        let refused = TIP20Setup::create("Refused", "RFD", ADMIN)
            .with_transfer_policy(TIP403Setup::blacklist(ADMIN).with_members([ALICE]))
            .apply()?;
        let [cash, worthless] = [token(&[])?, token(&[])?];
        let mut ledger = ZoneIssuerActions::new();
        for payout_token in [&refused, &cash] {
            ledger.apply_distribution(&distribution(&asset, payout_token, ONE, 5, false))?;
        }

        ledger.claim(ALICE, asset.address(), false)?;
        ledger.assert_emitted_events(vec![claimed(ALICE, &asset, &cash, 5)]);

        // With nothing else to pay, the holder learns the reason. A payout in a token that was
        // cancelled without a payout is nothing.
        ledger.apply_distribution(&distribution(&asset, &worthless, ONE, 5, false))?;
        ledger.apply_distribution(&distribution(&worthless, &cash, U256::ZERO, 0, true))?;
        assert_eq!(
            ledger.claim(ALICE, asset.address(), false),
            Err(TIP20Error::policy_forbids().into())
        );
        TIP403Registry::new().modify_policy_blacklist(
            ADMIN,
            ITIP403Registry::modifyPolicyBlacklistCall {
                policyId: refused.transfer_policy_id()?,
                account: ALICE,
                restricted: false,
            },
        )?;
        ledger.claim(ALICE, asset.address(), false)?;
        assert_eq!(refused.get_balance(ALICE)?, U256::from(5));
        Ok(())
    })
}

#[test]
fn a_claim_ignores_a_pause_and_the_receive_policy_of_the_holder() -> eyre::Result<()> {
    in_zone(|| {
        let mut asset = token(&[(ALICE, 5)])?;
        let mut cash = token(&[])?;
        let mut ledger = ZoneIssuerActions::new();
        ledger.apply_distribution(&distribution(&asset, &cash, ONE, 5, false))?;
        for token in [&mut asset, &mut cash] {
            token.grant_role_internal(ADMIN, PAUSE_ROLE)?;
            token.pause(ADMIN, ITIP20::pauseCall {})?;
        }
        TIP403Registry::new().set_receive_policy(
            ALICE,
            ITIP403Registry::setReceivePolicyCall {
                senderPolicyId: REJECT_ALL_POLICY_ID,
                tokenFilterId: REJECT_ALL_POLICY_ID,
                recoveryAuthority: Address::ZERO,
            },
        )?;

        ledger.claim(ALICE, asset.address(), false)?;
        assert_eq!(cash.get_balance(ALICE)?, U256::from(5));
        Ok(())
    })
}

const TOKENS: usize = 4;
const HOLDERS: usize = 4;

/// One event in a random zone. Tokens and holders are indices.
#[derive(Debug, Clone)]
enum Step {
    /// One past the last holder is the ledger, here and in `Transfer`.
    Mint {
        token: usize,
        to: usize,
        amount: u64,
    },
    Burn {
        token: usize,
        from: usize,
        amount: u64,
    },
    /// `to` can be the sender.
    Transfer {
        token: usize,
        from: usize,
        to: usize,
        amount: u64,
    },
    /// Escrows `spent + unused` before a transaction and settles after it.
    Fee {
        token: usize,
        payer: usize,
        spent: u64,
        unused: u64,
    },
    ForcedWithdrawal {
        token: usize,
        account: usize,
        amount: u64,
    },
    /// The funding is what the rate needs for the whole supply, times `funded / 256`.
    Distribute {
        asset: usize,
        payout_token: usize,
        rate: u128,
        funded: u16,
        cancel: bool,
    },
    Claim {
        asset: usize,
        account: usize,
    },
    Block {
        token: usize,
        account: usize,
        blocked: bool,
    },
}

fn amount() -> impl Strategy<Value = u64> {
    prop_oneof![Just(0), 1..10u64, 1..1_000_000u64]
}

fn rate() -> impl Strategy<Value = u128> {
    prop_oneof![
        1 => Just(0),
        2 => 1..10u128.pow(16),
        4 => 10u128.pow(17)..10u128.pow(19),
        1 => 1..10u128.pow(22),
    ]
}

fn step() -> impl Strategy<Value = Step> {
    prop_oneof![
        2 => (0..TOKENS, 0..HOLDERS + 1, amount())
            .prop_map(|(token, to, amount)| Step::Mint { token, to, amount }),
        1 => (0..TOKENS, 0..HOLDERS, amount())
            .prop_map(|(token, from, amount)| Step::Burn { token, from, amount }),
        5 => (0..TOKENS, 0..HOLDERS, 0..HOLDERS + 1, amount())
            .prop_map(|(token, from, to, amount)| Step::Transfer { token, from, to, amount }),
        2 => (0..TOKENS, 0..HOLDERS, amount(), amount())
            .prop_map(|(token, payer, spent, unused)| Step::Fee { token, payer, spent, unused }),
        1 => (0..TOKENS, 0..HOLDERS, amount())
            .prop_map(|(token, account, amount)| Step::ForcedWithdrawal { token, account, amount }),
        5 => (
            0..TOKENS,
            0..TOKENS,
            rate(),
            prop_oneof![3 => Just(256), 1 => 0..512u16],
            prop::bool::weighted(0.15),
        )
            .prop_map(|(asset, payout_token, rate, funded, cancel)| Step::Distribute {
                asset,
                payout_token,
                rate,
                funded,
                cancel,
            }),
        4 => (0..TOKENS, 0..HOLDERS)
            .prop_map(|(asset, account)| Step::Claim { asset, account }),
        1 => (0..TOKENS, 0..HOLDERS, any::<bool>())
            .prop_map(|(token, account, blocked)| Step::Block { token, account, blocked }),
    ]
}

/// What a holder is owed for one asset in one payout token, from a plain snapshot of all balances at
/// each distribution.
#[derive(Debug, Clone, Default)]
struct Lots {
    /// Each payout rounded down by itself.
    rounded: Vec<U256>,
    /// Their sum without rounding, scaled by 1e18.
    exact: U512,
}

/// A zone whose ledger is checked against [`Lots`].
struct Zone {
    tokens: Vec<TIP20Token>,
    holders: Vec<Address>,
    ledger: ZoneIssuerActions,
    /// By asset, holder and payout token.
    lots: BTreeMap<(Address, Address, Address), Lots>,
    /// What each cancelled token turned into.
    conversions: HashMap<Address, Option<(Address, U256)>>,
    blocked: HashSet<(Address, Address)>,
}

/// Runs `f` like a transaction. Nothing a holder or an issuer does may cause a system error.
fn transact<R>(f: impl FnOnce() -> Result<R>) -> Option<R> {
    let guard = StorageCtx.checkpoint();
    match f() {
        Ok(value) => {
            guard.commit();
            Some(value)
        }
        Err(err) => {
            assert!(!err.is_system_error(), "{err:?}");
            None
        }
    }
}

impl Zone {
    fn new() -> Result<Self> {
        let holders = (1..=HOLDERS as u8)
            .map(Address::repeat_byte)
            .collect::<Vec<_>>();
        let tokens = (0..TOKENS)
            .map(|_| {
                holders
                    .iter()
                    .fold(
                        TIP20Setup::create("Token", "TKN", ADMIN)
                            .with_issuer(ADMIN)
                            .with_transfer_policy(TIP403Setup::blacklist(ADMIN)),
                        |setup, &holder| setup.with_issuer(holder),
                    )
                    .apply()
            })
            .collect::<Result<_>>()?;
        Ok(Self {
            tokens,
            holders,
            ledger: ZoneIssuerActions::new(),
            lots: BTreeMap::new(),
            conversions: HashMap::new(),
            blocked: HashSet::new(),
        })
    }

    fn step(&mut self, step: Step) -> Result<()> {
        let sequencer = Address::repeat_byte(0x5e);
        match step {
            Step::Mint { token, to, amount } => {
                let to = *self.holders.get(to).unwrap_or(&ZONE_ISSUER_ACTIONS_ADDRESS);
                let token = &mut self.tokens[token];
                let amount = U256::from(amount);
                transact(|| token.mint(ADMIN, ITIP20::mintCall { to, amount }));
            }
            Step::Burn {
                token,
                from,
                amount,
            } => {
                let (token, from) = (&mut self.tokens[token], self.holders[from]);
                let amount = U256::from(amount);
                transact(|| token.burn(from, ITIP20::burnCall { amount }));
            }
            Step::Transfer {
                token,
                from,
                to,
                amount,
            } => {
                let to = *self.holders.get(to).unwrap_or(&ZONE_ISSUER_ACTIONS_ADDRESS);
                let (token, from) = (&mut self.tokens[token], self.holders[from]);
                let amount = U256::from(amount);
                transact(|| token.transfer(from, ITIP20::transferCall { to, amount }));
            }
            Step::Fee {
                token,
                payer,
                spent,
                unused,
            } => {
                let (token, payer) = (&mut self.tokens[token], self.holders[payer]);
                let (spent, unused) = (U256::from(spent), U256::from(unused));
                transact(|| {
                    token.transfer_fee_pre_tx(payer, spent + unused)?;
                    token.transfer_fee_post_tx(payer, unused, spent)?;
                    token._transfer(
                        TIP_FEE_MANAGER_ADDRESS,
                        &Recipient::direct(sequencer),
                        spent,
                    )
                });
            }
            Step::ForcedWithdrawal {
                token,
                account,
                amount,
            } => {
                self.claim(token, account, true)?;
                let (token, account) = (&mut self.tokens[token], self.holders[account]);
                let (amount, balance) = (U256::from(amount), token.get_balance(account)?);
                let burned = token.zone_forced_burn(account, amount)?;
                let cancelled = self.conversions.contains_key(&token.address());
                assert_eq!(
                    burned,
                    if cancelled {
                        U256::ZERO
                    } else {
                        amount.min(balance)
                    }
                );
            }
            Step::Distribute {
                asset,
                payout_token,
                rate,
                funded,
                cancel,
            } => self.distribute(asset, payout_token, U256::from(rate), funded, cancel)?,
            Step::Claim { asset, account } => self.claim(asset, account, false)?,
            Step::Block {
                token,
                account,
                blocked,
            } => {
                let (token, account) = (&self.tokens[token], self.holders[account]);
                TIP403Registry::new().modify_policy_blacklist(
                    ADMIN,
                    ITIP403Registry::modifyPolicyBlacklistCall {
                        policyId: token.transfer_policy_id()?,
                        account,
                        restricted: blocked,
                    },
                )?;
                if blocked {
                    self.blocked.insert((token.address(), account));
                } else {
                    self.blocked.remove(&(token.address(), account));
                }
            }
        }
        self.check()
    }

    fn distribute(
        &mut self,
        asset: usize,
        payout_token: usize,
        rate: U256,
        funded: u16,
        cancel: bool,
    ) -> Result<()> {
        let (asset, payout_token) = (&self.tokens[asset], &self.tokens[payout_token]);
        let supply = asset.total_supply()?;
        let unclaimed = asset.get_balance(ZONE_ISSUER_ACTIONS_ADDRESS)?;
        let needed = (rate * supply).div_ceil(ONE);
        let entry = Distribution {
            funding: needed * U256::from(funded) / U256::from(256),
            ..distribution(asset, payout_token, rate, 0, cancel)
        };
        let (kept_before, payout_supply) = (
            payout_token.get_balance(ZONE_ISSUER_ACTIONS_ADDRESS)?,
            payout_token.total_supply()?,
        );

        let Some(applied) = transact(|| self.ledger.apply_distribution(&entry)) else {
            assert!(
                self.conversions.contains_key(&asset.address())
                    || !rate.is_zero()
                        && (self.conversions.contains_key(&payout_token.address())
                            || cancel && asset.address() == payout_token.address()
                            || payout_supply + needed > payout_token.supply_cap()?),
                "refused {entry:?}"
            );
            return Ok(());
        };

        let entitled = if cancel { supply } else { supply - unclaimed };
        assert_eq!(applied.supply_at_record, entitled);
        assert_eq!(applied.kept, (applied.rate * entitled).div_ceil(ONE));
        assert!(applied.kept <= entry.funding);
        if funded >= 256 {
            assert_eq!(applied.rate, rate);
        }
        assert_eq!(applied.returned, if cancel { supply } else { U256::ZERO });
        assert_eq!(
            payout_token.get_balance(ZONE_ISSUER_ACTIONS_ADDRESS)? - kept_before,
            applied.kept
        );

        for &holder in &self.holders {
            let balance = asset.get_balance(holder)?;
            let lots = self
                .lots
                .entry((asset.address(), holder, payout_token.address()))
                .or_default();
            lots.rounded.push(balance * applied.rate / ONE);
            lots.exact += U512::from(balance * applied.rate);
        }
        if cancel {
            self.conversions.insert(
                asset.address(),
                (!applied.rate.is_zero()).then(|| (payout_token.address(), applied.rate)),
            );
        }
        Ok(())
    }

    /// Returns the bounds of what `lots` in `token` are worth, the upper one scaled by 1e18, and the
    /// token they are paid in. Every lot is converted by itself.
    fn worth(&self, mut token: Address, lots: &Lots) -> Option<(Address, U256, U512)> {
        let mut lots = lots.clone();
        while let Some(conversion) = self.conversions.get(&token) {
            let (payout_token, rate) = (*conversion)?;
            token = payout_token;
            for lot in &mut lots.rounded {
                *lot = *lot * rate / ONE;
            }
            lots.exact = (lots.exact * U512::from(rate)).div_ceil(U512::from(ONE));
        }
        Some((token, lots.rounded.into_iter().sum(), lots.exact))
    }

    /// Claims and compares what is paid with the snapshots.
    fn claim(&mut self, asset: usize, account: usize, forced: bool) -> Result<()> {
        let (asset, account) = (self.tokens[asset].address(), self.holders[account]);
        // By the token that is really paid: the bounds and the payout tokens they come from.
        let mut owed = BTreeMap::<_, (U256, U512, Vec<_>)>::new();
        for (&(lots_asset, holder, payout_token), lots) in &self.lots {
            if (lots_asset, holder) == (asset, account)
                && let Some((paid_in, at_least, at_most)) = self.worth(payout_token, lots)
            {
                let owed = owed.entry(paid_in).or_default();
                owed.0 += at_least;
                owed.1 += at_most;
                owed.2.push(payout_token);
            }
        }
        let mut before = Vec::new();
        for token in &self.tokens {
            before.push((
                token.get_balance(account)?,
                self.ledger
                    .pending_distribution(asset, token.address(), account)?,
            ));
        }

        let succeeded = transact(|| self.ledger.claim(account, asset, forced)).is_some();

        let (mut paid_any, mut refused_any) = (false, false);
        for (token, (balance, pending)) in self.tokens.iter().zip(before) {
            let (at_least, at_most, payout_tokens) =
                owed.remove(&token.address()).unwrap_or_default();
            assert!(pending >= at_least, "{pending} < {at_least}");
            assert!(
                U512::from(pending) * U512::from(ONE) <= at_most,
                "{pending} > {at_most} / 1e18"
            );

            // The policies have a single list, so an issuer can always pay.
            let allowed = forced || !self.blocked.contains(&(token.address(), account));
            let paid = token.get_balance(account)? - balance;
            assert_eq!(paid, if allowed { pending } else { U256::ZERO });
            paid_any |= !paid.is_zero();
            refused_any |= !allowed && !pending.is_zero();
            if allowed && succeeded {
                for payout_token in payout_tokens {
                    self.lots.remove(&(asset, account, payout_token));
                }
            }
        }
        assert_eq!(succeeded, paid_any || !refused_any);
        Ok(())
    }

    /// Checks supplies and that the ledger can pay everybody.
    fn check(&self) -> Result<()> {
        let accounts = self.holders.iter().copied().chain([
            ZONE_ISSUER_ACTIONS_ADDRESS,
            TIP_FEE_MANAGER_ADDRESS,
            Address::repeat_byte(0x5e),
        ]);
        for token in &self.tokens {
            let balances = accounts
                .clone()
                .map(|account| token.get_balance(account))
                .sum::<Result<U256>>()?;
            let cancelled = self.conversions.contains_key(&token.address());
            assert_eq!(self.ledger.is_asset_cancelled(token.address())?, cancelled);
            assert_eq!(
                token.total_supply()?,
                if cancelled { U256::ZERO } else { balances }
            );
            assert_eq!(token.get_balance(TIP_FEE_MANAGER_ADDRESS)?, U256::ZERO);

            let mut owed = U256::ZERO;
            for asset in &self.tokens {
                for &holder in &self.holders {
                    owed += self.ledger.pending_distribution(
                        asset.address(),
                        token.address(),
                        holder,
                    )?;
                }
            }
            assert!(owed <= token.get_balance(ZONE_ISSUER_ACTIONS_ADDRESS)?);
        }
        Ok(())
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(48))]

    #[test]
    fn payouts_match_a_snapshot_at_each_distribution(
        steps in prop::collection::vec(step(), 1..60),
    ) {
        in_zone(|| -> Result<()> {
            let mut zone = Zone::new()?;
            for token in 0..TOKENS {
                for to in 0..HOLDERS {
                    zone.step(Step::Mint { token, to, amount: 1000 * (token + to) as u64 })?;
                }
            }
            for step in steps {
                zone.step(step)?;
            }

            // Whatever happened, everybody can claim everything once no policy is in the way.
            for token in 0..TOKENS {
                for account in 0..HOLDERS {
                    zone.step(Step::Block { token, account, blocked: false })?;
                }
            }
            for asset in 0..TOKENS {
                for account in 0..HOLDERS {
                    zone.step(Step::Claim { asset, account })?;
                }
            }
            for asset in &zone.tokens {
                for payout_token in &zone.tokens {
                    for &holder in &zone.holders {
                        assert_eq!(
                            zone.ledger.pending_distribution(
                                asset.address(),
                                payout_token.address(),
                                holder,
                            )?,
                            U256::ZERO
                        );
                    }
                }
            }
            Ok(())
        })
        .unwrap();
    }
}
