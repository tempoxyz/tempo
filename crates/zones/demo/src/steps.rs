//! The steps of the story after the first one, with the exact numbers they must end in.
//!
//! A step consists of parts. A transaction is the last thing a part does, so a step that failed can
//! run again and goes on where it stopped.

use std::time::Duration;

use alloy::{
    eips::BlockNumberOrTag,
    primitives::{Address, U256},
    providers::Provider as _,
    rpc::types::Filter,
    sol_types::SolEvent as _,
};
use eyre::{Result, eyre};
use tempo_contracts::{
    precompiles::{ITIP20, ITIP403Registry, TIP403_REGISTRY_ADDRESS},
    zones::{IZoneIssuerActions, ZONE_ISSUER_ACTIONS_ADDRESS, ZonePortal},
};

use crate::{
    amount::Token,
    board::{Board, Deed, Journal},
    cast::Person,
    demo::{Action, Demo, settled},
    setup,
    state::Place,
    story::StepId,
    wallet::{call, poll_until},
    zone::deposit_calls,
};

/// Symbol of the stock from the second step on.
const NEW_SYMBOL: &str = "ACMG";

/// Name of the stock from the second step on.
const NEW_NAME: &str = "Acme Group";

/// Seconds from the announcement of the split until it counts.
const SPLIT_DELAY: u64 = 5;

/// How long both chains may take to reach the time of the split.
const SPLIT_LIMIT: Duration = Duration::from_secs(60);

/// Dividend for one ACME, in base units of dUSD.
const DIVIDEND: u64 = 1_000_000;

/// Interest for one dUSD, scaled by 1e18.
const INTEREST: u64 = 10_000_000_000_000_000;

/// Price of one ACME in the merger, in base units of dUSD.
const PRICE: u64 = 1_700_000_000;

/// Runs `step` and writes everything it does onto `board`.
///
/// `finish` runs before the board says that the step is over.
pub async fn run(
    demo: &Demo,
    board: &Board,
    step: StepId,
    finish: impl AsyncFnOnce(),
) -> Result<()> {
    let mut journal = board.begin(step);
    let outcome = match step {
        StepId::Start => setup::start(demo, &mut journal).await,
        StepId::Payments => payments(demo, &mut journal).await,
        StepId::Rename => rename(demo, &mut journal).await,
        StepId::Split => split(demo, &mut journal).await,
        StepId::Dividend => dividend(demo, &mut journal).await,
        StepId::Interest => interest(demo, &mut journal).await,
        StepId::Seize => seize(demo, &mut journal).await,
        StepId::Block => block(demo, &mut journal).await,
        StepId::Merger => merger(demo, &mut journal).await,
        StepId::Reconcile => reconcile(demo, &mut journal).await,
    };
    finish().await;
    board.end(step, &outcome);
    outcome
}

async fn payments(demo: &Demo, journal: &mut Journal<'_>) -> Result<()> {
    journal
        .part(async |journal| pay(demo, journal, Person::Bob, Person::Carol, 5).await)
        .await?;
    journal
        .part(async |journal| {
            let bob = demo.zone_balance(Token::Acme, Person::Bob).await?;
            journal.check(Place::Zone, "Bob's ACME after the first payment", "35", bob);
            let carol = demo.zone_balance(Token::Acme, Person::Carol).await?;
            journal.check(
                Place::Zone,
                "Carol's ACME after the first payment",
                "965",
                carol,
            );
            pay(demo, journal, Person::Carol, Person::Bob, 5).await
        })
        .await?;
    journal
        .part(async |journal| {
            let bob = demo.zone_balance(Token::Acme, Person::Bob).await?;
            journal.check(Place::Zone, "Bob's ACME at the end", "40", bob);
            let carol = demo.zone_balance(Token::Acme, Person::Carol).await?;
            journal.check(Place::Zone, "Carol's ACME at the end", "960", carol);

            let action = payment(demo, Person::Carol, Person::Mallory, "ACME", 1);
            let action = Action {
                what: "Tries to pay Mallory 1 ACME".to_string(),
                ..action
            };
            let answer = demo.try_in_vain(journal, Place::Zone, action).await?;
            journal.check(Place::Zone, "Payment to Mallory", "PolicyForbids", answer);

            demo.settle_zone().await?;
            let held = demo.tempo_balance(Token::Acme, demo.portal()).await?;
            journal.check(Place::Tempo, "ACME held by the portal", "1000", held);
            let visible = visible_payments(demo).await?;
            journal.check(
                Place::Tempo,
                "Payments of Bob and Carol that Tempo shows",
                "0",
                visible,
            );
            Ok(())
        })
        .await
}

async fn rename(demo: &Demo, journal: &mut Journal<'_>) -> Result<()> {
    let token = demo.token(Token::Acme);
    journal
        .part(async |journal| {
            let action = Action {
                who: Person::Acme,
                what: format!("Renames the token to {NEW_NAME}, {NEW_SYMBOL}"),
                call: format!("setName(\"{NEW_NAME}\"), setSymbol(\"{NEW_SYMBOL}\")"),
                calls: vec![
                    call(
                        token,
                        ITIP20::setNameCall {
                            newName: NEW_NAME.to_string(),
                        },
                    ),
                    call(
                        token,
                        ITIP20::setSymbolCall {
                            newSymbol: NEW_SYMBOL.to_string(),
                        },
                    ),
                ],
            };
            demo.perform(journal, Place::Tempo, action).await?;
            Ok(())
        })
        .await?;
    journal
        .part(async |journal| {
            demo.sync_zone().await?;
            let deed = Deed {
                place: Place::Zone,
                who: "Private zone".to_string(),
                what: "Shows the new name with the next Tempo block".to_string(),
                call: "name(), symbol()".to_string(),
            };
            journal.record(deed, None, true);
            for (place, wallet) in [
                (Place::Tempo, demo.tempo(Person::Alice)),
                (Place::Zone, demo.zone(Person::Bob)),
            ] {
                let symbol = wallet.read(token, ITIP20::symbolCall {}).await?;
                journal.check(place, "Symbol", NEW_SYMBOL, symbol);
                let name = wallet.read(token, ITIP20::nameCall {}).await?;
                journal.check(place, "Name", NEW_NAME, name);
            }
            Ok(())
        })
        .await
}

async fn split(demo: &Demo, journal: &mut Journal<'_>) -> Result<()> {
    let token = demo.token(Token::Acme);
    let (alice, bob) = (demo.tempo(Person::Alice), demo.zone(Person::Bob));
    journal
        .part(async |journal| {
            let at = demo.latest_time(Place::Tempo).await? + SPLIT_DELAY;
            let action = Action {
                who: Person::Acme,
                what: format!("Schedules the multiplier 4, {SPLIT_DELAY} seconds from now"),
                call: format!("setUIMultiplier(4, now + {SPLIT_DELAY} s)"),
                calls: vec![call(
                    token,
                    ITIP20::setUIMultiplierCall {
                        newMultiplier: Token::Acme.units(4),
                        effectiveAtTimestamp: U256::from(at),
                    },
                )],
            };
            demo.perform(journal, Place::Tempo, action).await?;
            Ok(())
        })
        .await?;
    journal
        .part(async |journal| {
            // Questions about the time before are about the blocks that brought the announcement,
            // so the answers do not depend on when somebody asks.
            let (block, at) = announced_split(demo).await?;
            let zone_block = demo.first_block_with(block).await?;
            for (place, wallet, name, shares) in [
                (Place::Tempo, alice.at(block), "Alice", "100"),
                (Place::Zone, bob.at(zone_block), "Bob", "40"),
            ] {
                let account = wallet.address();
                let shown = wallet
                    .read(token, ITIP20::balanceOfUICall { account })
                    .await?;
                let what = format!("{name}'s shares shown before");
                journal.check(place, what, shares, Token::Acme.format(shown));
                let next = wallet.read(token, ITIP20::newUIMultiplierCall {}).await?;
                let time = wallet.read(token, ITIP20::effectiveAtCall {}).await?;
                journal.check(
                    place,
                    "Next multiplier and when it counts",
                    format!("4 at {at}"),
                    format!("{} at {time}", Token::Acme.format(next)),
                );
            }

            for place in [Place::Tempo, Place::Zone] {
                poll_until(
                    &format!("{} has reached the time of the split", place.id()),
                    SPLIT_LIMIT,
                    async || Ok((demo.latest_time(place).await? >= at).then_some(())),
                )
                .await?;
            }
            for (place, wallet, name, tokens, shares) in [
                (Place::Tempo, alice, "Alice", "100", "400"),
                (Place::Zone, bob, "Bob", "40", "160"),
            ] {
                let account = wallet.address();
                let raw = wallet
                    .read(token, ITIP20::balanceOfCall { account })
                    .await?;
                journal.check(
                    place,
                    format!("{name}'s tokens"),
                    tokens,
                    Token::Acme.format(raw),
                );
                let shown = wallet
                    .read(token, ITIP20::balanceOfUICall { account })
                    .await?;
                let shown = Token::Acme.format(shown);
                journal.check(place, format!("{name}'s shares shown"), shares, shown);
            }
            let deed = Deed {
                place: Place::Zone,
                who: "Private zone".to_string(),
                what: "Shows four shares for each token from the same second on".to_string(),
                call: "balanceOfUI(Bob)".to_string(),
            };
            journal.record(deed, None, true);
            let held = demo.tempo_balance(Token::Acme, demo.portal()).await?;
            journal.check(Place::Tempo, "Tokens held by the portal", "1000", held);
            let supply = demo
                .tempo_amount(Token::Acme, ITIP20::totalSupplyCall {})
                .await?;
            journal.check(Place::Tempo, "Total supply in tokens", "1100", supply);
            Ok(())
        })
        .await
}

async fn dividend(demo: &Demo, journal: &mut Journal<'_>) -> Result<()> {
    let acme = demo.token(Token::Acme);
    journal
        .part(async |journal| {
            let dividend = ZonePortal::distributeCall {
                asset: acme,
                payoutToken: demo.token(Token::Dusd),
                rate: U256::from(DIVIDEND),
                cancelAsset: false,
                refundRecipient: demo.address(Person::Acme),
            };
            let action = Action {
                who: Person::Acme,
                what: format!(
                    "Pauses {NEW_SYMBOL} and pays 1.00 dUSD for each token in the zone, in one \
                     transaction"
                ),
                call: format!("pause, distribute({NEW_SYMBOL}, dUSD, 1.00)"),
                calls: vec![
                    call(acme, ITIP20::pauseCall {}),
                    call(demo.portal(), dividend),
                ],
            };
            demo.perform(journal, Place::Tempo, action).await?;
            Ok(())
        })
        .await?;
    journal
        .part(async |journal| {
            // In a later block: who deposits after `distribute` in the same one is neither in the
            // zone's record nor among the holders on Tempo at its end.
            let payment = ITIP20::transferCall {
                to: demo.address(Person::Alice),
                amount: Token::Dusd.units(100),
            };
            let action = Action {
                who: Person::Acme,
                what: format!("Pays Alice the same on Tempo and unpauses {NEW_SYMBOL}"),
                call: "transfer(Alice, 100), unpause".to_string(),
                calls: vec![
                    call(demo.token(Token::Dusd), payment),
                    call(acme, ITIP20::unpauseCall {}),
                ],
            };
            demo.perform(journal, Place::Tempo, action).await?;
            Ok(())
        })
        .await?;
    journal
        .part(async |journal| {
            demo.sync_zone().await?;
            let alice = demo
                .tempo_balance(Token::Dusd, demo.address(Person::Alice))
                .await?;
            journal.check(Place::Tempo, "Alice's dUSD", "100", alice);
            let held = demo.tempo_balance(Token::Dusd, demo.portal()).await?;
            journal.check(Place::Tempo, "dUSD the portal pulled", "1000", held);
            for (person, expected) in [(Person::Bob, "40"), (Person::Carol, "960")] {
                let what = format!("dUSD {} can claim", person.name());
                let pending = demo.pending(Token::Acme, person).await?;
                journal.check(Place::Zone, what, expected, pending);
            }
            let question = demo.pending_call(Token::Acme, Person::Bob);
            let action = Action {
                who: Person::Mallory,
                what: "Asks how much Bob can claim".to_string(),
                call: format!("pendingDistribution({NEW_SYMBOL}, dUSD, Bob)"),
                calls: vec![call(ZONE_ISSUER_ACTIONS_ADDRESS, question)],
            };
            let answer = demo.try_in_vain(journal, Place::Zone, action).await?;
            journal.check(
                Place::Zone,
                "Mallory asks for Bob's claim",
                "Unauthorized",
                answer,
            );
            claim(
                demo,
                journal,
                Person::Bob,
                &[(Token::Acme, NEW_SYMBOL)],
                "40",
            )
            .await
        })
        .await?;
    journal
        .part(async |journal| {
            claim(
                demo,
                journal,
                Person::Carol,
                &[(Token::Acme, NEW_SYMBOL)],
                "960",
            )
            .await
        })
        .await?;
    journal
        .part(async |journal| {
            for (person, expected) in [(Person::Bob, "40"), (Person::Carol, "960")] {
                let what = format!("{}'s dUSD", person.name());
                let balance = demo.zone_balance(Token::Dusd, person).await?;
                journal.check(Place::Zone, what, expected, balance);
                let what = format!("dUSD {} can still claim", person.name());
                let pending = demo.pending(Token::Acme, person).await?;
                journal.check(Place::Zone, what, "0", pending);
            }
            demo.settle_zone().await?;
            let rest = demo
                .tempo_balance(Token::Dusd, demo.address(Person::Acme))
                .await?;
            journal.check(
                Place::Tempo,
                "Acme Corp's dUSD, nothing came back",
                "2998900",
                rest,
            );
            Ok(())
        })
        .await
}

async fn interest(demo: &Demo, journal: &mut Journal<'_>) -> Result<()> {
    let dusd = demo.token(Token::Dusd);
    journal
        .part(async |journal| {
            let bank = demo.address(Person::Bank);
            let mut calls = Vec::new();
            for person in [Person::Alice, Person::Acme] {
                let to = demo.address(person);
                let amount = one_percent(demo, to).await?;
                calls.push(call(dusd, ITIP20::mintCall { to, amount }));
            }
            let funding = ITIP20::mintCall {
                to: bank,
                amount: one_percent(demo, demo.portal()).await?,
            };
            let interest = ZonePortal::distributeCall {
                asset: dusd,
                payoutToken: dusd,
                rate: U256::from(INTEREST),
                cancelAsset: false,
                refundRecipient: bank,
            };
            calls.extend([call(dusd, funding), call(demo.portal(), interest)]);
            let action = Action {
                who: Person::Bank,
                what: "Pays 1% interest in the zone and to the holders on Tempo".to_string(),
                call: "mint(…, 1%), distribute(dUSD, dUSD, 0.01)".to_string(),
                calls,
            };
            demo.perform(journal, Place::Tempo, action).await?;
            Ok(())
        })
        .await?;
    journal
        .part(async |journal| {
            demo.sync_zone().await?;
            let alice = demo
                .tempo_balance(Token::Dusd, demo.address(Person::Alice))
                .await?;
            journal.check(Place::Tempo, "Alice's dUSD", "101", alice);
            let bob = demo.pending(Token::Dusd, Person::Bob).await?;
            journal.check(Place::Zone, "Interest Bob can claim", "0.4", bob);
            claim(demo, journal, Person::Bob, &[(Token::Dusd, "dUSD")], "0.40").await
        })
        .await?;
    journal
        .part(async |journal| {
            let bob = demo.zone_balance(Token::Dusd, Person::Bob).await?;
            journal.check(Place::Zone, "Bob's dUSD", "40.4", bob);
            let carol = demo.zone_balance(Token::Dusd, Person::Carol).await?;
            journal.check(
                Place::Zone,
                "Carol's dUSD, she has not claimed",
                "960",
                carol,
            );
            let carol = demo.pending(Token::Dusd, Person::Carol).await?;
            journal.check(Place::Zone, "Interest Carol can claim", "9.6", carol);
            Ok(())
        })
        .await
}

async fn seize(demo: &Demo, journal: &mut Journal<'_>) -> Result<()> {
    let acme = demo.token(Token::Acme);
    let (alice, court) = (demo.address(Person::Alice), demo.address(Person::Court));
    journal
        .part(async |journal| {
            let freeze = ITIP20::setFrozenTokensCall {
                account: alice,
                amount: Token::Acme.units(30),
            };
            let action = Action {
                who: Person::Acme,
                what: format!("Freezes 30 of Alice's {NEW_SYMBOL}"),
                call: "setFrozenTokens(Alice, 30)".to_string(),
                calls: vec![call(acme, freeze)],
            };
            demo.perform(journal, Place::Tempo, action).await?;
            Ok(())
        })
        .await?;
    journal
        .part(async |journal| {
            for (amount, expected) in [(70, "yes"), (71, "no")] {
                let question = ITIP20::canTransferCall {
                    from: alice,
                    to: court,
                    amount: Token::Acme.units(amount),
                };
                let allowed = demo.tempo(Person::Alice).read(acme, question).await?;
                let what = format!("Alice may move {amount}");
                journal.check(Place::Tempo, what, expected, yes_or_no(allowed));
            }
            let seizure = ITIP20::forcedTransferCall {
                from: alice,
                to: court,
                amount: Token::Acme.units(80),
            };
            let withdrawal = ZonePortal::forceWithdrawCall {
                asset: acme,
                account: demo.address(Person::Carol),
                amount: Token::Acme.units(10),
                to: court,
            };
            let action = Action {
                who: Person::Acme,
                what: format!("Moves {NEW_SYMBOL} to the court: 80 from Alice, 10 from Carol"),
                call: format!(
                    "forcedTransfer(Alice, Court, 80), \
                     forceWithdraw({NEW_SYMBOL}, Carol, 10, Court)"
                ),
                calls: vec![call(acme, seizure), call(demo.portal(), withdrawal)],
            };
            demo.perform(journal, Place::Tempo, action).await?;
            Ok(())
        })
        .await?;
    journal
        .part(async |journal| {
            demo.sync_zone().await?;
            let deed = Deed {
                place: Place::Zone,
                who: "Private zone".to_string(),
                what: format!("Takes 10 {NEW_SYMBOL} from Carol for the court"),
                call: format!("forceWithdraw({NEW_SYMBOL}, Carol, 10, Court)"),
            };
            journal.record(deed, None, true);
            let carol = demo.zone_balance(Token::Acme, Person::Carol).await?;
            journal.check(Place::Zone, format!("Carol's {NEW_SYMBOL}"), "950", carol);
            let left = demo.tempo_balance(Token::Acme, alice).await?;
            journal.check(Place::Tempo, format!("Alice's {NEW_SYMBOL}"), "20", left);
            let frozen = ITIP20::getFrozenTokensCall { account: alice };
            let frozen = demo.tempo_amount(Token::Acme, frozen).await?;
            journal.check(Place::Tempo, "The frozen part of it", "20", frozen);

            let received =
                settled("90", async || demo.tempo_balance(Token::Acme, court).await).await?;
            journal.check(
                Place::Tempo,
                format!("The court's {NEW_SYMBOL}"),
                "90",
                received,
            );
            Ok(())
        })
        .await
}

async fn block(demo: &Demo, journal: &mut Journal<'_>) -> Result<()> {
    let acme = demo.token(Token::Acme);
    let erin = demo.address(Person::Erin);
    journal
        .part(async |journal| {
            let list = demo
                .tempo(Person::Acme)
                .read(acme, ITIP20::transferPolicyIdCall {})
                .await?;
            let removal = ITIP403Registry::modifyPolicyWhitelistCall {
                policyId: list,
                account: erin,
                allowed: false,
            };
            let action = Action {
                who: Person::Acme,
                what: format!("Takes Erin off the list of who may hold {NEW_SYMBOL}"),
                call: "modifyPolicyWhitelist(Erin, false)".to_string(),
                calls: vec![call(TIP403_REGISTRY_ADDRESS, removal)],
            };
            demo.perform(journal, Place::Tempo, action).await?;
            Ok(())
        })
        .await?;
    journal
        .part(async |journal| {
            let question = ITIP20::canReceiveCall { account: erin };
            let allowed = demo.tempo(Person::Erin).read(acme, question).await?;
            let what = format!("Erin may receive {NEW_SYMBOL}");
            journal.check(Place::Tempo, what, "no", yes_or_no(allowed));
            Ok(())
        })
        .await
}

async fn merger(demo: &Demo, journal: &mut Journal<'_>) -> Result<()> {
    let (acme, dusd) = (demo.token(Token::Acme), demo.token(Token::Dusd));
    let issuer = demo.address(Person::Acme);
    journal
        .part(async |journal| {
            // A second list after a failed attempt does no harm: nothing uses the first one.
            let accounts = vec![demo.portal(), issuer];
            let what =
                "Lists only the portal and itself. With this list nobody else can move the token";
            let list = setup::create_list(demo, journal, Person::Acme, what, accounts).await?;
            let rate = U256::from(PRICE);
            let cash = ZonePortal::distributeCall {
                asset: acme,
                payoutToken: dusd,
                rate,
                cancelAsset: true,
                refundRecipient: issuer,
            };
            let lock = ITIP20::changeTransferPolicyIdCall { newPolicyId: list };
            let mut calls = vec![call(acme, lock), call(demo.portal(), cash)];
            for person in [Person::Alice, Person::Court] {
                let from = demo.address(person);
                let amount: U256 = demo
                    .tempo(Person::Acme)
                    .read(acme, ITIP20::balanceOfCall { account: from })
                    .await?;
                let price = amount * rate / Token::Acme.units(1);
                calls.push(call(acme, ITIP20::burnAtCall { from, amount }));
                calls.push(call(
                    dusd,
                    ITIP20::transferCall {
                        to: from,
                        amount: price,
                    },
                ));
            }
            let action = Action {
                who: Person::Acme,
                what: format!(
                    "Cancels {NEW_SYMBOL} everywhere and pays 1,700 dUSD for each, in one \
                     transaction"
                ),
                call: format!(
                    "changeTransferPolicyId, distribute({NEW_SYMBOL}, dUSD, 1700, cancel), \
                     burnAt ×2, transfer ×2"
                ),
                calls,
            };
            demo.perform(journal, Place::Tempo, action).await?;
            Ok(())
        })
        .await?;
    journal
        .part(async |journal| {
            demo.sync_zone().await?;
            for person in [Person::Bob, Person::Carol] {
                let balance = demo.zone_balance(Token::Acme, person).await?;
                let what = format!("{}'s {NEW_SYMBOL}", person.name());
                journal.check(Place::Zone, what, "0", balance);
            }
            let supply = demo.zone_supply(Token::Acme).await?;
            journal.check(Place::Zone, format!("Supply of {NEW_SYMBOL}"), "0", supply);

            let action = payment(demo, Person::Bob, Person::Carol, NEW_SYMBOL, 1);
            let action = Action {
                what: format!("Tries to pay Carol 1 {NEW_SYMBOL}"),
                ..action
            };
            let answer = demo.try_in_vain(journal, Place::Zone, action).await?;
            let what = format!("A payment in {NEW_SYMBOL}");
            journal.check(Place::Zone, what, "AssetCancelled", answer);

            let action = Action {
                who: Person::Acme,
                what: format!("Tries to deposit 1 {NEW_SYMBOL} into the private zone"),
                call: format!("deposit({NEW_SYMBOL}, 1)"),
                calls: deposit_calls(
                    demo.tempo(Person::Acme),
                    demo.portal(),
                    acme,
                    Token::Acme.units(1),
                )
                .await?,
            };
            let answer = demo.try_in_vain(journal, Place::Tempo, action).await?;
            journal.check(
                Place::Tempo,
                "New deposits into the private zone",
                "AssetCancelled",
                answer,
            );
            claim(
                demo,
                journal,
                Person::Bob,
                &[(Token::Acme, NEW_SYMBOL)],
                "68,000",
            )
            .await
        })
        .await?;
    journal
        .part(async |journal| {
            let assets = [(Token::Acme, NEW_SYMBOL), (Token::Dusd, "dUSD")];
            claim(demo, journal, Person::Carol, &assets, "1,615,009.60").await
        })
        .await?;
    journal
        .part(async |journal| {
            for (person, expected) in [(Person::Bob, "68040.4"), (Person::Carol, "1615969.6")] {
                let balance = demo.zone_balance(Token::Dusd, person).await?;
                journal.check(
                    Place::Zone,
                    format!("{}'s dUSD", person.name()),
                    expected,
                    balance,
                );
            }
            for (person, expected) in [(Person::Alice, "34101"), (Person::Court, "153000")] {
                let balance = demo
                    .tempo_balance(Token::Dusd, demo.address(person))
                    .await?;
                journal.check(
                    Place::Tempo,
                    format!("{}'s dUSD", person.name()),
                    expected,
                    balance,
                );
            }
            let returned = settled("990", async || {
                demo.tempo_balance(Token::Acme, issuer).await
            })
            .await?;
            let what = format!("{NEW_SYMBOL} that came back from the zone");
            journal.check(Place::Tempo, what, "990", returned);
            let amount = demo
                .tempo(Person::Acme)
                .read(acme, ITIP20::balanceOfCall { account: issuer })
                .await?;
            let action = Action {
                who: Person::Acme,
                what: format!("Burns the {NEW_SYMBOL} that came back"),
                call: format!("burn({})", Token::Acme.format(amount)),
                calls: vec![call(acme, ITIP20::burnCall { amount })],
            };
            demo.perform(journal, Place::Tempo, action).await?;
            Ok(())
        })
        .await
}

async fn reconcile(demo: &Demo, journal: &mut Journal<'_>) -> Result<()> {
    journal
        .part(async |journal| {
            let supply = demo
                .tempo_amount(Token::Acme, ITIP20::totalSupplyCall {})
                .await?;
            journal.check(
                Place::Tempo,
                format!("Total supply of {NEW_SYMBOL}"),
                "0",
                supply,
            );
            let held = demo.tempo_balance(Token::Dusd, demo.portal()).await?;
            journal.check(
                Place::Tempo,
                "dUSD held for the private zone",
                "1684010",
                held,
            );
            let owed = demo.zone_supply(Token::Dusd).await?;
            journal.check(
                Place::Zone,
                "dUSD owed in the private zone",
                "1684010",
                owed,
            );
            Ok(())
        })
        .await
}

/// The Tempo block in which the issuer announced the split, and the time from which it counts.
async fn announced_split(demo: &Demo) -> Result<(u64, u64)> {
    let filter = Filter::new()
        .address(demo.token(Token::Acme))
        .event_signature(ITIP20::UIMultiplierUpdated::SIGNATURE_HASH)
        .from_block(BlockNumberOrTag::Earliest);
    let logs = demo
        .tempo(Person::Acme)
        .provider()
        .get_logs(&filter)
        .await?;
    let log = logs.last().ok_or_else(|| eyre!("no split on Tempo"))?;
    let update = ITIP20::UIMultiplierUpdated::decode_log(&log.inner)?;
    let block = log
        .block_number
        .ok_or_else(|| eyre!("a log without a block"))?;
    Ok((block, update.effectiveAtTimestamp.saturating_to()))
}

/// One percent of the dUSD `account` holds on Tempo.
async fn one_percent(demo: &Demo, account: Address) -> Result<U256> {
    let balance = demo
        .tempo(Person::Bank)
        .read(demo.token(Token::Dusd), ITIP20::balanceOfCall { account })
        .await?;
    Ok(balance / U256::from(100))
}

/// A payment of `amount` ACME in the private zone. `symbol` is what the token is called now.
fn payment(demo: &Demo, from: Person, to: Person, symbol: &str, amount: u64) -> Action {
    Action {
        who: from,
        what: format!("Pays {} {amount} {symbol}", to.name()),
        call: format!("transfer({}, {amount})", to.name()),
        calls: vec![call(
            demo.token(Token::Acme),
            ITIP20::transferCall {
                to: demo.address(to),
                amount: Token::Acme.units(amount),
            },
        )],
    }
}

/// Pays in ACME in the private zone.
async fn pay(
    demo: &Demo,
    journal: &Journal<'_>,
    from: Person,
    to: Person,
    amount: u64,
) -> Result<()> {
    demo.perform(
        journal,
        Place::Zone,
        payment(demo, from, to, "ACME", amount),
    )
    .await?;
    Ok(())
}

/// Claims what the private zone owes `person` for `assets`, which come with their current symbols.
/// `amount` is for the event log.
async fn claim(
    demo: &Demo,
    journal: &Journal<'_>,
    person: Person,
    assets: &[(Token, &str)],
    amount: &str,
) -> Result<()> {
    let texts = assets
        .iter()
        .map(|(_, symbol)| format!("claimDistributions({symbol})"));
    let action = Action {
        who: person,
        what: format!("Claims {amount} dUSD"),
        call: texts.collect::<Vec<_>>().join(", "),
        calls: assets
            .iter()
            .map(|(token, _)| {
                let asset = demo.token(*token);
                call(
                    ZONE_ISSUER_ACTIONS_ADDRESS,
                    IZoneIssuerActions::claimDistributionsCall { asset },
                )
            })
            .collect(),
    };
    demo.perform(journal, Place::Zone, action).await?;
    Ok(())
}

/// How many transfers of ACME on Tempo tell about a payment of Bob or Carol. Their deposits and
/// what they got from the issuer do not count.
async fn visible_payments(demo: &Demo) -> Result<String> {
    let filter = Filter::new()
        .address(demo.token(Token::Acme))
        .event_signature(ITIP20::Transfer::SIGNATURE_HASH)
        .from_block(BlockNumberOrTag::Earliest);
    let logs = demo
        .tempo(Person::Mallory)
        .provider()
        .get_logs(&filter)
        .await?;
    let private = [Person::Bob, Person::Carol].map(|person| demo.address(person));
    let mut payments = 0;
    for log in logs {
        let transfer = ITIP20::Transfer::decode_log(&log.inner)?;
        let out = private.contains(&transfer.from) && transfer.to != demo.portal();
        let into = private.contains(&transfer.to) && !transfer.from.is_zero();
        payments += u64::from(out || into);
    }
    Ok(payments.to_string())
}

fn yes_or_no(answer: bool) -> &'static str {
    if answer { "yes" } else { "no" }
}
