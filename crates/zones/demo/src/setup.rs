//! The first step: both tokens, everybody's money, and the way into the private zone.

use alloy::{
    primitives::{Address, U256, keccak256},
    sol_types::SolEvent as _,
};
use eyre::{Result, eyre};
use tempo_alloy::primitives::transaction::Call;
use tempo_contracts::{
    precompiles::{
        IRolesAuth, ITIP20, ITIP20Factory, ITIP403Registry, PATH_USD_ADDRESS,
        TIP20_FACTORY_ADDRESS, TIP403_REGISTRY_ADDRESS,
    },
    zones::{IZoneIdentity, ZONE_IDENTITY_ADDRESS, ZonePortal},
};

use crate::{
    amount::{Token, with_separators},
    board::{Deed, Journal},
    cast::Person,
    demo::{Action, Demo},
    state::Place,
    wallet::call,
    zone::deposit_calls,
};

/// Metadata key of the stock's number.
pub(crate) const ISIN: &str = "isin";

/// ACME that Alice keeps on Tempo.
const ALICE: u64 = 100;

/// ACME that Bob takes into the private zone.
const BOB: u64 = 40;

/// ACME that Carol takes into the private zone.
const CAROL: u64 = 960;

/// dUSD with which Acme Corp pays its holders.
const ACME_CASH: u64 = 3_000_000;

/// pathUSD everybody gets for fees.
const FEES: u64 = 1_000;

/// Issues both tokens and brings them into the private zone.
pub async fn start(demo: &Demo, journal: &mut Journal<'_>) -> Result<()> {
    journal
        .part(async |journal| {
            journal.say("Issuing ACME and dUSD");
            hand_out_fees(demo, journal).await?;
            let acme_list = list_holders(demo, journal, Token::Acme).await?;
            issue_acme(demo, journal, acme_list).await?;
            let dusd_list = list_holders(demo, journal, Token::Dusd).await?;
            issue_dusd(demo, journal, dusd_list).await?;

            journal.say("Opening the private zone");
            open_zone(demo, journal).await?;
            for (person, amount) in [(Person::Bob, BOB), (Person::Carol, CAROL)] {
                let action = Action {
                    who: person,
                    what: format!("Deposits {amount} ACME into the private zone"),
                    call: format!("deposit(ACME, {amount}, encrypted)"),
                    calls: deposit_calls(
                        demo.tempo(person),
                        demo.portal(),
                        demo.token(Token::Acme),
                        Token::Acme.units(amount),
                    )
                    .await?,
                };
                demo.perform(journal, Place::Tempo, action).await?;
            }
            compare(demo, journal).await
        })
        .await
}

async fn hand_out_fees(demo: &Demo, journal: &Journal<'_>) -> Result<()> {
    let amount = Token::Dusd.units(FEES);
    let action = Action {
        who: Person::Operator,
        what: format!(
            "Gives everybody {} pathUSD for fees",
            with_separators(&FEES.to_string())
        ),
        call: format!("transfer(everybody, {FEES})"),
        calls: Person::ALL
            .into_iter()
            .filter(|person| *person != Person::Operator)
            .map(|person| {
                let to = demo.address(person);
                call(PATH_USD_ADDRESS, ITIP20::transferCall { to, amount })
            })
            .collect(),
    };
    demo.perform(journal, Place::Tempo, action).await?;
    Ok(())
}

/// Lists everybody the page shows, and the portal, as holders of `token`. Mallory is not among them.
/// Returns the number of the list.
async fn list_holders(demo: &Demo, journal: &Journal<'_>, token: Token) -> Result<u64> {
    let everybody = Person::SHOWN.into_iter().map(|person| demo.address(person));
    let accounts = everybody.chain([demo.portal()]).collect();
    let what = format!("Lists who may hold {}", token.id());
    create_list(demo, journal, token.issuer(), &what, accounts).await
}

/// Creates a list of the only `accounts` that may hold a token. `who` keeps it, and `what` says so
/// in the event log. Returns the number of the list.
pub(crate) async fn create_list(
    demo: &Demo,
    journal: &Journal<'_>,
    who: Person,
    what: &str,
    accounts: Vec<Address>,
) -> Result<u64> {
    let action = Action {
        who,
        what: what.to_string(),
        call: format!(
            "createPolicyWithAccounts(whitelist, {} accounts)",
            accounts.len()
        ),
        calls: vec![call(
            TIP403_REGISTRY_ADDRESS,
            ITIP403Registry::createPolicyWithAccountsCall {
                admin: demo.address(who),
                policyType: ITIP403Registry::PolicyType::WHITELIST,
                accounts,
            },
        )],
    };
    let receipt = demo.perform(journal, Place::Tempo, action).await?;
    receipt
        .logs()
        .iter()
        .find_map(|log| ITIP403Registry::PolicyCreated::decode_log(&log.inner).ok())
        .map(|event| event.policyId)
        .ok_or_else(|| eyre!("the registry did not say which list it created"))
}

async fn issue_acme(demo: &Demo, journal: &Journal<'_>, list: u64) -> Result<()> {
    let token = demo.token(Token::Acme);
    let create = ITIP20Factory::createToken_2Call {
        name: "Acme Corp".to_string(),
        symbol: "ACME".to_string(),
        currency: String::new(),
        quoteToken: PATH_USD_ADDRESS,
        admin: demo.address(Person::Acme),
        salt: Demo::salt(),
        logoURI: String::new(),
        decimals: Token::Acme.decimals(),
        transferPolicyId: list,
    };
    let isin = ITIP20::setExtraMetadataCall {
        key: ISIN.to_string(),
        newValue: "US0000001126".to_string(),
    };
    let document = ITIP20::setContractURICall {
        newContractURI: "https://acme.example/share.json".to_string(),
    };
    let roles = [
        "ISSUER_ROLE",
        "PAUSE_ROLE",
        "UNPAUSE_ROLE",
        "BURN_BLOCKED_ROLE",
        "BURN_AT_ROLE",
        "FREEZE_ROLE",
        "FORCED_TRANSFER_ROLE",
        "CORPORATE_ACTION_ROLE",
    ];
    let action = Action {
        who: Person::Acme,
        what: "Creates ACME: 18 decimals, its own list of holders".to_string(),
        call: "createToken(\"Acme Corp\", \"ACME\", 18, …)".to_string(),
        calls: [call(TIP20_FACTORY_ADDRESS, create)]
            .into_iter()
            .chain(grants(demo, Token::Acme, &roles))
            .chain([call(token, isin), call(token, document)])
            .collect(),
    };
    demo.perform(journal, Place::Tempo, action).await?;

    let shares = [
        (Person::Alice, ALICE),
        (Person::Bob, BOB),
        (Person::Carol, CAROL),
    ];
    issue(demo, journal, Token::Acme, &shares).await
}

async fn issue_dusd(demo: &Demo, journal: &Journal<'_>, list: u64) -> Result<()> {
    let create = ITIP20Factory::createToken_2Call {
        name: "First Bank Deposit".to_string(),
        symbol: "dUSD".to_string(),
        currency: "USD".to_string(),
        quoteToken: PATH_USD_ADDRESS,
        admin: demo.address(Person::Bank),
        salt: Demo::salt(),
        logoURI: String::new(),
        decimals: Token::Dusd.decimals(),
        transferPolicyId: list,
    };
    let roles = ["ISSUER_ROLE", "CORPORATE_ACTION_ROLE"];
    let action = Action {
        who: Person::Bank,
        what: "Creates dUSD: 6 decimals, its own list of holders".to_string(),
        call: "createToken(\"First Bank Deposit\", \"dUSD\", 6, …)".to_string(),
        calls: [call(TIP20_FACTORY_ADDRESS, create)]
            .into_iter()
            .chain(grants(demo, Token::Dusd, &roles))
            .collect(),
    };
    demo.perform(journal, Place::Tempo, action).await?;
    issue(demo, journal, Token::Dusd, &[(Person::Acme, ACME_CASH)]).await
}

/// The calls with which the issuer of `token` gives itself `roles`.
fn grants(demo: &Demo, token: Token, roles: &[&str]) -> Vec<Call> {
    let account = demo.address(token.issuer());
    roles
        .iter()
        .map(|role| {
            let role = keccak256(role);
            call(
                demo.token(token),
                IRolesAuth::grantRoleCall { role, account },
            )
        })
        .collect()
}

/// Mints `token` for everybody in `shares`.
async fn issue(
    demo: &Demo,
    journal: &Journal<'_>,
    token: Token,
    shares: &[(Person, u64)],
) -> Result<()> {
    let list = |text: &dyn Fn(Person, u64) -> String| {
        shares
            .iter()
            .map(|(to, amount)| text(*to, *amount))
            .collect::<Vec<_>>()
            .join(", ")
    };
    let action = Action {
        who: token.issuer(),
        what: format!(
            "Issues {}",
            list(&|to, amount| format!(
                "{} {} to {}",
                with_separators(&amount.to_string()),
                token.id(),
                to.name()
            ))
        ),
        call: list(&|to, amount| format!("mint({}, {amount})", to.name())),
        calls: shares
            .iter()
            .map(|(to, amount)| {
                let mint = ITIP20::mintCall {
                    to: demo.address(*to),
                    amount: token.units(*amount),
                };
                call(demo.token(token), mint)
            })
            .collect(),
    };
    demo.perform(journal, Place::Tempo, action).await?;
    Ok(())
}

/// Lets both tokens into the private zone, and makes one organisation of everybody who acts there.
///
/// Mallory belongs to it too, so only the list of ACME can stop a payment to her.
async fn open_zone(demo: &Demo, journal: &Journal<'_>) -> Result<()> {
    let operator = demo.address(Person::Operator);
    let tokens = Token::ALL.map(|token| demo.token(token));
    let identity = |enforced| {
        call(
            demo.portal(),
            ZonePortal::setIdentityConfigCall {
                registrar: operator,
                enforced,
            },
        )
    };

    // The zone takes transactions only from accounts that hold something there.
    let own = deposit_calls(
        demo.tempo(Person::Operator),
        demo.portal(),
        PATH_USD_ADDRESS,
        Token::Dusd.units(1),
    )
    .await?;
    let action = Action {
        who: Person::Operator,
        what: "Lets ACME and dUSD into the private zone".to_string(),
        call: "enableToken(ACME), enableToken(dUSD), setIdentityConfig(Operator, false)"
            .to_string(),
        calls: tokens
            .into_iter()
            .map(|token| call(demo.portal(), ZonePortal::enableTokenCall { token }))
            .chain([identity(false)])
            .chain(own)
            .collect(),
    };
    demo.perform(journal, Place::Tempo, action).await?;
    demo.sync_zone().await?;

    let action = Action {
        who: Person::Operator,
        what: "Creates an organisation in the private zone".to_string(),
        call: "createOrg(Operator)".to_string(),
        calls: vec![call(
            ZONE_IDENTITY_ADDRESS,
            IZoneIdentity::createOrgCall { admin: operator },
        )],
    };
    let receipt = demo.perform(journal, Place::Zone, action).await?;
    let org = receipt
        .logs()
        .iter()
        .find_map(|log| IZoneIdentity::OrgCreated::decode_log(&log.inner).ok())
        .map(|event| event.orgId)
        .ok_or_else(|| eyre!("the zone did not say which organisation it created"))?;

    let members = [Person::Bob, Person::Carol, Person::Mallory];
    let rules = [
        call(
            ZONE_IDENTITY_ADDRESS,
            IZoneIdentity::addMembersCall {
                orgId: org,
                accounts: members.map(|person| demo.address(person)).to_vec(),
            },
        ),
        call(
            ZONE_IDENTITY_ADDRESS,
            IZoneIdentity::setEdgeCall {
                fromOrg: org,
                toOrg: org,
                tokens: tokens.to_vec(),
                allowed: true,
            },
        ),
        call(
            ZONE_IDENTITY_ADDRESS,
            IZoneIdentity::setL1PolicyCall {
                orgId: org,
                tokens: tokens.to_vec(),
                policy: IZoneIdentity::L1Policy {
                    openDeposit: true,
                    openWithdrawal: true,
                },
            },
        ),
    ];
    let action = Action {
        who: Person::Operator,
        what: "Lets Bob, Carol and Mallory pay each other in ACME and dUSD".to_string(),
        call: format!("addMembers({org}, …), setEdge({org}, {org}, …), setL1Policy({org}, …)"),
        calls: rules.to_vec(),
    };
    demo.perform(journal, Place::Zone, action).await?;

    let action = Action {
        who: Person::Operator,
        what: "Turns on the rules for organisations".to_string(),
        call: "setIdentityConfig(Operator, true)".to_string(),
        calls: vec![identity(true)],
    };
    demo.perform(journal, Place::Tempo, action).await?;

    for issuer in [Person::Acme, Person::Bank] {
        let action = Action {
            who: issuer,
            what: "Lets the portal collect the dUSD it pays out".to_string(),
            call: "approve(portal, unlimited)".to_string(),
            calls: vec![call(
                demo.token(Token::Dusd),
                ITIP20::approveCall {
                    spender: demo.portal(),
                    amount: U256::MAX,
                },
            )],
        };
        demo.perform(journal, Place::Tempo, action).await?;
    }
    Ok(())
}

/// Compares what everybody holds with the table the story starts from.
async fn compare(demo: &Demo, journal: &Journal<'_>) -> Result<()> {
    demo.sync_zone().await?;
    let deed = Deed {
        place: Place::Zone,
        who: "Private zone".to_string(),
        what: format!("Credits Bob {BOB} ACME and Carol {CAROL} ACME"),
        call: "advanceTempo".to_string(),
    };
    journal.record(deed, None, true);

    let alice = demo
        .tempo_balance(Token::Acme, demo.address(Person::Alice))
        .await?;
    journal.check(Place::Tempo, "Alice's ACME", ALICE.to_string(), alice);
    let cash = demo
        .tempo_balance(Token::Dusd, demo.address(Person::Acme))
        .await?;
    journal.check(
        Place::Tempo,
        "Acme Corp's dUSD",
        ACME_CASH.to_string(),
        cash,
    );
    let held = demo.tempo_balance(Token::Acme, demo.portal()).await?;
    journal.check(
        Place::Tempo,
        "ACME held by the portal",
        (BOB + CAROL).to_string(),
        held,
    );
    for (person, expected) in [(Person::Bob, BOB), (Person::Carol, CAROL)] {
        let what = format!("{}'s ACME", person.name());
        let balance = demo.zone_balance(Token::Acme, person).await?;
        journal.check(Place::Zone, what, expected.to_string(), balance);
    }
    Ok(())
}
