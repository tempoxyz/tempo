//! Reads the chains in the background, so the page never waits for a node.

use std::{convert::Infallible, time::Duration};

use alloy::{
    primitives::{Address, U256},
    providers::Provider as _,
};
use eyre::Result;
use futures::future::{join, join_all, join3};
use tempo_alloy::provider::TempoProviderExt as _;
use tempo_contracts::{
    precompiles::ITIP20,
    zones::{IZoneIssuerActions, ZONE_ISSUER_ACTIONS_ADDRESS},
};
use tokio::{sync::Mutex, time::sleep};

use crate::{
    amount::{Token, format_amount, with_separators},
    board::{Board, unix_now},
    cast::{Cast, Person},
    demo::Demo,
    setup::ISIN,
    state::{
        Answer, Chains, Holding, Metadata, NextMultiplier, Pending, PersonView, Place, Reserve,
        TempoChain, TempoToken, TokenKind, TokenView, View, ZoneChain, ZoneToken,
    },
    wallet::Wallet,
};

/// Pause between two rounds of questions.
const ROUND: Duration = Duration::from_millis(500);

/// Decimals of the multiplier.
const MULTIPLIER_DECIMALS: u8 = 18;

/// What the page shows before the chains have answered.
pub fn first_view(cast: &Cast) -> View {
    View {
        chains: Chains {
            tempo: TempoChain::default(),
            zone: ZoneChain::default(),
        },
        tokens: Token::ALL.map(first_token).to_vec(),
        people: Person::SHOWN
            .map(|person| PersonView {
                id: person,
                name: person.name(),
                role: person.role(),
                place: person.place(),
                address: cast.address(person),
                holdings: Vec::new(),
                pending: Vec::new(),
            })
            .to_vec(),
        reserves: Token::ALL
            .map(|token| Reserve {
                token,
                held: zero(),
                owed: zero(),
            })
            .to_vec(),
        privacy: Vec::new(),
    }
}

fn first_token(token: Token) -> TokenView {
    let (kind, name) = match token {
        Token::Acme => (TokenKind::Stock, "Acme Corp"),
        Token::Dusd => (TokenKind::Deposit, "First Bank Deposit"),
    };
    let (name, symbol) = (name.to_string(), token.id().to_string());
    let multiplier = "1".to_string();
    TokenView {
        id: token,
        kind,
        address: None,
        decimals: token.decimals(),
        issuer: token.issuer(),
        metadata: Metadata::default(),
        tempo: TempoToken {
            name: name.clone(),
            symbol: symbol.clone(),
            supply: zero(),
            multiplier: multiplier.clone(),
            next: None,
            paused: false,
        },
        zone: ZoneToken {
            name,
            symbol,
            supply: zero(),
            multiplier,
            cancelled: false,
        },
    }
}

fn zero() -> String {
    "0".to_string()
}

/// Asks both chains what the page shows, and puts the answers on the board.
#[derive(Debug)]
pub struct Collector<'a> {
    demo: &'a Demo,
    board: &'a Board,
    /// Held during a round, so old answers never replace newer ones.
    turn: Mutex<()>,
}

impl<'a> Collector<'a> {
    /// Creates the collector for `demo`. It asks nothing yet.
    pub fn new(demo: &'a Demo, board: &'a Board) -> Self {
        Self {
            demo,
            board,
            turn: Mutex::default(),
        }
    }

    /// Asks again and again. It never returns.
    pub async fn run(&self) -> Infallible {
        loop {
            self.round().await;
            sleep(ROUND).await;
        }
    }

    /// Asks once. What a chain does not answer stays as it was.
    pub async fn round(&self) {
        let (demo, board) = (self.demo, self.board);
        let _turn = self.turn.lock().await;
        join3(
            chains(demo, board),
            tokens(demo, board),
            people(demo, board),
        )
        .await;
        join(reserves(demo, board), privacy(demo, board)).await;
    }
}

async fn chains(demo: &Demo, board: &Board) {
    let tempo = demo.tempo(Person::Operator).provider();
    let fork = async { Ok::<_, eyre::Report>(tempo.get_fork_schedule().await?.active) };
    let (tempo_block, fork) = join(tempo.get_block_number(), fork).await;
    let zone = demo.zone(Person::Operator).provider();
    let (zone_block, imported, settled) = join3(
        zone.get_block_number(),
        demo.imported_block(),
        demo.settled_block(),
    )
    .await;
    board.publish(|view| {
        let endpoints = demo.endpoints();
        let chain = &mut view.chains.tempo;
        chain.rpc = endpoints.tempo.to_string();
        keep(&mut chain.block, tempo_block);
        keep(&mut chain.fork, fork);
        let chain = &mut view.chains.zone;
        chain.rpc = endpoints.zone.to_string();
        chain.portal = Some(demo.portal());
        keep(&mut chain.block, zone_block);
        keep(&mut chain.tempo_block, imported);
        keep(&mut chain.settled_block, settled);
    });
}

async fn tokens(demo: &Demo, board: &Board) {
    let answers = join_all(Token::ALL.map(async |token| {
        let answers = join3(
            metadata(demo, token),
            tempo_token(demo, token),
            zone_token(demo, token),
        )
        .await;
        (token, answers)
    }))
    .await;
    board.publish(|view| {
        for (token, (metadata, tempo, zone)) in answers {
            let shown = &mut view.tokens[token as usize];
            shown.address = Some(demo.token(token));
            keep(&mut shown.metadata, metadata);
            keep(&mut shown.tempo, tempo);
            keep(&mut shown.zone, zone);
        }
    });
}

async fn metadata(demo: &Demo, token: Token) -> Result<Metadata> {
    let (wallet, address) = (demo.tempo(Person::Operator), demo.token(token));
    let isin = wallet
        .read(
            address,
            ITIP20::extraMetadataCall {
                key: ISIN.to_string(),
            },
        )
        .await?;
    let contract_uri = wallet.read(address, ITIP20::contractURICall {}).await?;
    let filled = |text: String| (!text.is_empty()).then_some(text);
    Ok(Metadata {
        isin: filled(isin),
        contract_uri: filled(contract_uri),
    })
}

async fn tempo_token(demo: &Demo, token: Token) -> Result<TempoToken> {
    let (wallet, address) = (demo.tempo(Person::Operator), demo.token(token));
    let at = wallet
        .read(address, ITIP20::effectiveAtCall {})
        .await?
        .saturating_to();
    let next = if at > unix_now() {
        let multiplier = wallet.read(address, ITIP20::newUIMultiplierCall {}).await?;
        Some(NextMultiplier {
            multiplier: format_amount(multiplier, MULTIPLIER_DECIMALS),
            at,
        })
    } else {
        None
    };
    Ok(TempoToken {
        name: wallet.read(address, ITIP20::nameCall {}).await?,
        symbol: wallet.read(address, ITIP20::symbolCall {}).await?,
        supply: token.format(wallet.read(address, ITIP20::totalSupplyCall {}).await?),
        multiplier: multiplier(wallet, address).await?,
        next,
        paused: wallet.read(address, ITIP20::pausedCall {}).await?,
    })
}

async fn zone_token(demo: &Demo, token: Token) -> Result<ZoneToken> {
    let (wallet, address) = (demo.zone(Person::Operator), demo.token(token));
    let cancelled = IZoneIssuerActions::isAssetCancelledCall { asset: address };
    Ok(ZoneToken {
        name: wallet.read(address, ITIP20::nameCall {}).await?,
        symbol: wallet.read(address, ITIP20::symbolCall {}).await?,
        supply: demo.zone_supply(token).await?,
        multiplier: multiplier(wallet, address).await?,
        cancelled: wallet.read(ZONE_ISSUER_ACTIONS_ADDRESS, cancelled).await?,
    })
}

async fn multiplier(wallet: &Wallet, token: Address) -> Result<String> {
    let multiplier = wallet.read(token, ITIP20::uiMultiplierCall {}).await?;
    Ok(format_amount(multiplier, MULTIPLIER_DECIMALS))
}

async fn people(demo: &Demo, board: &Board) {
    let answers = join_all(
        Person::SHOWN.map(async |person| join(holdings(demo, person), pending(demo, person)).await),
    )
    .await;
    board.publish(|view| {
        for (shown, (holdings, pending)) in view.people.iter_mut().zip(answers) {
            keep(&mut shown.holdings, holdings);
            keep(&mut shown.pending, pending);
        }
    });
}

/// What `person` holds in the place where the person holds tokens.
async fn holdings(demo: &Demo, person: Person) -> Result<Vec<Holding>> {
    let wallet = match person.place() {
        Place::Zone => demo.zone(person),
        Place::Tempo => demo.tempo(person),
    };
    let account = wallet.address();
    let mut holdings = Vec::with_capacity(Token::ALL.len());
    for token in Token::ALL {
        let address = demo.token(token);
        let raw = wallet
            .read(address, ITIP20::balanceOfCall { account })
            .await?;
        let shown = wallet
            .read(address, ITIP20::balanceOfUICall { account })
            .await?;
        let frozen = match person.place() {
            Place::Tempo => {
                wallet
                    .read(address, ITIP20::getFrozenTokensCall { account })
                    .await?
            }
            Place::Zone => U256::ZERO,
        };
        // The issuer keeps its list on Tempo.
        let question = ITIP20::canReceiveCall { account };
        let can_receive = demo.tempo(person).read(address, question).await?;
        holdings.push(Holding {
            token,
            raw: token.format(raw),
            shown: token.format(shown),
            frozen: token.format(frozen),
            blocked: !can_receive,
        });
    }
    Ok(holdings)
}

/// What `person` can claim in the private zone.
async fn pending(demo: &Demo, person: Person) -> Result<Vec<Pending>> {
    let mut pending = Vec::new();
    if person.place() == Place::Zone {
        for asset in Token::ALL {
            let amount = demo.pending(asset, person).await?;
            if amount != "0" {
                pending.push(Pending {
                    asset,
                    token: Token::Dusd,
                    amount,
                });
            }
        }
    }
    Ok(pending)
}

async fn reserves(demo: &Demo, board: &Board) {
    let answers = join_all(Token::ALL.map(async |token| {
        // In this order, or a deposit in between looks like a debt that nothing backs.
        let owed = demo.zone_supply(token).await?;
        let held = demo.tempo_balance(token, demo.portal()).await?;
        Ok::<_, eyre::Report>(Reserve { token, held, owed })
    }))
    .await;
    board.publish(|view| {
        for (shown, reserve) in view.reserves.iter_mut().zip(answers) {
            keep(shown, reserve);
        }
    });
}

/// Asks three times how much ACME Bob holds: as Bob, as Mallory, and on Tempo.
async fn privacy(demo: &Demo, board: &Board) {
    let answers = async {
        let token = demo.token(Token::Acme);
        let symbol = demo
            .tempo(Person::Mallory)
            .read(token, ITIP20::symbolCall {})
            .await?;
        let account = demo.address(Person::Bob);
        let mut answers = Vec::with_capacity(3);
        for person in [Person::Bob, Person::Mallory] {
            let answer = demo
                .zone(person)
                .try_read(token, ITIP20::balanceOfCall { account })
                .await?;
            answers.push(Answer {
                who: person.name(),
                allowed: answer.is_ok(),
                answer: match answer {
                    Ok(balance) => {
                        format!("{} {symbol}", with_separators(&Token::Acme.format(balance)))
                    }
                    Err(reason) => reason,
                },
            });
        }
        let held = demo.tempo_balance(Token::Acme, demo.portal()).await?;
        answers.push(Answer {
            who: "Anyone on Tempo",
            answer: format!("The portal holds {} {symbol}", with_separators(&held)),
            allowed: true,
        });
        Ok::<_, eyre::Report>(answers)
    }
    .await;
    board.publish(|view| keep(&mut view.privacy, answers));
}

/// Replaces `shown` if there was an answer.
fn keep<T, E>(shown: &mut T, answer: Result<T, E>) {
    if let Ok(answer) = answer {
        *shown = answer;
    }
}
