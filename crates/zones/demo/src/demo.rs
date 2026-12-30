//! The demo itself: where its chains are, who acts on them, and what the steps ask and send.

use std::time::Duration;

use alloy::{
    consensus::BlockHeader as _,
    eips::BlockNumberOrTag,
    network::ReceiptResponse as _,
    primitives::{Address, B256, U256, keccak256},
    providers::Provider as _,
    signers::local::PrivateKeySigner,
    sol_types::SolCall,
};
use eyre::{Result, eyre};
use reqwest::{Url, header::HeaderMap};
use tempo_alloy::{
    chainspec::constants::gas::TEMPO_T1_BASE_FEE, primitives::transaction::Call,
    rpc::TempoTransactionReceipt,
};
use tempo_contracts::{
    precompiles::{ITIP20, ITIP20Factory, TIP20_FACTORY_ADDRESS},
    zones::{
        IZoneInbox, IZoneIssuerActions, TEMPO_STATE_ADDRESS, TempoState, ZONE_INBOX_ADDRESS,
        ZONE_ISSUER_ACTIONS_ADDRESS, ZonePortal,
    },
};
use tokio::time::{Instant, sleep};

use crate::{
    amount::Token,
    board::{Deed, Journal},
    cast::{Cast, Person},
    state::Place,
    wallet::{POLL_INTERVAL, Wallet, poll_until},
    zone,
};

/// Most a transaction on Tempo pays for a unit of gas.
pub(crate) const TEMPO_MAX_FEE: u128 = 2 * TEMPO_T1_BASE_FEE as u128;

/// How long money may take from one chain to the other.
const TRANSFER_TIME: Duration = Duration::from_secs(120);

/// Where the nodes of Tempo and the private zone answer, and who runs them.
#[derive(Debug, Clone)]
pub struct Endpoints {
    /// JSON-RPC of a Tempo node with the hardfork T17.
    pub tempo: Url,
    /// JSON-RPC of the zone for its operator. It answers everything.
    pub zone: Url,
    /// JSON-RPC of the zone for its users. It tells everybody only what they may know.
    pub zone_private: Url,
    /// Contract on Tempo that holds the zone's tokens.
    pub portal: Address,
    /// Number of the zone.
    pub zone_id: u32,
    /// Admin of the portal, with pathUSD on Tempo.
    pub operator: PrivateKeySigner,
}

/// Addresses, keys and connections of a running demo. It keeps nothing the chains don't know.
#[derive(Debug)]
pub struct Demo {
    endpoints: Endpoints,
    cast: Cast,
    /// Everybody's connection to Tempo.
    tempo: Vec<Wallet>,
    /// Everybody's connection to the private zone.
    zone: Vec<Wallet>,
    acme: Address,
    dusd: Address,
}

/// A transaction, and the words for it.
#[derive(Debug, Clone)]
pub struct Action {
    /// Who sends it.
    pub who: Person,
    /// What it does, as a sentence without its subject.
    pub what: String,
    /// The calls in a short form for people.
    pub call: String,
    /// The calls.
    pub calls: Vec<Call>,
}

impl Demo {
    /// Connects to both nodes. The tokens do not have to exist yet.
    pub async fn connect(endpoints: Endpoints) -> Result<Self> {
        let cast = Cast::new(endpoints.operator.clone())?;
        let connect = |url: &Url, headers, person, max_fee| {
            Wallet::connect(url.clone(), headers, cast.key(person).clone(), max_fee)
        };
        let tempo = Person::ALL
            .into_iter()
            .map(|person| connect(&endpoints.tempo, HeaderMap::new(), person, TEMPO_MAX_FEE))
            .collect::<Result<Vec<_>>>()?;

        let operator = connect(&endpoints.zone, HeaderMap::new(), Person::Operator, 0)?;
        let chain_id = operator.provider().get_chain_id().await?;
        let zone = Person::ALL
            .into_iter()
            .map(|person| match person {
                Person::Operator => Ok(operator.clone()),
                _ => {
                    let access =
                        zone::access_header(cast.key(person), endpoints.zone_id, chain_id)?;
                    connect(&endpoints.zone_private, access, person, 0)
                }
            })
            .collect::<Result<Vec<_>>>()?;

        let token_of = async |issuer| {
            let sender = cast.address(issuer);
            let call = ITIP20Factory::getTokenAddressCall {
                sender,
                salt: Self::salt(),
            };
            tempo[issuer as usize]
                .read(TIP20_FACTORY_ADDRESS, call)
                .await
        };
        let (acme, dusd) = (token_of(Person::Acme).await?, token_of(Person::Bank).await?);
        Ok(Self {
            endpoints,
            cast,
            tempo,
            zone,
            acme,
            dusd,
        })
    }

    /// Salt of both tokens. Their addresses differ because their issuers do.
    pub(crate) fn salt() -> B256 {
        keccak256("zone-demo")
    }

    /// Where the nodes are.
    pub const fn endpoints(&self) -> &Endpoints {
        &self.endpoints
    }

    /// Contract on Tempo that holds the private zone's tokens.
    pub const fn portal(&self) -> Address {
        self.endpoints.portal
    }

    /// Address of `token`, the same on every chain.
    pub const fn token(&self, token: Token) -> Address {
        match token {
            Token::Acme => self.acme,
            Token::Dusd => self.dusd,
        }
    }

    /// Address of `person`, the same on every chain.
    pub fn address(&self, person: Person) -> Address {
        self.cast.address(person)
    }

    /// The connection of `person` to Tempo.
    pub fn tempo(&self, person: Person) -> &Wallet {
        &self.tempo[person as usize]
    }

    /// The connection of `person` to the private zone.
    pub fn zone(&self, person: Person) -> &Wallet {
        &self.zone[person as usize]
    }

    /// Sends `action` and writes it into the event log. Sends nothing after a check that failed.
    pub async fn perform(
        &self,
        journal: &Journal<'_>,
        place: Place,
        action: Action,
    ) -> Result<TempoTransactionReceipt> {
        journal.passed()?;
        let receipt = self.wallet(place, action.who).send(action.calls).await?;
        let deed = Deed {
            place,
            who: action.who.name().to_string(),
            what: action.what,
            call: action.call,
        };
        journal.record(deed, Some(receipt.transaction_hash()), true);
        Ok(receipt)
    }

    /// Asks the chain what it says to `action`, which should be refused, and writes the answer into
    /// the event log. Returns the name of the error.
    pub async fn try_in_vain(
        &self,
        journal: &Journal<'_>,
        place: Place,
        action: Action,
    ) -> Result<String> {
        let answer = self.wallet(place, action.who).attempt(action.calls).await?;
        let deed = Deed {
            place,
            who: action.who.name().to_string(),
            what: format!("{}: {answer}", action.what),
            call: action.call,
        };
        journal.record(deed, None, false);
        Ok(answer)
    }

    /// Waits until the private zone has imported everything that is on Tempo now.
    pub async fn sync_zone(&self) -> Result<()> {
        let (tempo, zone) = (self.tempo(Person::Operator), self.zone(Person::Operator));
        let number = tempo.provider().get_block_number().await?;
        self.wait_for_import(number).await?;

        // A zone that has fallen behind imports the headers first, and a block later what the queue
        // of the portal has for it.
        let count = ZonePortal::depositCountCall {};
        let count = tempo.read(self.portal(), count).await?;
        poll_until(
            &format!("the private zone has taken {count} entries out of the portal's queue"),
            TRANSFER_TIME,
            async || {
                let taken = IZoneInbox::processedDepositNumberCall {};
                let taken = zone.read(ZONE_INBOX_ADDRESS, taken).await?;
                Ok((taken >= count).then_some(()))
            },
        )
        .await
    }

    /// The first block of the private zone that knows Tempo block `number`. Waits for it.
    pub async fn first_block_with(&self, number: u64) -> Result<u64> {
        self.wait_for_import(number).await?;
        let zone = self.zone(Person::Operator);
        let mut block = zone.provider().get_block_number().await?;
        while block > 0 && imported_block(&zone.at(block - 1)).await? >= number {
            block -= 1;
        }
        Ok(block)
    }

    /// Waits until everything the private zone has done so far is settled on Tempo.
    pub async fn settle_zone(&self) -> Result<()> {
        let number = self
            .zone(Person::Operator)
            .provider()
            .get_block_number()
            .await?;
        poll_until(
            &format!("block {number} of the private zone is settled on Tempo"),
            TRANSFER_TIME,
            async || Ok((self.settled_block().await? >= number).then_some(())),
        )
        .await
    }

    /// Latest Tempo block the private zone has imported.
    pub async fn imported_block(&self) -> Result<u64> {
        imported_block(self.zone(Person::Operator)).await
    }

    /// Latest block of the private zone that is settled on Tempo.
    pub async fn settled_block(&self) -> Result<u64> {
        let call = ZonePortal::zoneHeightCall {};
        Ok(self
            .tempo(Person::Operator)
            .read(self.portal(), call)
            .await?
            .saturating_to())
    }

    /// Time of the latest block on Tempo or in the private zone.
    pub async fn latest_time(&self, place: Place) -> Result<u64> {
        self.wallet(place, Person::Operator)
            .provider()
            .get_block_by_number(BlockNumberOrTag::Latest)
            .await?
            .map(|block| block.header.timestamp())
            .ok_or_else(|| eyre!("the node has no latest block"))
    }

    /// What `account` holds of `token` on Tempo, in whole tokens.
    pub async fn tempo_balance(&self, token: Token, account: Address) -> Result<String> {
        self.tempo_amount(token, ITIP20::balanceOfCall { account })
            .await
    }

    /// What `person` holds of `token` in the private zone, in whole tokens.
    pub async fn zone_balance(&self, token: Token, person: Person) -> Result<String> {
        let wallet = self.zone(person);
        let call = ITIP20::balanceOfCall {
            account: wallet.address(),
        };
        Ok(token.format(wallet.read(self.token(token), call).await?))
    }

    /// Supply of `token` in the private zone, in whole tokens.
    pub async fn zone_supply(&self, token: Token) -> Result<String> {
        let wallet = self.zone(Person::Operator);
        Ok(token.format(
            wallet
                .read(self.token(token), ITIP20::totalSupplyCall {})
                .await?,
        ))
    }

    /// What a claim of `person` for `asset` would pay in dUSD now.
    pub async fn pending(&self, asset: Token, person: Person) -> Result<String> {
        let wallet = self.zone(person);
        let call = self.pending_call(asset, person);
        Ok(Token::Dusd.format(wallet.read(ZONE_ISSUER_ACTIONS_ADDRESS, call).await?))
    }

    /// The question what a claim of `person` for `asset` would pay in dUSD now.
    pub fn pending_call(
        &self,
        asset: Token,
        person: Person,
    ) -> IZoneIssuerActions::pendingDistributionCall {
        IZoneIssuerActions::pendingDistributionCall {
            asset: self.token(asset),
            payoutToken: self.dusd,
            account: self.address(person),
        }
    }

    /// Asks `token` on Tempo for an amount, in whole tokens.
    pub async fn tempo_amount<C>(&self, token: Token, call: C) -> Result<String>
    where
        C: SolCall<Return = U256>,
    {
        let wallet = self.tempo(Person::Operator);
        Ok(token.format(wallet.read(self.token(token), call).await?))
    }

    async fn wait_for_import(&self, number: u64) -> Result<()> {
        poll_until(
            &format!("the private zone has imported Tempo block {number}"),
            TRANSFER_TIME,
            async || Ok((self.imported_block().await? >= number).then_some(())),
        )
        .await
    }

    fn wallet(&self, place: Place, person: Person) -> &Wallet {
        match place {
            Place::Zone => self.zone(person),
            Place::Tempo => self.tempo(person),
        }
    }
}

/// Latest Tempo block that the state `zone` reads from knows.
async fn imported_block(zone: &Wallet) -> Result<u64> {
    zone.read(TEMPO_STATE_ADDRESS, TempoState::tempoBlockNumberCall {})
        .await
}

/// Reads a value until it is `expected`, for as long as money may take from one chain to the other.
/// Returns what was read last, so the check that follows shows the difference.
pub async fn settled(
    expected: &str,
    mut read: impl AsyncFnMut() -> Result<String>,
) -> Result<String> {
    let deadline = Instant::now() + TRANSFER_TIME;
    loop {
        let actual = read().await?;
        if actual == expected || Instant::now() >= deadline {
            return Ok(actual);
        }
        sleep(POLL_INTERVAL).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{board::Board, collect::first_view, story::StepId};
    use axum::{Json, Router, routing::post};
    use serde_json::{Value, json};
    use tokio::net::TcpListener;

    /// Answers what [`Demo::connect`] asks, and nothing else.
    async fn answer(Json(request): Json<Value>) -> Json<Value> {
        let result = match request["method"].as_str() {
            Some("eth_chainId") => json!("0x1"),
            Some("eth_call") => json!(B256::ZERO),
            _ => Value::Null,
        };
        Json(json!({ "jsonrpc": "2.0", "id": request["id"], "result": result }))
    }

    #[tokio::test]
    async fn a_wrong_answer_stops_the_part_before_its_transaction() -> Result<()> {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let node = Url::parse(&format!("http://{}", listener.local_addr()?))?;
        let router = Router::new().route("/", post(answer));
        tokio::spawn(async move { axum::serve(listener, router).await });
        let demo = Demo::connect(Endpoints {
            tempo: node.clone(),
            zone: node.clone(),
            zone_private: node,
            portal: Address::ZERO,
            zone_id: 1,
            operator: PrivateKeySigner::random(),
        })
        .await?;

        let board = Board::new(first_view(&demo.cast));
        let journal = board.begin(StepId::Start);
        journal.check(Place::Tempo, "balance", "1", "2");
        journal.check(Place::Tempo, "supply", "1", "1");
        let action = Action {
            who: Person::Acme,
            what: "Burns nothing".to_string(),
            call: "burn(0)".to_string(),
            calls: Vec::new(),
        };
        let error = demo.perform(&journal, Place::Tempo, action).await;
        let error = error.unwrap_err();
        assert_eq!(error.to_string(), "balance: expected 1, got 2");
        Ok(())
    }
}
