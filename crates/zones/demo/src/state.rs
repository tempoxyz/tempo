//! The document `GET /api/state` answers with.
//!
//! Amounts are decimal strings in whole tokens. Times are Unix seconds.

use alloy::primitives::{Address, B256};
use serde::Serialize;

use crate::{amount::Token, cast::Person, story::StepId};

/// Where something happens or is held.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Place {
    /// Tempo itself.
    Tempo,
    /// The private zone.
    Zone,
}

impl Place {
    /// Name in the state document and in the table of `--run-all`.
    pub const fn id(self) -> &'static str {
        match self {
            Self::Tempo => "tempo",
            Self::Zone => "zone",
        }
    }
}

/// What the demo is doing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Phase {
    /// The nodes start and the first step sets everything up.
    Starting,
    /// Waits for somebody to press a button.
    Ready,
    /// A step runs.
    Running,
    /// The demo can't go on. Only a reset helps.
    Failed,
}

/// Everything the page shows.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Document {
    /// Grows with every change of the document and starts again after a reset.
    pub version: u64,
    /// What the demo is doing.
    pub phase: Phase,
    /// What happens now, or the error when `phase` is `failed`.
    pub message: String,
    /// What the chains answered last.
    #[serde(flatten)]
    pub view: View,
    /// What the chains answered when the last step that has begun did so for the first time. The
    /// page shows what is different now.
    pub before: Option<View>,
    /// All steps, in order.
    pub steps: Vec<Step>,
}

/// The part of the document that is read from the chains.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct View {
    /// Both chains.
    pub chains: Chains,
    /// ACME and dUSD.
    pub tokens: Vec<TokenView>,
    /// The people in [`Person::SHOWN`], in its order.
    pub people: Vec<PersonView>,
    /// What backs the private zone on Tempo, for each token.
    pub reserves: Vec<Reserve>,
    /// The answers three people get to one question.
    pub privacy: Vec<Answer>,
}

/// How far each chain is.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Chains {
    /// Tempo.
    pub tempo: TempoChain,
    /// The private zone.
    pub zone: ZoneChain,
}

/// State of Tempo.
#[derive(Debug, Clone, Default, PartialEq, Serialize)]
pub struct TempoChain {
    /// Latest block.
    pub block: u64,
    /// Name of the active hardfork.
    pub fork: String,
    /// JSON-RPC address.
    pub rpc: String,
}

/// State of the private zone.
#[derive(Debug, Clone, Default, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ZoneChain {
    /// Latest block.
    pub block: u64,
    /// Latest Tempo block the zone has imported.
    pub tempo_block: u64,
    /// Latest zone block that is settled on Tempo.
    pub settled_block: u64,
    /// Contract on Tempo that holds the zone's tokens.
    pub portal: Option<Address>,
    /// JSON-RPC address of the operator.
    pub rpc: String,
}

/// What a token is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum TokenKind {
    /// A share.
    Stock,
    /// A tokenized bank deposit.
    Deposit,
}

/// One token in both places.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct TokenView {
    /// Which token.
    pub id: Token,
    /// What it is.
    pub kind: TokenKind,
    /// Its address, the same everywhere. `null` until the demo is connected.
    pub address: Option<Address>,
    /// Its decimals.
    pub decimals: u8,
    /// Who issues it.
    pub issuer: Person,
    /// Texts the issuer stored in the token.
    pub metadata: Metadata,
    /// The token on Tempo.
    pub tempo: TempoToken,
    /// The token in the private zone.
    pub zone: ZoneToken,
}

/// Texts the issuer stored in a token, `null` when empty.
#[derive(Debug, Clone, Default, PartialEq, Serialize)]
pub struct Metadata {
    /// International securities identification number.
    pub isin: Option<String>,
    /// Address of a document about the token.
    #[serde(rename = "contractURI")]
    pub contract_uri: Option<String>,
}

/// A token on Tempo.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct TempoToken {
    /// Name.
    pub name: String,
    /// Symbol.
    pub symbol: String,
    /// Total supply.
    pub supply: String,
    /// How many shares a wallet shows for one token.
    pub multiplier: String,
    /// The scheduled change of the multiplier, if there is one.
    pub next: Option<NextMultiplier>,
    /// Whether the issuer paused the token.
    pub paused: bool,
}

/// A scheduled change of the multiplier.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct NextMultiplier {
    /// The multiplier from then on.
    pub multiplier: String,
    /// When it takes effect.
    pub at: u64,
}

/// A token in the private zone.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct ZoneToken {
    /// Name.
    pub name: String,
    /// Symbol.
    pub symbol: String,
    /// Supply inside the zone.
    pub supply: String,
    /// How many shares a wallet shows for one token.
    pub multiplier: String,
    /// Whether the issuer cancelled the token there.
    pub cancelled: bool,
}

/// What one person holds.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct PersonView {
    /// Who.
    pub id: Person,
    /// Name to show.
    pub name: &'static str,
    /// What the person does.
    pub role: &'static str,
    /// Where the person holds tokens.
    pub place: Place,
    /// The address, the same everywhere.
    pub address: Address,
    /// Balances, one for each token.
    pub holdings: Vec<Holding>,
    /// Payouts to claim. Only in the private zone.
    pub pending: Vec<Pending>,
}

/// A balance.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Holding {
    /// Which token.
    pub token: Token,
    /// The balance that moves in transfers.
    pub raw: String,
    /// `raw` times the multiplier.
    pub shown: String,
    /// The part the issuer froze.
    pub frozen: String,
    /// Whether the person may not receive this token.
    pub blocked: bool,
}

/// A payout that waits for its holder.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Pending {
    /// The token it is paid for.
    pub asset: Token,
    /// The token it is paid in.
    pub token: Token,
    /// What a claim would pay now.
    pub amount: String,
}

/// What the portal holds of a token and what the private zone owes.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Reserve {
    /// Which token.
    pub token: Token,
    /// Balance of the portal on Tempo.
    pub held: String,
    /// What the zone's accounts add up to.
    pub owed: String,
}

/// What somebody learns when asking how much Bob holds.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Answer {
    /// Who asks.
    pub who: &'static str,
    /// The answer, or the refusal.
    pub answer: String,
    /// Whether there was an answer.
    pub allowed: bool,
}

/// A step of the story.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Step {
    /// Which step.
    pub id: StepId,
    /// Its title.
    pub title: &'static str,
    /// How far it is.
    pub status: Status,
    /// What happens in it and why that matters.
    pub text: &'static str,
    /// What was compared so far.
    pub checks: Vec<Check>,
    /// Why it failed.
    pub error: Option<String>,
}

/// How far a step is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Status {
    /// Not started.
    Todo,
    /// Runs now.
    Running,
    /// All checks passed.
    Done,
    /// Stopped with an error. It can be started again.
    Failed,
}

/// One comparison of what a chain says with what it should say.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Check {
    /// Where the value was read.
    pub place: Place,
    /// What was compared.
    pub what: String,
    /// The value the story demands.
    pub expected: String,
    /// The value that was read.
    pub actual: String,
    /// Whether they are equal.
    pub ok: bool,
}

/// Something somebody did, as `GET /api/events` lists it.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Event {
    /// Position in the log, from 1.
    pub seq: u64,
    /// When it happened.
    pub at: u64,
    /// In which step.
    pub step: StepId,
    /// Where.
    pub place: Place,
    /// Who did it.
    pub who: String,
    /// What it was, as a sentence without its subject.
    pub what: String,
    /// The call behind it.
    pub call: String,
    /// The transaction, or `null` when there was none.
    pub tx: Option<B256>,
    /// Whether it was accepted.
    pub ok: bool,
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy::primitives::{address, b256};
    use serde_json::json;

    /// The names and forms here are those of the page in `page/index.html`.
    #[test]
    fn the_document_is_what_the_page_reads() -> serde_json::Result<()> {
        let account = address!("0x20c0000000000000000000000000000000000001");
        let text = str::to_string;
        let document = Document {
            version: 57,
            phase: Phase::Running,
            message: text("Private payments"),
            view: View {
                chains: Chains {
                    tempo: TempoChain {
                        block: 412,
                        fork: text("T17"),
                        rpc: text("http://127.0.0.1:1"),
                    },
                    zone: ZoneChain {
                        block: 377,
                        tempo_block: 411,
                        settled_block: 376,
                        portal: Some(account),
                        rpc: text("http://127.0.0.1:2"),
                    },
                },
                tokens: vec![TokenView {
                    id: Token::Acme,
                    kind: TokenKind::Stock,
                    address: Some(account),
                    decimals: 18,
                    issuer: Person::Acme,
                    metadata: Metadata {
                        isin: Some(text("US0000001126")),
                        contract_uri: None,
                    },
                    tempo: TempoToken {
                        name: text("Acme Corp"),
                        symbol: text("ACME"),
                        supply: text("1100"),
                        multiplier: text("1"),
                        next: Some(NextMultiplier {
                            multiplier: text("4"),
                            at: 1_798_576_000,
                        }),
                        paused: false,
                    },
                    zone: ZoneToken {
                        name: text("Acme Corp"),
                        symbol: text("ACME"),
                        supply: text("1000"),
                        multiplier: text("1"),
                        cancelled: false,
                    },
                }],
                people: vec![PersonView {
                    id: Person::Bob,
                    name: Person::Bob.name(),
                    role: Person::Bob.role(),
                    place: Place::Zone,
                    address: account,
                    holdings: vec![Holding {
                        token: Token::Acme,
                        raw: text("40"),
                        shown: text("160"),
                        frozen: text("0"),
                        blocked: false,
                    }],
                    pending: vec![Pending {
                        asset: Token::Acme,
                        token: Token::Dusd,
                        amount: text("9.6"),
                    }],
                }],
                reserves: vec![Reserve {
                    token: Token::Acme,
                    held: text("1000"),
                    owed: text("1000"),
                }],
                privacy: vec![Answer {
                    who: "Mallory",
                    answer: text("Unauthorized"),
                    allowed: false,
                }],
            },
            before: None,
            steps: vec![Step {
                id: StepId::Payments,
                title: "Private payments",
                status: Status::Done,
                text: "What happens.",
                checks: vec![Check {
                    place: Place::Zone,
                    what: text("Bob's ACME"),
                    expected: text("40"),
                    actual: text("40"),
                    ok: true,
                }],
                error: None,
            }],
        };
        let expected = json!({
            "version": 57,
            "phase": "running",
            "message": "Private payments",
            "chains": {
                "tempo": { "block": 412, "fork": "T17", "rpc": "http://127.0.0.1:1" },
                "zone": {
                    "block": 377, "tempoBlock": 411, "settledBlock": 376, "portal": account,
                    "rpc": "http://127.0.0.1:2"
                }
            },
            "tokens": [{
                "id": "ACME", "kind": "stock", "address": account, "decimals": 18,
                "issuer": "acme",
                "metadata": { "isin": "US0000001126", "contractURI": null },
                "tempo": {
                    "name": "Acme Corp", "symbol": "ACME", "supply": "1100", "multiplier": "1",
                    "next": { "multiplier": "4", "at": 1_798_576_000 }, "paused": false
                },
                "zone": {
                    "name": "Acme Corp", "symbol": "ACME", "supply": "1000", "multiplier": "1",
                    "cancelled": false
                }
            }],
            "people": [{
                "id": "bob", "name": "Bob", "role": "Holds in the private zone", "place": "zone",
                "address": account,
                "holdings": [{
                    "token": "ACME", "raw": "40", "shown": "160", "frozen": "0", "blocked": false
                }],
                "pending": [{ "asset": "ACME", "token": "dUSD", "amount": "9.6" }]
            }],
            "reserves": [{ "token": "ACME", "held": "1000", "owed": "1000" }],
            "privacy": [{ "who": "Mallory", "answer": "Unauthorized", "allowed": false }],
            "before": null,
            "steps": [{
                "id": "payments", "title": "Private payments", "status": "done",
                "text": "What happens.",
                "checks": [{
                    "place": "zone", "what": "Bob's ACME", "expected": "40", "actual": "40",
                    "ok": true
                }],
                "error": null
            }]
        });
        assert_eq!(serde_json::to_value(document)?, expected);

        let tx = b256!("0x1111111111111111111111111111111111111111111111111111111111111111");
        let event = Event {
            seq: 17,
            at: 1_798_576_123,
            step: StepId::Dividend,
            place: Place::Tempo,
            who: text("Acme Corp"),
            what: text("Pays"),
            call: text("distribute(..)"),
            tx: Some(tx),
            ok: true,
        };
        let expected = json!({
            "seq": 17, "at": 1_798_576_123, "step": "dividend", "place": "tempo",
            "who": "Acme Corp", "what": "Pays", "call": "distribute(..)", "tx": tx, "ok": true
        });
        assert_eq!(serde_json::to_value(event)?, expected);
        Ok(())
    }
}
