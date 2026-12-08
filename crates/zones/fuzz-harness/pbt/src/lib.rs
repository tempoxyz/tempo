//! Property-based scenarios for the zone fuzz harness's TIP-1154 account checks.
//!
//! A Scenario is a Tempo chain on which configurable accounts register, rotate their owners and
//! migrate (TIP-1107, TIP-1113), and a zone anchored to it, one zone block to each Tempo block,
//! whose transactions sign with quorums and root keys. Scenario::build turns it into harness input
//! and, from a model of Tempo's commitments at each anchor, says which zone transactions the zone
//! must include (TIP-1154: a quorum must match Tempo's commitment at the anchor, or derive its
//! unregistered account at version zero; a root key never authorizes for an account with a
//! commitment).

use std::{
    collections::{BTreeMap, BTreeSet},
    fmt,
    ops::ControlFlow,
    sync::LazyLock,
};

use alloy_consensus::SignableTransaction as _;
use alloy_eips::{
    Encodable2718 as _,
    eip2930::{AccessList, AccessListItem},
};
use alloy_genesis::Genesis;
use alloy_consensus::TxEip7702;
use alloy_eips::eip7702::Authorization;
use alloy_primitives::{Address, B256, Bytes, Signature, TxKind, U256, address, keccak256};
use alloy_signer::SignerSync as _;
use alloy_signer_local::PrivateKeySigner;
use alloy_sol_types::{SolCall as _, SolValue as _, SolError};
use ephyra::Source;
use tempo_chainspec::hardfork::TempoHardfork;
use tempo_contracts::{
    precompiles::{
        CONFIGURABLE_ACCOUNT_ADDRESS, IConfigurableAccount, IConfigurableAccountShim,
        ACCOUNT_KEYCHAIN_ADDRESS, IAccountKeychain, ISignatureVerifier, ITIP20, PATH_USD_ADDRESS,
        SIGNATURE_VERIFIER_ADDRESS,
    },
    zones::ZONE_IDENTITY_ADDRESS,
};
use tempo_fuzz_types::{
    AccountInput, BlockContextInput, BlockHeaderInput, ChainSpecInput, PreState, StateInput,
    TempoBlock, TempoBlockchainInput, TempoHarnessInput,
};
use tempo_precompiles::{
    storage::{Handler as _, StorageCtx, StorageKey as _, hashmap::HashMapStorageProvider},
    tip20::slots::{BALANCES, TOTAL_SUPPLY},
    zone_factory::{ZonePortalStorage, portal::PortalTokenConfig, portal_address},
};
use tempo_primitives::{
    SignatureType, TempoSignature, TempoTransaction, TempoTxEnvelope,
    transaction::{
        AccountSignature, CONFIGURABLE_ACCOUNT_UPGRADE_DOMAIN, Call, CallScope, SelectorRule, TokenLimit, ConfigurableAccountConfig,
        ConfigurableAccountOwner, ConfigurableAccountSignature, KeyAuthorization,
        KeychainSignature, PrimitiveSignature, TempoSignedAuthorization,
        configurable_account_digest,
    },
};
use zone_fuzz_harness::{L1Input, L1RecordedInput, L1StateInput, ZoneHarnessInput};
use zone_precompiles::zone_identity::{L1Policy, ZoneIdentity};
use zone_primitives::constants::zone_chain_id;

pub const L1_CHAIN_ID: u64 = 1_337;
pub const ZONE_ID: u32 = 1;
/// Owner keys a configuration picks from.
pub const OWNER_KEYS: u8 = 6;
/// Configurable accounts at derived addresses.
pub const ACCOUNTS: u8 = 3;
/// EOAs, which may migrate.
pub const EOAS: u8 = 3;
const FUNDS: u64 = 1_000_000_000;
const GAS_LIMIT: u64 = 3_000_000;
const SCOPED_GAS_LIMIT: u64 = 12_000_000;

const GENESIS_JSON: &str = include_str!("../../../node/assets/zone-dev-genesis.json");
static GENESIS: LazyLock<Genesis> =
    LazyLock::new(|| serde_json::from_str(GENESIS_JSON).expect("the zone genesis parses"));

static OWNERS: LazyLock<Vec<PrivateKeySigner>> =
    LazyLock::new(|| (1..=OWNER_KEYS).map(key).collect());
static EOA_KEYS: LazyLock<Vec<PrivateKeySigner>> =
    LazyLock::new(|| (0..EOAS).map(|i| key(0x60 + i)).collect());
/// Access keys nobody else holds.
pub const FRESH_KEYS: u8 = 4;
static FRESH: LazyLock<Vec<PrivateKeySigner>> =
    LazyLock::new(|| (0..FRESH_KEYS).map(|i| key(0x90 + i)).collect());

/// A predeployed zone contract that returns the EXTCODESIZE and EXTCODEHASH of the address in its
/// calldata.
pub const PROBE: Address = address!("00000000000000000000000000000000000b0be0");
const PROBE_CODE: [u8; 17] = [
    0x60, 0x00, 0x35, 0x80, 0x3b, 0x60, 0x00, 0x52, 0x3f, 0x60, 0x20, 0x52, 0x60, 0x40, 0x60, 0x00,
    0xf3,
];

/// A predeployed zone contract that returns what an EXTCODEHASH of the address in its calldata
/// cost: GAS, SWAP1, EXTCODEHASH, POP, GAS, so the cost is the difference less 7.
pub const GAS_METER: Address = address!("00000000000000000000000000000000000b0be1");
const GAS_METER_CODE: [u8; 18] = [
    0x60, 0x00, 0x35, 0x5a, 0x90, 0x3f, 0x50, 0x5a, 0x90, 0x03, 0x60, 0x00, 0x52, 0x60, 0x20,
    0x60, 0x00, 0xf3,
];
/// A predeployed zone contract that returns the first word of the code of the address in its
/// calldata, by EXTCODECOPY.
pub const CODE_COPIER: Address = address!("00000000000000000000000000000000000b0be3");
const CODE_COPIER_CODE: [u8; 15] = [
    0x60, 0x20, 0x60, 0x00, 0x60, 0x00, 0x60, 0x00, 0x35, 0x3c, 0x60, 0x20, 0x60, 0x00, 0xf3,
];
/// A predeployed zone contract that CALLs the address in its calldata's first word with the rest
/// of its calldata, and returns or reverts with what the call returned.
pub const FORWARDER: Address = address!("00000000000000000000000000000000000b0be2");
const FORWARDER_CODE: [u8; 43] = [
    0x36, 0x60, 0x20, 0x90, 0x03, // len = CALLDATASIZE - 32
    0x80, 0x60, 0x20, 0x60, 0x00, 0x37, // CALLDATACOPY(0, 32, len)
    0x60, 0x00, 0x60, 0x00, 0x82, 0x60, 0x00, 0x60, 0x00, 0x60, 0x00, 0x35, 0x5a,
    0xf1, // CALL(GAS, CALLDATALOAD(0), 0, 0, len, 0, 0)
    0x3d, 0x60, 0x00, 0x60, 0x00, 0x3e, // RETURNDATACOPY(0, 0, RETURNDATASIZE)
    0x60, 0x26, 0x57, // JUMPI(ok, success)
    0x3d, 0x60, 0x00, 0xfd, // REVERT(0, RETURNDATASIZE)
    0x5b, 0x3d, 0x60, 0x00, 0xf3, // ok: RETURN(0, RETURNDATASIZE)
];
/// The zone's cold account access from T14, with L1_COMMITMENT_READ_GAS.
const ZONE_COLD_ACCESS: u64 = 12_600;
/// A zone's access-list address cost from T14, with L1_COMMITMENT_READ_GAS.
const ZONE_ACCESS_LIST_ADDRESS: u64 = 12_400;
const ACCESS_LIST_STORAGE_KEY: u64 = 1_900;
/// TIP-1154's L1_COMMITMENT_READ_GAS.
const L1_READ: u64 = 10_000;
/// The gas a batch from an EOA's root key uses besides its call targets' reads.
const BATCH_BASE: u64 = 283_600;
/// As BATCH_BASE, with a fee payer, whose access validation charges besides.
const BATCH_BASE_SPONSORED: u64 = 283_600;
/// As BATCH_BASE, signed by an access key, whose access validation charges besides.
const BATCH_BASE_KEYCHAIN: u64 = 283_600 + 5_100;
/// As BATCH_BASE_KEYCHAIN, with the key's authorization by the root key.
const BATCH_BASE_AUTHORIZE: u64 = 283_600 + 265_200;
/// What a transaction signed by an access key pays for each call after the first, besides the
/// call's target: the keychain's warm check of the call.
const KEYCHAIN_PER_CALL: u64 = 100;
const WARM_ACCESS: u64 = 100;

fn key(seed: u8) -> PrivateKeySigner {
    PrivateKeySigner::from_bytes(&B256::repeat_byte(seed)).expect("a valid key")
}

pub fn zone_chain() -> u64 {
    zone_chain_id(L1_CHAIN_ID, ZONE_ID).expect("a zone chain ID")
}

/// A weighted owner set: key indices into the owner keys, and a threshold.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OwnerSet {
    pub owners: Vec<(u8, u8)>,
    pub threshold: u8,
}

impl OwnerSet {
    /// The owners sorted by address, as a configuration lists them.
    pub fn sorted(&self) -> Vec<ConfigurableAccountOwner> {
        let mut owners: Vec<_> = self
            .owners
            .iter()
            .map(|&(key, weight)| ConfigurableAccountOwner {
                owner: OWNERS[usize::from(key)].address(),
                weight,
            })
            .collect();
        owners.sort_by_key(|owner| owner.owner);
        owners.dedup_by_key(|owner| owner.owner);
        owners
    }

    fn config(&self, salt: B256, version: u64) -> ConfigurableAccountConfig {
        ConfigurableAccountConfig {
            salt,
            version,
            threshold: self.threshold,
            owners: self.sorted(),
        }
    }
}

fn gen_owner_set(g: &mut Source) -> OwnerSet {
    let count = g.int(1u8..=4);
    let mut keys: Vec<u8> = (0..OWNER_KEYS).collect();
    let mut owners = Vec::new();
    for _ in 0..count {
        let key = keys.remove(g.index(keys.len()));
        let weight = *g.weighted(&[(6, 1u8), (2, 2), (1, 3), (1, 255)]);
        owners.push((key, weight));
    }
    let total: u32 = owners.iter().map(|&(_, w)| u32::from(w)).sum();
    let total = u8::try_from(total).unwrap_or(u8::MAX);
    // Mostly reachable thresholds; an unreachable one is a configuration the chain refuses.
    let threshold = if g.bool_with(0.05) {
        total.saturating_add(1).max(1)
    } else if g.bool_with(0.5) {
        1
    } else {
        g.int(1u8..=total.max(1))
    };
    OwnerSet { owners, threshold }
}

/// Who a transaction comes from.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Actor {
    /// A configurable account at the address its initial configuration derives.
    Account(u8),
    /// An EOA with a root key, which may migrate.
    Eoa(u8),
}

/// Accounts a zone call names besides the actors.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Target {
    Actor(Actor),
    /// ZoneIdentity, a zone system contract from T15.
    Identity,
    /// The configurable account precompile.
    Precompile,
    /// An address nobody holds a key for.
    Nobody,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Fork {
    T14,
    T15,
    /// T14 at genesis, T15 from timestamp n + 1 (Tempo block n + 1, zone block n).
    T15At(u8),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum L1Op {
    /// A transaction signed by the account's current quorum, which registers it if unregistered.
    Register(u8),
    /// updateConfig to next, signed by the current quorum; with stale, naming a wrong current
    /// configuration, so the call reverts.
    Rotate {
        who: Actor,
        next: OwnerSet,
        stale: bool,
    },
    /// upgradeAccount to owners, signed by the EOA's root key.
    Migrate { eoa: u8, owners: OwnerSet },
    /// A transaction signed by the EOA's root key.
    RootCall(u8),
}

/// Which configuration a zone quorum signs with, relative to the account's history on Tempo.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Pick {
    /// The configuration Tempo holds at the zone's anchor.
    Anchored,
    /// The initial (version zero, or migration) configuration.
    Initial,
    /// The configuration before the anchored one.
    Previous,
    /// The configuration after the anchored one, which Tempo commits later.
    Next,
    /// The last configuration Tempo commits.
    Latest,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Approvals {
    /// A minimal quorum.
    Minimal,
    /// A minimal quorum less one approval.
    Short,
    /// A minimal quorum and one more owner.
    Excess,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Auth {
    /// The sender's root key; an account at a derived address has none, so an owner key signs.
    Root,
    Quorum(Pick, Approvals),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ZoneCall {
    /// A keychain view of the account and key.
    Keychain {
        account: Actor,
        /// Name the sender instead of account: zones let only the account itself ask.
        own: bool,
        key: KeyRef,
        method: KeychainMethod,
    },
    Transfer(Target),
    Approve(Target),
    GetCommitment(Target),
    /// The account marker's ERC-721 receiver hook.
    Marker(Target),
    /// updateConfig of the sender's anchored configuration to the owner set.
    Update(OwnerSet),
    Upgrade(OwnerSet),
    /// An empty call to the sender itself.
    SelfCall,
    /// The probe's EXTCODESIZE and EXTCODEHASH of the target.
    Probe(Target),
    /// The first word of the target's code, by EXTCODECOPY.
    CodeCopy(Target),
    /// What an EXTCODEHASH of the target costs, measured by the gas meter.
    GasProbe(Target),
    /// A quorum's signature of a fixed hash checked by verifyConfigurableAccount, or with erc1271
    /// by the account's own isValidSignature.
    Verify {
        who: Actor,
        pick: Pick,
        approvals: Approvals,
        erc1271: bool,
    },
    /// A pathUSD permit signed by an EOA's root key.
    Permit { owner: u8, spender: Target },
    /// A batch of empty calls, one per callee, with an access list of the listed callees, whose
    /// intrinsic gas follows TIP-1154's batch rule.
    Batch { calls: Vec<Callee>, listed: Vec<Callee>, keys: u8 },
    /// The call made by the forwarder contract instead of by the transaction, so it runs as a
    /// nested CALL.
    Forward(Box<ZoneCall>),
    /// AccountKeychain revokeKey of an access key (a fresh one stands for one the sender
    /// authorized, when it has any).
    Revoke(AccessKey),
    /// AccountKeychain getTransactionKey.
    TxKey,
    /// AccountKeychain updateSpendingLimit of an access key's pathUSD limit to the amount.
    UpdateLimit(AccessKey, u8),
    /// AccountKeychain setAllowedCalls of an access key, with the one target scope.
    SetScope(AccessKey, Scope),
    /// AccountKeychain removeAllowedCalls of an access key's target: the sender itself, or pathUSD.
    RemoveScope(AccessKey, bool),
    /// AccountKeychain burnKeyAuthorizationWitness of one of two witnesses.
    BurnWitness(u8),
}

impl ZoneCall {
    /// The call the transaction makes, through any forwarders.
    pub fn direct(&self) -> &ZoneCall {
        match self {
            ZoneCall::Forward(inner) => inner.direct(),
            call => call,
        }
    }
}

/// The target of one call in a batch.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Callee {
    Target(Target),
    /// One of a few more addresses nobody holds a key for.
    Spare(u8),
    /// The zero address, which can't be an account.
    Zero,
    /// A TIP-1022 virtual address, which can't be an account.
    Virtual,
    /// An address with the ZonePortal prefix, which can't be an account.
    Portal,
}

/// An access key.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AccessKey {
    Fresh(u8),
    /// An EOA's root key, whose key ID may hold a Tempo commitment.
    Eoa(u8),
}

/// What a zone transaction carries besides its sender's authorization.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Extra {
    None,
    /// A fee payer signature by an EOA's root key.
    Sponsor(u8),
    /// A Tempo authorization list entry signed by an EOA's root key.
    AuthList(u8),
    /// An EIP-7702 transaction from an EOA instead of a Tempo transaction.
    Eip7702,
    /// A key authorization of the access key, approved by the sender's authorization, and the
    /// transaction signed by the access key.
    Authorize(AccessKey),
    /// As Authorize, for an admin access key.
    AuthorizeAdmin(AccessKey),
    /// As Authorize, with the key expiring at this zone timestamp (zone block i has timestamp
    /// i + 1).
    AuthorizeUntil(AccessKey, u8),
    /// As Authorize, with the key limited to the call scope.
    AuthorizeScoped(AccessKey, Scope),
    /// As Authorize, with one of the two TIP-1053 witnesses BurnWitness burns.
    AuthorizeWitness(AccessKey, u8),
    /// As Authorize, with a pathUSD spending limit of this many base units, refilled every period
    /// seconds (0: never).
    AuthorizeLimit(AccessKey, u8, u8),
    /// The transaction signed by an access key, without a key authorization.
    UseKey(AccessKey),
    /// The transaction signed for the sender by another account's owner quorum, as a keychain
    /// delegate (TIP-1113): with grant, a key authorization names it a ConfigurableAccount key
    /// first; without, a key the sender authorized earlier (a primitive one for an EOA that has
    /// since migrated accepts its quorum).
    Delegate {
        who: Actor,
        pick: Pick,
        approvals: Approvals,
        grant: bool,
    },
}

/// An access key's pathUSD spending limit, by the model of the keychain's.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Limit {
    remaining: u64,
    max: u64,
    period: u64,
    period_end: u64,
}

impl Limit {
    /// The limit as a spend at the timestamp sees it: a periodic one refills once its period ends.
    fn at(mut self, now: u64) -> Self {
        if self.period != 0 && now >= self.period_end {
            let periods = (now - self.period_end) / self.period + 1;
            self.period_end += self.period * periods;
            self.remaining = self.max;
        }
        self
    }
}

/// The calls an access key's scope allows (TIP-1011 call scopes).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Scope {
    /// Scoped with no targets: every call is refused.
    NoCalls,
    /// pathUSD, any selector.
    Token,
    /// pathUSD transfer, to any recipient.
    TokenTransfer,
    /// pathUSD transfer and approve, to the one recipient.
    TokenTo(Target),
    /// The sender itself, any selector.
    Own,
    /// The sender itself, one selector no call here uses.
    OwnSelector,
}

fn gen_scope(g: &mut Source) -> Scope {
    match g.int(0u8..=5) {
        0 => Scope::NoCalls,
        1 => Scope::Token,
        2 => Scope::TokenTransfer,
        3 => Scope::TokenTo(gen_target(g)),
        4 => Scope::Own,
        _ => Scope::OwnSelector,
    }
}

const ODD_SELECTOR: [u8; 4] = [0x01, 0x02, 0x03, 0x04];

/// One of the key-authorization witnesses scenarios burn.
fn witness_of(w: u8) -> B256 {
    keccak256([b'w', w])
}

impl Scenario {
    /// The scope's entries for the sender's key authorization.
    fn call_scopes(&self, scope: Scope, from: Address) -> Vec<CallScope> {
        let rule = |selector: [u8; 4], recipients: Vec<Address>| SelectorRule { selector, recipients };
        match scope {
            Scope::NoCalls => Vec::new(),
            Scope::Token => vec![CallScope { target: PATH_USD_ADDRESS, selector_rules: Vec::new() }],
            Scope::TokenTransfer => vec![CallScope {
                target: PATH_USD_ADDRESS,
                selector_rules: vec![rule(ITIP20::transferCall::SELECTOR, Vec::new())],
            }],
            Scope::TokenTo(to) => {
                let to = self.target(to);
                let recipients = if to.is_zero() { Vec::new() } else { vec![to] };
                vec![CallScope {
                    target: PATH_USD_ADDRESS,
                    selector_rules: vec![
                        rule(ITIP20::transferCall::SELECTOR, recipients.clone()),
                        rule(ITIP20::approveCall::SELECTOR, recipients),
                    ],
                }]
            }
            Scope::Own => vec![CallScope { target: from, selector_rules: Vec::new() }],
            Scope::OwnSelector => vec![CallScope {
                target: from,
                selector_rules: vec![rule(ODD_SELECTOR, Vec::new())],
            }],
        }
    }

    /// A scope's entries as the keychain's ABI spells them.
    fn sol_scopes(&self, scope: Scope, from: Address) -> Vec<IAccountKeychain::CallScope> {
        self.call_scopes(scope, from)
            .into_iter()
            .map(|scope| IAccountKeychain::CallScope {
                target: scope.target,
                selectorRules: scope
                    .selector_rules
                    .into_iter()
                    .map(|rule| IAccountKeychain::SelectorRule {
                        selector: rule.selector.into(),
                        recipients: rule.recipients,
                    })
                    .collect(),
            })
            .collect()
    }

    /// The target a scope's one entry names.
    fn scope_target(scope: Scope, from: Address) -> Address {
        match scope {
            Scope::Own | Scope::OwnSelector => from,
            _ => PATH_USD_ADDRESS,
        }
    }

    /// Whether any of a key's target scopes lets it make the call.
    fn scopes_allow(&self, scopes: &[Scope], from: Address, made: &Call) -> bool {
        scopes.iter().any(|scope| self.scope_allows(*scope, from, made))
    }

    /// Whether the scope lets the sender's access key make the call, by the model of the
    /// keychain's scope tree.
    fn scope_allows(&self, scope: Scope, from: Address, made: &Call) -> bool {
        let TxKind::Call(to) = made.to else { return false };
        let input = made.input.as_ref();
        let selector = input.get(..4);
        match scope {
            Scope::NoCalls => false,
            Scope::Token => to == PATH_USD_ADDRESS,
            Scope::TokenTransfer => {
                to == PATH_USD_ADDRESS && selector == Some(&ITIP20::transferCall::SELECTOR[..])
            }
            Scope::TokenTo(recipient) => {
                let recipient = self.target(recipient);
                if to != PATH_USD_ADDRESS
                    || !(selector == Some(&ITIP20::transferCall::SELECTOR[..])
                        || selector == Some(&ITIP20::approveCall::SELECTOR[..]))
                {
                    return false;
                }
                if recipient.is_zero() {
                    return true;
                }
                input.len() >= 36
                    && input[4..16].iter().all(|b| *b == 0)
                    && Address::from_slice(&input[16..36]) == recipient
            }
            Scope::Own => to == from,
            Scope::OwnSelector => to == from && selector == Some(&ODD_SELECTOR[..]),
        }
    }
}

/// The key a keychain call names: the account's own root, or an access key (a fresh one stands
/// for one the account authorized, when it has any).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyRef {
    Root,
    Access(AccessKey),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeychainMethod {
    /// AccountKeychain isAdminKey(account, keyId).
    IsAdmin,
    /// SignatureVerifier verifyKeychain with the key's keychain signature for the account.
    Verify,
    /// SignatureVerifier verifyKeychainAdmin, likewise.
    VerifyAdmin,
    /// AccountKeychain getRemainingLimitWithPeriod(account, keyId, pathUSD).
    RemainingLimit,
    /// AccountKeychain getKey(account, keyId).
    GetKey,
    /// AccountKeychain getAllowedCalls(account, keyId).
    AllowedCalls,
    /// AccountKeychain isKeyAuthorizationWitnessBurned(account, the first witness).
    WitnessBurned,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ZoneOp {
    pub from: Actor,
    pub auth: Auth,
    pub call: ZoneCall,
    pub extra: Extra,
}

#[derive(Clone, PartialEq, Eq)]
pub struct Scenario {
    pub fork: Fork,
    /// Leave zone senders for the harness to recover, rather than declaring them.
    pub recover: bool,
    /// Each derived account's initial owners.
    pub initial: Vec<OwnerSet>,
    pub l1: Vec<Vec<L1Op>>,
    /// At most as many blocks as l1: zone block i anchors to Tempo block i + 1.
    pub zone: Vec<Vec<ZoneOp>>,
}

impl fmt::Debug for Scenario {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        writeln!(f, "Scenario {{ fork: {:?}, recover: {}", self.fork, self.recover)?;
        for (i, owners) in self.initial.iter().enumerate() {
            writeln!(f, "  initial[{i}] = {owners:?}")?;
        }
        for (i, ops) in self.l1.iter().enumerate() {
            writeln!(f, "  tempo block {}: {ops:?}", i + 1)?;
        }
        for (i, ops) in self.zone.iter().enumerate() {
            writeln!(f, "  zone block {i}: {ops:?}")?;
        }
        write!(f, "}}")
    }
}

fn gen_actor(g: &mut Source) -> Actor {
    if g.bool() {
        Actor::Account(g.int(0..ACCOUNTS))
    } else {
        Actor::Eoa(g.int(0..EOAS))
    }
}

fn gen_target(g: &mut Source) -> Target {
    match g.int(0u8..=9) {
        0 => Target::Identity,
        1 => Target::Precompile,
        2 => Target::Nobody,
        _ => Target::Actor(gen_actor(g)),
    }
}

fn gen_l1_op(g: &mut Source) -> L1Op {
    match g.int(0u8..=9) {
        0..=2 => L1Op::Register(g.int(0..ACCOUNTS)),
        3..=5 => L1Op::Rotate {
            who: gen_actor(g),
            next: gen_owner_set(g),
            stale: g.bool_with(0.15),
        },
        6..=8 => L1Op::Migrate {
            eoa: g.int(0..EOAS),
            owners: gen_owner_set(g),
        },
        _ => L1Op::RootCall(g.int(0..EOAS)),
    }
}

/// A quorum authorization, as zone transactions pick them.
fn gen_zone_op_auth(g: &mut Source) -> Auth {
    let pick = *g.weighted(&[
        (6, Pick::Anchored),
        (2, Pick::Initial),
        (1, Pick::Previous),
        (1, Pick::Latest),
    ]);
    let approvals = *g.weighted(&[
        (8, Approvals::Minimal),
        (1, Approvals::Short),
        (1, Approvals::Excess),
    ]);
    Auth::Quorum(pick, approvals)
}

fn gen_zone_op(g: &mut Source) -> ZoneOp {
    let from = gen_actor(g);
    let auth = if g.bool_with(0.25) {
        Auth::Root
    } else {
        let pick = *g.weighted(&[
            (6, Pick::Anchored),
            (2, Pick::Initial),
            (2, Pick::Previous),
            (2, Pick::Next),
            (1, Pick::Latest),
        ]);
        let approvals = *g.weighted(&[
            (8, Approvals::Minimal),
            (1, Approvals::Short),
            (1, Approvals::Excess),
        ]);
        Auth::Quorum(pick, approvals)
    };
    let call = match g.int(0u8..=35) {
        32 => ZoneCall::SetScope(
            AccessKey::Fresh(g.int(0..FRESH_KEYS)),
            match gen_scope(g) {
                Scope::NoCalls => Scope::Token,
                scope => scope,
            },
        ),
        33 => ZoneCall::RemoveScope(AccessKey::Fresh(g.int(0..FRESH_KEYS)), g.bool()),
        34 | 35 => ZoneCall::BurnWitness(g.int(0u8..=1)),
        30 | 31 => ZoneCall::UpdateLimit(
            if g.bool_with(0.8) {
                AccessKey::Fresh(g.int(0..FRESH_KEYS))
            } else {
                AccessKey::Eoa(g.int(0..EOAS))
            },
            g.int(0u8..=3),
        ),
        27 | 28 => ZoneCall::Revoke(if g.bool_with(0.8) {
            AccessKey::Fresh(g.int(0..FRESH_KEYS))
        } else {
            AccessKey::Eoa(g.int(0..EOAS))
        }),
        29 => ZoneCall::TxKey,
        24..=26 => {
            let callee = |g: &mut Source| match g.int(0u8..=8) {
                0..=3 => Callee::Target(gen_target(g)),
                4 | 5 => Callee::Spare(g.int(0u8..3)),
                6 => Callee::Zero,
                7 => Callee::Virtual,
                _ => Callee::Portal,
            };
            let n = g.int(1usize..=4);
            let listed = if g.bool_with(0.3) { g.int(1usize..=2) } else { 0 };
            ZoneCall::Batch {
                calls: (0..n).map(|_| callee(g)).collect(),
                listed: (0..listed).map(|_| callee(g)).collect(),
                keys: if listed > 0 && g.bool_with(0.5) { g.int(1u8..=3) } else { 0 },
            }
        }
        21..=23 => ZoneCall::Keychain {
            account: gen_actor(g),
            own: g.bool_with(0.75),
            key: if g.bool_with(0.3) {
                KeyRef::Root
            } else if g.bool() {
                KeyRef::Access(AccessKey::Fresh(g.int(0..FRESH_KEYS)))
            } else {
                KeyRef::Access(AccessKey::Eoa(g.int(0..EOAS)))
            },
            method: *g.weighted(&[
                (1, KeychainMethod::IsAdmin),
                (1, KeychainMethod::Verify),
                (1, KeychainMethod::VerifyAdmin),
                (2, KeychainMethod::RemainingLimit),
                (2, KeychainMethod::GetKey),
                (2, KeychainMethod::AllowedCalls),
                (2, KeychainMethod::WitnessBurned),
            ]),
        },
        18..=20 => {
            let Auth::Quorum(pick, approvals) = gen_zone_op_auth(g) else {
                unreachable!()
            };
            ZoneCall::Verify {
                who: gen_actor(g),
                pick,
                approvals,
                erc1271: g.bool(),
            }
        }
        0..=3 => ZoneCall::Transfer(gen_target(g)),
        4 => ZoneCall::Approve(gen_target(g)),
        5 | 6 => ZoneCall::GetCommitment(gen_target(g)),
        7 | 8 => ZoneCall::Marker(gen_target(g)),
        9 => ZoneCall::Update(gen_owner_set(g)),
        10 => ZoneCall::Upgrade(gen_owner_set(g)),
        11 | 12 => ZoneCall::Probe(gen_target(g)),
        13 => ZoneCall::SelfCall,
        14 => ZoneCall::CodeCopy(gen_target(g)),
        16 | 17 => ZoneCall::GasProbe(gen_target(g)),
        _ => ZoneCall::Permit {
            owner: g.int(0..EOAS),
            spender: gen_target(g),
        },
    };
    let forwardable = matches!(
        call,
        ZoneCall::GetCommitment(_)
            | ZoneCall::Marker(_)
            | ZoneCall::Probe(_)
            | ZoneCall::GasProbe(_)
            | ZoneCall::CodeCopy(_)
            | ZoneCall::Verify { .. }
            | ZoneCall::Permit { .. }
            | ZoneCall::Update(_)
            | ZoneCall::Upgrade(_)
            | ZoneCall::Revoke(_)
            | ZoneCall::TxKey
            | ZoneCall::UpdateLimit(..)
            | ZoneCall::SetScope(..)
            | ZoneCall::RemoveScope(..)
            | ZoneCall::BurnWitness(_)
    );
    let call = if forwardable && g.bool_with(0.2) {
        ZoneCall::Forward(Box::new(call))
    } else {
        call
    };
    let access_key = |g: &mut Source| {
        if g.bool() {
            AccessKey::Fresh(g.int(0..FRESH_KEYS))
        } else {
            AccessKey::Eoa(g.int(0..EOAS))
        }
    };
    let extra = match g.int(0u8..=32) {
        0..=8 => Extra::None,
        9 | 10 => Extra::Sponsor(g.int(0..EOAS)),
        11 => Extra::AuthList(g.int(0..EOAS)),
        12 => Extra::Eip7702,
        13 => Extra::AuthorizeUntil(access_key(g), g.int(0u8..=6)),
        31 | 32 => Extra::AuthorizeWitness(access_key(g), g.int(0u8..=1)),
        14 | 15 => Extra::Authorize(access_key(g)),
        16 => Extra::AuthorizeAdmin(access_key(g)),
        17 => Extra::UseKey(access_key(g)),
        25..=27 => Extra::AuthorizeScoped(access_key(g), gen_scope(g)),
        28..=30 => Extra::AuthorizeLimit(access_key(g), g.int(0u8..=3), g.int(0u8..=3)),
        22..=24 => {
            let Auth::Quorum(pick, approvals) = gen_zone_op_auth(g) else {
                unreachable!()
            };
            Extra::Delegate {
                who: gen_actor(g),
                pick,
                approvals,
                grant: g.bool(),
            }
        }
        _ => Extra::UseKey(AccessKey::Fresh(g.int(0..FRESH_KEYS))),
    };
    ZoneOp {
        from,
        auth,
        call,
        extra,
    }
}

/// A scenario: up to six Tempo blocks of account changes, and a zone block on each of a prefix.
pub fn gen_scenario(g: &mut Source) -> Scenario {
    let blocks = g.int(1usize..=6);
    let at = g.int(0u8..=5);
    let fork = *g.weighted(&[(5, Fork::T15), (2, Fork::T14), (3, Fork::T15At(at))]);
    let initial = (0..ACCOUNTS).map(|_| gen_owner_set(g)).collect();
    let l1 = (0..blocks)
        .map(|_| {
            let n = g.int(0usize..=4);
            (0..n).map(|_| gen_l1_op(g)).collect()
        })
        .collect();
    let zone_blocks = g.int(1usize..=blocks);
    let mut last: Option<Actor> = None;
    let mut last_extra = Extra::None;
    // The limited key the last operation authorized, spent, or reset the limit of.
    let mut last_limited: Option<AccessKey> = None;
    // Likewise the scoped key the last operation authorized, used, or rescoped.
    let mut last_scoped: Option<AccessKey> = None;
    let zone = (0..zone_blocks)
        .map(|_| {
            let n = g.int(0usize..=6);
            (0..n)
                .map(|_| {
                    let mut op = gen_zone_op(g);
                    // Senders often come back, so keys they authorized get used.
                    if let Some(previous) = last
                        && g.bool_with(if matches!(last_extra, Extra::Delegate { grant: true, .. }) || last_limited.is_some() || last_scoped.is_some() {
                            0.7
                        } else {
                            0.4
                        })
                    {
                        op.from = previous;
                        // And sign with the key or delegate they just authorized.
                        if let Some(key) = last_limited.filter(|_| g.bool_with(0.8)) {
                            // Spend a limited key down, and past its limit.
                            op.extra = Extra::UseKey(key);
                            if g.bool_with(0.5) {
                                op.call = ZoneCall::Transfer(gen_target(g));
                            } else if g.bool_with(0.4) {
                                // Or have the root reset it.
                                op.call = ZoneCall::UpdateLimit(key, g.int(0u8..=3));
                                op.extra = Extra::None;
                            } else if g.bool_with(0.6) {
                                // Read back what is left of it.
                                op.call = ZoneCall::Keychain {
                                    account: op.from,
                                    own: true,
                                    key: KeyRef::Access(key),
                                    method: if g.bool_with(0.7) {
                                        KeychainMethod::RemainingLimit
                                    } else {
                                        KeychainMethod::GetKey
                                    },
                                };
                            }
                        } else if let Some(key) = last_scoped.filter(|_| g.bool_with(0.8)) {
                            // Rescope a scoped key, or use it in and out of its scope.
                            if g.bool_with(0.35) {
                                op.call = ZoneCall::SetScope(
                                    key,
                                    match gen_scope(g) {
                                        Scope::NoCalls => Scope::Own,
                                        scope => scope,
                                    },
                                );
                                op.extra = Extra::None;
                            } else if g.bool_with(0.2) {
                                op.call = ZoneCall::RemoveScope(key, g.bool());
                                op.extra = Extra::None;
                            } else {
                                op.extra = Extra::UseKey(key);
                                if g.bool_with(0.6) {
                                    op.call = match g.int(0u8..=2) {
                                        0 => ZoneCall::Transfer(gen_target(g)),
                                        1 => ZoneCall::Approve(gen_target(g)),
                                        _ => ZoneCall::SelfCall,
                                    };
                                }
                            }
                        } else if g.bool_with(0.5) {
                            match last_extra {
                                Extra::Authorize(key)
                                | Extra::AuthorizeUntil(key, _)
                                | Extra::AuthorizeWitness(key, _)
                                | Extra::AuthorizeScoped(key, _) => {
                                    op.extra = Extra::UseKey(key)
                                }
                                Extra::UseKey(key) => op.extra = Extra::UseKey(key),
                                Extra::Delegate { who, .. } => {
                                    let (pick, approvals) = if g.bool_with(0.7) {
                                        (Pick::Anchored, Approvals::Minimal)
                                    } else {
                                        let Auth::Quorum(pick, approvals) = gen_zone_op_auth(g)
                                        else {
                                            unreachable!()
                                        };
                                        (pick, approvals)
                                    };
                                    op.extra = Extra::Delegate {
                                        who,
                                        pick,
                                        approvals,
                                        grant: false,
                                    };
                                    // Or look the delegate's key ID up.
                                    if let Actor::Eoa(i) = who
                                        && g.bool_with(0.25)
                                    {
                                        op.call = ZoneCall::Keychain {
                                            account: op.from,
                                            own: true,
                                            key: KeyRef::Access(AccessKey::Eoa(i)),
                                            method: KeychainMethod::GetKey,
                                        };
                                    }
                                }
                                _ => {}
                            }
                        }
                    }
                    last = Some(op.from);
                    last_extra = op.extra;
                    last_limited = match (op.extra, &op.call) {
                        (Extra::AuthorizeLimit(key, ..), _) => Some(key),
                        (_, ZoneCall::UpdateLimit(key, _)) => Some(*key),
                        (Extra::UseKey(key), _) if last_limited == Some(key) => Some(key),
                        _ => None,
                    };
                    last_scoped = match (op.extra, &op.call) {
                        (Extra::AuthorizeScoped(key, _), _) => Some(key),
                        (_, ZoneCall::SetScope(key, _) | ZoneCall::RemoveScope(key, _)) => Some(*key),
                        (Extra::UseKey(key), _) if last_scoped == Some(key) => Some(key),
                        _ => None,
                    };
                    op
                })
                .collect()
        })
        .collect();
    let recover = g.bool();
    Scenario {
        fork,
        recover,
        initial,
        l1,
        zone,
    }
}

/// Smaller scenarios: fewer zone blocks and ops, fewer Tempo blocks and ops, simpler calls.
pub fn shrink_scenario(
    s: &Scenario,
    visit: &mut dyn FnMut(Scenario) -> ControlFlow<()>,
) -> ControlFlow<()> {
    if s.zone.len() > 1 {
        let mut c = s.clone();
        c.zone.pop();
        visit(c)?;
    }
    if s.l1.len() > s.zone.len() {
        let mut c = s.clone();
        c.l1.pop();
        visit(c)?;
    }
    for b in 0..s.zone.len() {
        for i in 0..s.zone[b].len() {
            let mut c = s.clone();
            c.zone[b].remove(i);
            visit(c)?;
        }
    }
    for b in 0..s.l1.len() {
        for i in 0..s.l1[b].len() {
            let mut c = s.clone();
            c.l1[b].remove(i);
            visit(c)?;
        }
    }
    for b in 0..s.zone.len() {
        for i in 0..s.zone[b].len() {
            if s.zone[b][i].extra != Extra::None {
                let mut c = s.clone();
                c.zone[b][i].extra = Extra::None;
                visit(c)?;
            }
        }
    }
    if s.recover {
        let mut c = s.clone();
        c.recover = false;
        visit(c)?;
    }
    for b in 0..s.zone.len() {
        for i in 0..s.zone[b].len() {
            if let ZoneCall::Forward(inner) = &s.zone[b][i].call {
                let mut c = s.clone();
                c.zone[b][i].call = (**inner).clone();
                visit(c)?;
            }
        }
    }
    for b in 0..s.zone.len() {
        for i in 0..s.zone[b].len() {
            if s.zone[b][i].call != ZoneCall::SelfCall {
                let mut c = s.clone();
                c.zone[b][i].call = ZoneCall::SelfCall;
                visit(c)?;
            }
        }
    }
    ControlFlow::Continue(())
}

/// What a zone transaction is expected to do.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Expect {
    pub block: u64,
    /// Its index among the block's input transactions.
    pub index: u64,
    pub from: Address,
    /// Whether the zone must include it; None when the model does not say.
    pub included: Option<bool>,
    /// Why, for reports.
    pub why: String,
    /// What its receipt must show when included.
    pub outcome: Option<OutcomeCheck>,
}

/// What an included zone transaction's receipt must show.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum OutcomeCheck {
    /// Success, returning exactly these bytes.
    Returns(Bytes),
    /// Success, returning one of these.
    ReturnsOneOf(Vec<Bytes>),
    /// Anything but success.
    Fails,
    /// Success, whatever it returns.
    Succeeds,
    /// A revert with exactly this data.
    Reverts(Bytes),
    /// Success, using one of these amounts of gas.
    GasUsed(Vec<u64>),
}

/// A scenario as harness input, with what the model expects of each zone transaction.
pub struct Built {
    pub input: ZoneHarnessInput,
    pub expect: Vec<Expect>,
    /// Tempo's committed configurations after each Tempo block, by the model.
    pub committed: Vec<Committed>,
}

/// Tempo's committed configurations after one Tempo block.
pub type Committed = BTreeMap<Address, ConfigurableAccountConfig>;

impl Scenario {
    pub fn actor(&self, actor: Actor) -> Address {
        match actor {
            Actor::Account(i) => self.initial_config(i).derive_account().unwrap_or(Address::ZERO),
            Actor::Eoa(i) => EOA_KEYS[usize::from(i)].address(),
        }
    }

    pub fn initial_config(&self, i: u8) -> ConfigurableAccountConfig {
        self.initial[usize::from(i)].config(B256::from(U256::from(u64::from(i) + 1)), 0)
    }

    fn target(&self, target: Target) -> Address {
        match target {
            Target::Actor(actor) => self.actor(actor),
            Target::Identity => ZONE_IDENTITY_ADDRESS,
            Target::Precompile => CONFIGURABLE_ACCOUNT_ADDRESS,
            Target::Nobody => address!("00000000000000000000000000000000000c0ffe"),
        }
    }

    fn callee(&self, callee: Callee) -> Address {
        match callee {
            Callee::Target(target) => self.target(target),
            Callee::Spare(i) => Address::with_last_byte(0xa0 + i).create(1),
            Callee::Zero => Address::ZERO,
            Callee::Virtual => address!("12345678fdfdfdfdfdfdfdfdfdfdaabbccddeeff"),
            Callee::Portal => address!("5ad0000000000000000000000000000000000007"),
        }
    }

    pub fn actors(&self) -> Vec<Address> {
        (0..ACCOUNTS)
            .map(Actor::Account)
            .chain((0..EOAS).map(Actor::Eoa))
            .map(|actor| self.actor(actor))
            .filter(|address| !address.is_zero())
            .collect()
    }

    fn hardforks(&self) -> BTreeMap<TempoHardfork, u64> {
        let never = u64::MAX / 2;
        TempoHardfork::VARIANTS
            .iter()
            .map(|&fork| {
                let at = if fork <= TempoHardfork::T14 {
                    0
                } else if fork == TempoHardfork::T15 {
                    match self.fork {
                        Fork::T14 => never,
                        Fork::T15 => 0,
                        Fork::T15At(n) => u64::from(n) + 1,
                    }
                } else {
                    never
                };
                (fork, at)
            })
            .collect()
    }

    fn fork_at(&self, timestamp: u64) -> TempoHardfork {
        let forks = self.hardforks();
        *TempoHardfork::VARIANTS
            .iter()
            .rev()
            .find(|fork| forks[fork] <= timestamp)
            .expect("genesis forks")
    }

    /// Builds the harness input, and the model's expectation of each zone transaction.
    pub fn build(&self) -> Built {
        Builder {
            s: self,
            permit_nonces: BTreeMap::new(),
            next_nonce_key: 1,
            revoke: Address::ZERO,
            revoke_expect: None,
            tx_key: Address::ZERO,
        }
        .build()
    }
}

struct Builder<'a> {
    s: &'a Scenario,
    /// Each permit owner's nonce, by the model; None once the model lost track.
    permit_nonces: BTreeMap<Address, Option<u64>>,
    /// A fresh nonce key per transaction, so no transaction depends on another's inclusion.
    next_nonce_key: u64,
    /// The key the current transaction's Revoke names.
    revoke: Address,
    /// What the current transaction's Revoke must do, by the model.
    revoke_expect: Option<OutcomeCheck>,
    /// The current transaction's key, zero when no access key signs it.
    tx_key: Address,
}

pub fn upgrade_salt(account: Address) -> B256 {
    keccak256([CONFIGURABLE_ACCOUNT_UPGRADE_DOMAIN, account.as_slice()].concat())
}

fn abi(config: &ConfigurableAccountConfig) -> IConfigurableAccount::ConfigurableAccountConfig {
    IConfigurableAccount::ConfigurableAccountConfig {
        salt: config.salt,
        version: config.version,
        threshold: config.threshold,
        owners: abi_owners(&config.owners),
    }
}

fn abi_owners(
    owners: &[ConfigurableAccountOwner],
) -> Vec<IConfigurableAccount::ConfigurableAccountOwner> {
    owners
        .iter()
        .map(|o| IConfigurableAccount::ConfigurableAccountOwner {
            owner: o.owner,
            weight: o.weight,
        })
        .collect()
}

fn owner_key(owner: Address) -> &'static PrivateKeySigner {
    OWNERS
        .iter()
        .find(|key| key.address() == owner)
        .expect("an owner key")
}

/// A minimal quorum of the configuration's owners: ascending, reaching the threshold, each one
/// needed.
pub fn minimal(config: &ConfigurableAccountConfig) -> Option<Vec<Address>> {
    let total = |set: &[&ConfigurableAccountOwner]| {
        set.iter().map(|o| u32::from(o.weight)).sum::<u32>()
    };
    let mut chosen: Vec<&ConfigurableAccountOwner> = config.owners.iter().collect();
    if config.threshold == 0 || total(&chosen) < u32::from(config.threshold) {
        return None;
    }
    let mut i = 0;
    while i < chosen.len() {
        let mut rest = chosen.clone();
        rest.remove(i);
        if !rest.is_empty() && total(&rest) >= u32::from(config.threshold) {
            chosen = rest;
        } else {
            i += 1;
        }
    }
    if chosen.len() > 8 {
        return None;
    }
    Some(chosen.into_iter().map(|o| o.owner).collect())
}

fn quorum_signed(
    tx: TempoTransaction,
    account: Address,
    config: &ConfigurableAccountConfig,
    approvers: &[Address],
) -> Option<Bytes> {
    let digest = configurable_account_digest(tx.signature_hash(), account, config.version);
    let signatures = approvers
        .iter()
        .map(|&owner| {
            PrimitiveSignature::Secp256k1(owner_key(owner).sign_hash_sync(&digest).expect("signs"))
        })
        .collect();
    let signature =
        ConfigurableAccountSignature::try_new(account, config.clone(), signatures).ok()?;
    let envelope: TempoTxEnvelope = tx
        .into_signed(TempoSignature::ConfigurableAccount(signature))
        .into();
    Some(envelope.encoded_2718().into())
}

fn root_signed(tx: TempoTransaction, key: &PrivateKeySigner) -> Bytes {
    let signature = key.sign_hash_sync(&tx.signature_hash()).expect("signs");
    let envelope: TempoTxEnvelope = tx.into_signed(TempoSignature::from(signature)).into();
    envelope.encoded_2718().into()
}

fn approve(spender: Address) -> Call {
    Call {
        to: TxKind::Call(PATH_USD_ADDRESS),
        value: U256::ZERO,
        input: ITIP20::approveCall {
            spender,
            amount: U256::MAX,
        }
        .abi_encode()
        .into(),
    }
}

fn call(to: Address, input: Vec<u8>) -> Call {
    Call {
        to: TxKind::Call(to),
        value: U256::ZERO,
        input: input.into(),
    }
}

type History = BTreeMap<Address, Vec<ConfigurableAccountConfig>>;

impl Builder<'_> {
    fn aa(&mut self, chain_id: u64, calls: Vec<Call>) -> TempoTransaction {
        let nonce_key = U256::from(self.next_nonce_key);
        self.next_nonce_key += 1;
        TempoTransaction {
            chain_id,
            gas_limit: GAS_LIMIT,
            calls,
            nonce_key,
            nonce: 0,
            ..Default::default()
        }
    }

    /// The Tempo blocks, Tempo's committed configurations after each by the model, and each
    /// account's history of configurations.
    fn tempo(&mut self) -> (Vec<TempoBlock>, Vec<Committed>, History) {
        let s = self.s;
        let mut committed = Committed::new();
        let mut history = History::new();
        for i in 0..ACCOUNTS {
            let address = s.actor(Actor::Account(i));
            if !address.is_zero() {
                history.entry(address).or_default().push(s.initial_config(i));
            }
        }
        let mut snapshots = Vec::new();
        let mut blocks = Vec::new();
        for (index, ops) in s.l1.iter().enumerate() {
            let mut txs = Vec::new();
            let mut senders = Vec::new();
            for op in ops {
                match op {
                    L1Op::Register(i) => {
                        let account = s.actor(Actor::Account(*i));
                        if account.is_zero() {
                            continue;
                        }
                        let config = committed
                            .get(&account)
                            .cloned()
                            .unwrap_or_else(|| s.initial_config(*i));
                        let Some(approvers) = minimal(&config) else { continue };
                        let tx = self.aa(L1_CHAIN_ID, vec![approve(Address::ZERO)]);
                        let Some(tx) = quorum_signed(tx, account, &config, &approvers) else {
                            continue;
                        };
                        txs.push(tx);
                        senders.push(account);
                        committed.entry(account).or_insert(config);
                    }
                    L1Op::Rotate { who, next, stale } => {
                        let account = s.actor(*who);
                        if account.is_zero() {
                            continue;
                        }
                        let current = match (committed.get(&account), who) {
                            (Some(config), _) => config.clone(),
                            (None, Actor::Account(i)) => s.initial_config(*i),
                            // An EOA without a commitment has no quorum.
                            (None, Actor::Eoa(_)) => continue,
                        };
                        let Some(approvers) = minimal(&current) else { continue };
                        let mut named = current.clone();
                        if *stale {
                            named.version += 1;
                        }
                        let replacement = next.config(current.salt, current.version + 1);
                        let input = IConfigurableAccount::updateConfigCall {
                            current: abi(&named),
                            threshold: replacement.threshold,
                            owners: abi_owners(&replacement.owners),
                        }
                        .abi_encode();
                        let tx = self.aa(
                            L1_CHAIN_ID,
                            vec![call(CONFIGURABLE_ACCOUNT_ADDRESS, input)],
                        );
                        let Some(tx) = quorum_signed(tx, account, &current, &approvers) else {
                            continue;
                        };
                        txs.push(tx);
                        senders.push(account);
                        // Registration sticks even when the call reverts.
                        committed.entry(account).or_insert_with(|| current.clone());
                        if !*stale && replacement.validate_for_account(account).is_ok() {
                            committed.insert(account, replacement.clone());
                            history.entry(account).or_default().push(replacement);
                        }
                    }
                    L1Op::Migrate { eoa, owners } => {
                        let key = &EOA_KEYS[usize::from(*eoa)];
                        let account = key.address();
                        let config = owners.config(upgrade_salt(account), 1);
                        let input = IConfigurableAccount::upgradeAccountCall {
                            threshold: config.threshold,
                            owners: abi_owners(&config.owners),
                        }
                        .abi_encode();
                        let tx = self.aa(
                            L1_CHAIN_ID,
                            vec![call(CONFIGURABLE_ACCOUNT_ADDRESS, input)],
                        );
                        if committed.contains_key(&account) {
                            // A retired root key cannot send on Tempo, whose blocks the harness
                            // imports as given.
                            continue;
                        }
                        txs.push(root_signed(tx, key));
                        senders.push(account);
                        if config.validate_for_account(account).is_ok() {
                            committed.insert(account, config.clone());
                            history.entry(account).or_default().push(config);
                        }
                    }
                    L1Op::RootCall(eoa) => {
                        let key = &EOA_KEYS[usize::from(*eoa)];
                        if committed.contains_key(&key.address()) {
                            continue;
                        }
                        let tx = self.aa(L1_CHAIN_ID, vec![approve(Address::ZERO)]);
                        txs.push(root_signed(tx, key));
                        senders.push(key.address());
                    }
                }
            }
            let timestamp = index as u64 + 1;
            blocks.push(TempoBlock {
                header: BlockHeaderInput::Context(BlockContextInput {
                    block_number: timestamp,
                    timestamp,
                    hardfork: s.fork_at(timestamp),
                    ..Default::default()
                }),
                txs,
                senders,
            });
            snapshots.push(committed.clone());
        }
        (blocks, snapshots, history)
    }

    fn build(mut self) -> Built {
        let s = self.s;
        let (tempo_blocks, snapshots, history) = self.tempo();
        let last = snapshots.last().cloned().unwrap_or_default();
        let mut expect = Vec::new();
        let mut zone_blocks = Vec::new();
        // Access keys the model expects included transactions to have authorized.
        let mut authorized: BTreeSet<(Address, Address)> = BTreeSet::new();
        // The admin ones among them.
        let mut admins: BTreeSet<(Address, Address)> = BTreeSet::new();
        // Access keys the model expects included transactions to have revoked.
        let mut revoked: BTreeSet<(Address, Address)> = BTreeSet::new();
        // Expiries of the access keys authorized with one.
        let mut expiries: BTreeMap<(Address, Address), u64> = BTreeMap::new();
        // Call scopes of the access keys authorized with one.
        let mut scopes: BTreeMap<(Address, Address), Vec<Scope>> = BTreeMap::new();
        // The TIP-1053 witnesses each account burned.
        let mut burned: BTreeSet<(Address, u8)> = BTreeSet::new();
        // pathUSD spending limits of the access keys authorized with one, and the keys whose
        // remaining limit the model lost track of.
        let mut limits: BTreeMap<(Address, Address), Limit> = BTreeMap::new();
        let mut lost_limits: BTreeSet<(Address, Address)> = BTreeSet::new();
        // The signature type each authorized access key was authorized with.
        let mut key_types: BTreeMap<(Address, Address), IAccountKeychain::SignatureType> = BTreeMap::new();
        for (block, ops) in s.zone.iter().enumerate() {
            let now = block as u64 + 1;
            let live = |authorized: &BTreeSet<(Address, Address)>,
                        expiries: &BTreeMap<(Address, Address), u64>,
                        account: Address,
                        key: Address| {
                authorized.contains(&(account, key))
                    && expiries.get(&(account, key)).is_none_or(|&expiry| now < expiry)
            };
            // Zone block i imports Tempo block i + 1 and reads Tempo's state after it.
            let anchored = snapshots[block].clone();
            let mut txs = Vec::new();
            let mut senders = Vec::new();
            for op in ops {
                let from = s.actor(op.from);
                if from.is_zero() {
                    continue;
                }
                let Some(authority) = self.authority(op, from, &anchored, &last, &history) else {
                    continue;
                };
                let verify = match op.call.direct().clone() {
                    ZoneCall::Verify {
                        who,
                        pick,
                        approvals,
                        ..
                    } => {
                        let account = s.actor(who);
                        if account.is_zero() {
                            continue;
                        }
                        let quorum = ZoneOp {
                            from: who,
                            auth: Auth::Quorum(pick, approvals),
                            call: ZoneCall::SelfCall,
                            extra: Extra::None,
                        };
                        let Some(signer) =
                            self.authority(&quorum, account, &anchored, &last, &history)
                        else {
                            continue;
                        };
                        let Some(AccountSignature::ConfigurableAccount(signature)) =
                            signer.approve(VERIFY_HASH)
                        else {
                            continue;
                        };
                        Some(VerifyCase {
                            account,
                            signature: TempoSignature::ConfigurableAccount(signature).to_bytes(),
                            matches: signer.why.contains("matches Tempo: true"),
                            approvals,
                        })
                    }
                    _ => None,
                };
                if let ZoneCall::Revoke(access)
                | ZoneCall::UpdateLimit(access, _)
                | ZoneCall::SetScope(access, _)
                | ZoneCall::RemoveScope(access, _) = *op.call.direct()
                {
                    let key = resolve_key(&authorized, from, access).address();
                    if key == from {
                        continue;
                    }
                    self.revoke = key;
                }
                let keychain_case = match op.call {
                    ZoneCall::Keychain {
                        account,
                        own,
                        key,
                        method,
                    } => {
                        let account_actor = if own { op.from } else { account };
                        let account = s.actor(account_actor);
                        if account.is_zero() {
                            continue;
                        }
                        let retired = |id: Address| anchored.contains_key(&id);
                        let signer: Option<&PrivateKeySigner> = match key {
                            KeyRef::Root => match account_actor {
                                Actor::Eoa(i) => Some(&EOA_KEYS[usize::from(i)]),
                                Actor::Account(_) => None,
                            },
                            KeyRef::Access(access) => Some(resolve_key(&authorized, account, access)),
                        };
                        let key_id = match key {
                            KeyRef::Root => account,
                            KeyRef::Access(_) => signer.expect("an access key").address(),
                        };
                        let is_root = key_id == account;
                        // This transaction's own key authorization lands before the call runs.
                        let unsure = matches!(
                            op.extra,
                            Extra::Authorize(_)
                                | Extra::AuthorizeAdmin(_)
                                | Extra::AuthorizeUntil(..)
                                | Extra::AuthorizeWitness(..)
                                | Extra::AuthorizeScoped(..)
                                | Extra::AuthorizeLimit(..)
                                | Extra::Delegate { grant: true, .. }
                        );
                        let (call, expected): (Call, Option<Bytes>) = match method {
                            KeychainMethod::RemainingLimit => {
                                let pair = (account, key_id);
                                let answer = if is_root || lost_limits.contains(&pair) {
                                    None
                                } else {
                                    let (remaining, period_end) = match limits.get(&pair) {
                                        Some(limit) if live(&authorized, &expiries, account, key_id) => {
                                            let limit = limit.at(now);
                                            (limit.remaining, if limit.period == 0 { 0 } else { limit.period_end })
                                        }
                                        _ => (0, 0),
                                    };
                                    Some(Bytes::from((U256::from(remaining), period_end).abi_encode_params()))
                                };
                                (
                                    call(
                                        ACCOUNT_KEYCHAIN_ADDRESS,
                                        IAccountKeychain::getRemainingLimitWithPeriodCall {
                                            account,
                                            keyId: key_id,
                                            token: PATH_USD_ADDRESS,
                                        }
                                        .abi_encode(),
                                    ),
                                    answer,
                                )
                            }
                            KeychainMethod::WitnessBurned => (
                                call(
                                    ACCOUNT_KEYCHAIN_ADDRESS,
                                    IAccountKeychain::isKeyAuthorizationWitnessBurnedCall {
                                        account,
                                        witness: witness_of(0),
                                    }
                                    .abi_encode(),
                                ),
                                Some(word(B256::with_last_byte(u8::from(burned.contains(&(account, 0)))))),
                            ),
                            KeychainMethod::AllowedCalls => {
                                let pair = (account, key_id);
                                let encode = |scoped: bool, entries: Vec<IAccountKeychain::CallScope>| {
                                    Bytes::from((scoped, entries).abi_encode_params())
                                };
                                let answer = if is_root {
                                    None
                                } else if !live(&authorized, &expiries, account, key_id) {
                                    // Missing, revoked and expired keys read as scoped deny-all.
                                    Some(encode(true, Vec::new()))
                                } else {
                                    match scopes.get(&pair) {
                                        None => Some(encode(false, Vec::new())),
                                        Some(entries) => {
                                            let targets: Vec<IAccountKeychain::CallScope> = entries
                                                .iter()
                                                .flat_map(|entry| s.sol_scopes(*entry, account))
                                                .collect();
                                            Some(encode(true, targets))
                                        }
                                    }
                                };
                                (
                                    call(
                                        ACCOUNT_KEYCHAIN_ADDRESS,
                                        IAccountKeychain::getAllowedCallsCall { account, keyId: key_id }.abi_encode(),
                                    ),
                                    answer,
                                )
                            }
                            KeychainMethod::GetKey => {
                                let pair = (account, key_id);
                                let blank = |revoked: bool| IAccountKeychain::KeyInfo {
                                    signatureType: IAccountKeychain::SignatureType::Secp256k1,
                                    keyId: Address::ZERO,
                                    expiry: 0,
                                    enforceLimits: false,
                                    isRevoked: revoked,
                                };
                                let info = if is_root {
                                    None
                                } else if revoked.contains(&pair) {
                                    Some(blank(true))
                                } else if !authorized.contains(&pair) {
                                    Some(blank(false))
                                } else {
                                    key_types.get(&pair).map(|&signature_type| IAccountKeychain::KeyInfo {
                                        signatureType: signature_type,
                                        keyId: key_id,
                                        expiry: expiries.get(&pair).copied().unwrap_or(u64::MAX),
                                        enforceLimits: limits.contains_key(&pair) || lost_limits.contains(&pair),
                                        isRevoked: false,
                                    })
                                };
                                (
                                    call(
                                        ACCOUNT_KEYCHAIN_ADDRESS,
                                        IAccountKeychain::getKeyCall { account, keyId: key_id }.abi_encode(),
                                    ),
                                    info.map(|info| Bytes::from(info.abi_encode())),
                                )
                            }
                            KeychainMethod::IsAdmin => (
                                call(
                                    ACCOUNT_KEYCHAIN_ADDRESS,
                                    IAccountKeychain::isAdminKeyCall {
                                        account,
                                        keyId: key_id,
                                    }
                                    .abi_encode(),
                                ),
                                Some(word(B256::with_last_byte(u8::from(if is_root {
                                    !retired(account)
                                } else {
                                    admins.contains(&(account, key_id))
                                })))),
                            ),
                            KeychainMethod::Verify | KeychainMethod::VerifyAdmin => {
                                let Some(signer) = signer else { continue };
                                let digest = KeychainSignature::signing_hash(VERIFY_HASH, account);
                                let approval = PrimitiveSignature::Secp256k1(
                                    signer.sign_hash_sync(&digest).expect("signs"),
                                );
                                let signature =
                                    TempoSignature::Keychain(KeychainSignature::new(account, approval))
                                        .to_bytes();
                                if method == KeychainMethod::Verify {
                                    (
                                        call(
                                            SIGNATURE_VERIFIER_ADDRESS,
                                            ISignatureVerifier::verifyKeychainCall {
                                                account,
                                                hash: VERIFY_HASH,
                                                signature,
                                            }
                                            .abi_encode(),
                                        ),
                                        Some(word(B256::with_last_byte(u8::from(!is_root
                                            && live(&authorized, &expiries, account, key_id)
                                            && !retired(key_id))))),
                                    )
                                } else {
                                    (
                                        call(
                                            SIGNATURE_VERIFIER_ADDRESS,
                                            ISignatureVerifier::verifyKeychainAdminCall {
                                                account,
                                                hash: VERIFY_HASH,
                                                signature,
                                            }
                                            .abi_encode(),
                                        ),
                                        Some(word(B256::with_last_byte(u8::from(!retired(key_id)
                                            && (is_root || admins.contains(&(account, key_id))))))),
                                    )
                                }
                            }
                        };
                        // Zones scope these views to the account itself: isAdminKey always, the
                        // SignatureVerifier keychain views from T15.
                        let t15 = s.fork_at(block as u64 + 1) >= TempoHardfork::T15;
                        let scoped =
                            from != account
                                && (matches!(
                                    method,
                                    KeychainMethod::IsAdmin
                                        | KeychainMethod::RemainingLimit
                                        | KeychainMethod::GetKey
                                        | KeychainMethod::AllowedCalls
                                        | KeychainMethod::WitnessBurned
                                ) || t15);
                        Some(KeychainCase {
                            call,
                            expected: if scoped {
                                Some(None)
                            } else {
                                if unsure { None } else { expected.map(Some) }
                            },
                        })
                    }
                    _ => None,
                };
                let zone_call = match &keychain_case {
                    Some(case) => case.call.clone(),
                    None => self.zone_call(op, from, &anchored, verify.as_ref()),
                };
                let calls = match &op.call {
                    ZoneCall::Batch { calls, .. } => calls
                        .iter()
                        .map(|callee| call(s.callee(*callee), Vec::new()))
                        .collect(),
                    _ => vec![zone_call],
                };
                let mut tx = self.aa(zone_chain(), calls);
                // A limit written for a key without one adds storage TIP-1016 charges as state gas.
                if matches!(
                    op.call.direct(),
                    ZoneCall::UpdateLimit(..) | ZoneCall::SetScope(..) | ZoneCall::RemoveScope(..) | ZoneCall::BurnWitness(_)
                ) {
                    tx.gas_limit = SCOPED_GAS_LIMIT;
                }
                if let ZoneCall::Batch { listed, keys, .. } = &op.call {
                    tx.access_list = AccessList(
                        listed
                            .iter()
                            .map(|callee| AccessListItem {
                                address: s.callee(*callee),
                                storage_keys: (0..*keys).map(B256::with_last_byte).collect(),
                            })
                            .collect(),
                    );
                }
                let committed = |account: Address| anchored.contains_key(&account);
                // The access key signing the transaction, if any.
                let mut signing_key: Option<Address> = None;
                // Whether the signing key's call scope refuses one of the calls.
                let mut scope_blocked = false;
                let (bytes, included, why) = match op.extra {
                    Extra::None => {
                        let Some(signature) = authority.approve(tx.signature_hash()) else {
                            continue;
                        };
                        (envelope(tx, signature.into()), Some(authority.valid), authority.why.clone())
                    }
                    Extra::Sponsor(eoa) => {
                        let sponsor = &EOA_KEYS[usize::from(eoa)];
                        if sponsor.address() == from {
                            continue;
                        }
                        tx.fee_payer_signature = Some(Signature::new(U256::ZERO, U256::ZERO, false));
                        let Some(signature) = authority.approve(tx.signature_hash()) else {
                            continue;
                        };
                        let fee_payer = sponsor
                            .sign_hash_sync(&tx.fee_payer_signature_hash(from))
                            .expect("signs");
                        tx.fee_payer_signature = Some(fee_payer);
                        let retired = committed(sponsor.address());
                        (
                            envelope(tx, signature.into()),
                            Some(authority.valid && !retired),
                            format!("{}; sponsor retired: {retired}", authority.why),
                        )
                    }
                    Extra::AuthList(eoa) => {
                        tx.tempo_authorization_list = vec![tempo_authorization(eoa)];
                        let Some(signature) = authority.approve(tx.signature_hash()) else {
                            continue;
                        };
                        (
                            envelope(tx, signature.into()),
                            Some(false),
                            format!("{}; authorization list", authority.why),
                        )
                    }
                    Extra::Eip7702 => {
                        let Actor::Eoa(i) = op.from else { continue };
                        let key = &EOA_KEYS[usize::from(i)];
                        let eip7702 = TxEip7702 {
                            chain_id: zone_chain(),
                            nonce: 0,
                            gas_limit: GAS_LIMIT,
                            max_fee_per_gas: 0,
                            max_priority_fee_per_gas: 0,
                            to: from,
                            value: U256::ZERO,
                            access_list: Default::default(),
                            authorization_list: vec![{
                                let auth = Authorization {
                                    chain_id: U256::from(zone_chain()),
                                    address: PROBE,
                                    nonce: 1,
                                };
                                let signature =
                                    key.sign_hash_sync(&auth.signature_hash()).expect("signs");
                                auth.into_signed(signature)
                            }],
                            input: Bytes::new(),
                        };
                        let signature = key.sign_hash_sync(&eip7702.signature_hash()).expect("signs");
                        let bytes: Bytes = TempoTxEnvelope::Eip7702(eip7702.into_signed(signature))
                            .encoded_2718()
                            .into();
                        (bytes, Some(false), "an EIP-7702 transaction".into())
                    }
                    Extra::Authorize(access)
                    | Extra::AuthorizeAdmin(access)
                    | Extra::AuthorizeUntil(access, _)
                    | Extra::AuthorizeWitness(access, _)
                    | Extra::AuthorizeScoped(access, _)
                    | Extra::AuthorizeLimit(access, ..) => {
                        if matches!((op.from, op.auth), (Actor::Account(_), Auth::Root)) {
                            continue;
                        }
                        let admin = matches!(op.extra, Extra::AuthorizeAdmin(_));
                        let key = access_key(access);
                        let key_id = key.address();
                        if key_id == from {
                            continue;
                        }
                        let mut authorization =
                            KeyAuthorization::unrestricted(zone_chain(), SignatureType::Secp256k1, key_id);
                        let expiry = match op.extra {
                            Extra::AuthorizeUntil(_, at) => Some(u64::from(at)),
                            _ => None,
                        };
                        if let Some(expiry) = expiry {
                            authorization = authorization.with_expiry(expiry);
                        }
                        // A burned TIP-1053 witness refuses the authorization.
                        let witness_burned = match op.extra {
                            Extra::AuthorizeWitness(_, w) => {
                                authorization = authorization.with_witness(witness_of(w));
                                burned.contains(&(from, w))
                            }
                            _ => false,
                        };
                        let scope = match op.extra {
                            Extra::AuthorizeScoped(_, scope) => Some(scope),
                            _ => None,
                        };
                        if let Some(scope) = scope {
                            // Scope checks change a batch's gas, which its oracle doesn't model.
                            if matches!(op.call, ZoneCall::Batch { .. }) {
                                continue;
                            }
                            authorization = authorization.with_allowed_calls(s.call_scopes(scope, from));
                            // Each scope row is a storage-creating SSTORE with TIP-1016 state gas,
                            // more than the usual limit holds.
                            tx.gas_limit = SCOPED_GAS_LIMIT;
                            scope_blocked = !tx.calls.iter().all(|made| s.scope_allows(scope, from, made));
                        }
                        let limit = match op.extra {
                            Extra::AuthorizeLimit(_, amount, period) => Some(Limit {
                                remaining: u64::from(amount),
                                max: u64::from(amount),
                                period: u64::from(period),
                                period_end: if period == 0 { 0 } else { now + u64::from(period) },
                            }),
                            _ => None,
                        };
                        if let Some(limit) = limit {
                            if matches!(op.call, ZoneCall::Batch { .. }) {
                                continue;
                            }
                            authorization = authorization.with_limits(vec![TokenLimit {
                                token: PATH_USD_ADDRESS,
                                limit: U256::from(limit.max),
                                period: limit.period,
                            }]);
                            tx.gas_limit = SCOPED_GAS_LIMIT;
                        }
                        // An expiry at or before the block's timestamp is refused (expiry 0 means
                        // none).
                        let stale = expiry.is_some_and(|e| e != 0 && e <= now);
                        if admin {
                            authorization = authorization.into_admin(from);
                        }
                        let Some(approval) = authority.approve(authorization.signature_hash()) else {
                            continue;
                        };
                        tx.key_authorization = Some(authorization.into_signed(approval));
                        signing_key = Some(key_id);
                        let signature = keychain(&tx, from, key);
                        let retired = committed(key_id);
                        let again = authorized.contains(&(from, key_id));
                        let gone = revoked.contains(&(from, key_id));
                        // T14 stopped admin key creation (TIP-1137), and zones start at T14.
                        // A revoked key ID can never be authorized again.
                        let included = if admin || gone || witness_burned {
                            Some(false)
                        } else if again {
                            None
                        } else {
                            Some(authority.valid && !retired && !stale)
                        };
                        if included == Some(true) {
                            authorized.insert((from, key_id));
                            key_types.insert((from, key_id), IAccountKeychain::SignatureType::Secp256k1);
                            if let Some(expiry) = expiry.filter(|&e| e != 0) {
                                expiries.insert((from, key_id), expiry);
                            }
                            if let Some(scope) = scope {
                                let entries = if scope == Scope::NoCalls { Vec::new() } else { vec![scope] };
                                scopes.insert((from, key_id), entries);
                            }
                            if let Some(limit) = limit {
                                limits.insert((from, key_id), limit);
                            }
                            if admin {
                                admins.insert((from, key_id));
                            }
                        }
                        (
                            envelope(tx, signature),
                            included,
                            format!(
                                "{}; authorizes {access:?}, admin: {admin}, key ID retired: {retired}, again: {again}, revoked: {gone}, expiry: {expiry:?} at {now}, scope: {scope:?}, scope blocks: {scope_blocked}, limit: {limit:?}",
                                authority.why
                            ),
                        )
                    }
                    Extra::UseKey(access) => {
                        // A fresh key stands for the i-th key authorized for the sender so far.
                        let mine: Vec<Address> = authorized
                            .iter()
                            .filter(|(account, key)| *account == from && signer_of(*key).is_some())
                            .map(|(_, key)| *key)
                            .collect();
                        let key = match access {
                            AccessKey::Fresh(i) if !mine.is_empty() => {
                                let id = mine[usize::from(i) % mine.len()];
                                FRESH
                                    .iter()
                                    .chain(EOA_KEYS.iter())
                                    .find(|key| key.address() == id)
                                    .expect("a known key")
                            }
                            _ => access_key(access),
                        };
                        let key_id = key.address();
                        if key_id == from {
                            continue;
                        }
                        let scope = scopes.get(&(from, key_id)).cloned();
                        if let Some(scope) = &scope {
                            if matches!(op.call, ZoneCall::Batch { .. }) {
                                continue;
                            }
                            scope_blocked = !tx.calls.iter().all(|made| s.scopes_allow(scope, from, made));
                        }
                        signing_key = Some(key_id);
                        let signature = keychain(&tx, from, key);
                        let retired = committed(key_id);
                        let known = authorized.contains(&(from, key_id));
                        let alive = live(&authorized, &expiries, from, key_id);
                        (
                            envelope(tx, signature),
                            Some(alive && !retired),
                            format!("access key {access:?}, authorized: {known}, live: {alive}, key ID retired: {retired}, scope: {scope:?}, scope blocks: {scope_blocked}"),
                        )
                    }
                    Extra::Delegate {
                        who,
                        pick,
                        approvals,
                        grant,
                    } => {
                        let delegate = s.actor(who);
                        if delegate.is_zero() || delegate == from {
                            continue;
                        }
                        if grant && matches!((op.from, op.auth), (Actor::Account(_), Auth::Root)) {
                            continue;
                        }
                        let quorum = ZoneOp {
                            from: who,
                            auth: Auth::Quorum(pick, approvals),
                            call: ZoneCall::SelfCall,
                            extra: Extra::None,
                        };
                        let Some(role) = self.authority(&quorum, delegate, &anchored, &last, &history)
                        else {
                            continue;
                        };
                        let again = authorized.contains(&(from, delegate));
                        let gone = revoked.contains(&(from, delegate));
                        if grant {
                            let authorization = KeyAuthorization::unrestricted(
                                zone_chain(),
                                SignatureType::ConfigurableAccount,
                                delegate,
                            );
                            let Some(approval) = authority.approve(authorization.signature_hash())
                            else {
                                continue;
                            };
                            tx.key_authorization = Some(authorization.into_signed(approval));
                        }
                        signing_key = Some(delegate);
                        // A key ID authorized earlier keeps its call scope, whatever signs for it.
                        if let Some(scope) = scopes.get(&(from, delegate)) {
                            if matches!(op.call, ZoneCall::Batch { .. }) {
                                continue;
                            }
                            scope_blocked = !tx.calls.iter().all(|made| s.scopes_allow(scope, from, made));
                        }
                        let digest = KeychainSignature::signing_hash(tx.signature_hash(), from);
                        let Some(inner) = role.approve(digest) else {
                            continue;
                        };
                        let signature = TempoSignature::Keychain(KeychainSignature::new(from, inner));
                        let delegate_committed = committed(delegate);
                        let included = if grant {
                            if gone {
                                Some(false)
                            } else if again {
                                None
                            } else {
                                // A derived account Tempo hasn't committed yet counts by its
                                // initial configuration, as a sender would.
                                Some(authority.valid && role.valid)
                            }
                        } else {
                            // An expired key ID is refused like an unauthorized one.
                            Some(live(&authorized, &expiries, from, delegate) && role.valid)
                        };
                        if grant && included == Some(true) {
                            authorized.insert((from, delegate));
                            key_types.insert((from, delegate), IAccountKeychain::SignatureType::ConfigurableAccount);
                        }
                        (
                            envelope(tx, signature.into()),
                            included,
                            format!(
                                "{}; delegate {who:?} grant: {grant}, role: {}, role valid: {}, authorized: {again}, revoked: {gone}, delegate committed: {delegate_committed}",
                                authority.why, role.why, role.valid
                            ),
                        )
                    }
                };
                // Accounts validation may have warmed besides the sender.
                let mut maybe_warm: Vec<Address> = authorized
                    .iter()
                    .filter(|(account, _)| *account == from)
                    .map(|(_, key)| *key)
                    .collect();
                match op.extra {
                    Extra::Sponsor(i) => maybe_warm.push(EOA_KEYS[usize::from(i)].address()),
                    Extra::Authorize(access)
                    | Extra::AuthorizeAdmin(access)
                    | Extra::AuthorizeUntil(access, _)
                    | Extra::AuthorizeWitness(access, _)
                    | Extra::AuthorizeScoped(access, _)
                    | Extra::AuthorizeLimit(access, ..)
                    | Extra::UseKey(access) => maybe_warm.push(access_key(access).address()),
                    Extra::Delegate { who, .. } => maybe_warm.push(s.actor(who)),
                    _ => {}
                }
                self.tx_key = signing_key.unwrap_or_default();
                if let ZoneCall::Revoke(_) = op.call.direct() {
                    let key = self.revoke;
                    let unauthorized = || {
                        OutcomeCheck::Reverts(IAccountKeychain::UnauthorizedCaller {}.abi_encode().into())
                    };
                    self.revoke_expect = Some(if matches!(op.call, ZoneCall::Forward(_)) {
                        // From T2 only the transaction's origin may manage its keys.
                        unauthorized()
                    } else if signing_key.is_some() {
                        // Only the root (or a quorum) may, as access keys are never admin from T14.
                        unauthorized()
                    } else if authorized.contains(&(from, key)) {
                        OutcomeCheck::Succeeds
                    } else {
                        // A revoked key reads as not found.
                        OutcomeCheck::Reverts(IAccountKeychain::KeyNotFound {}.abi_encode().into())
                    });
                }
                if let ZoneCall::BurnWitness(w) = *op.call.direct() {
                    let reverts = |error: Vec<u8>| OutcomeCheck::Reverts(error.into());
                    self.revoke_expect = Some(if matches!(op.call, ZoneCall::Forward(_)) || signing_key.is_some() {
                        // Only the origin's root key (or quorum) may burn its witnesses.
                        reverts(IAccountKeychain::UnauthorizedCaller {}.abi_encode())
                    } else if burned.contains(&(from, w)) {
                        reverts(IAccountKeychain::KeyAuthorizationWitnessAlreadyBurned {}.abi_encode())
                    } else {
                        OutcomeCheck::Succeeds
                    });
                }
                if let ZoneCall::UpdateLimit(..) | ZoneCall::SetScope(..) | ZoneCall::RemoveScope(..) = op.call.direct() {
                    let key = self.revoke;
                    let reverts = |error: Vec<u8>| OutcomeCheck::Reverts(error.into());
                    self.revoke_expect = Some(if matches!(op.call, ZoneCall::Forward(_)) || signing_key.is_some() {
                        // Only the origin's root key (or quorum) may manage its keys.
                        reverts(IAccountKeychain::UnauthorizedCaller {}.abi_encode())
                    } else if revoked.contains(&(from, key)) {
                        reverts(IAccountKeychain::KeyAlreadyRevoked {}.abi_encode())
                    } else if !authorized.contains(&(from, key)) {
                        reverts(IAccountKeychain::KeyNotFound {}.abi_encode())
                    } else if !live(&authorized, &expiries, from, key) {
                        reverts(IAccountKeychain::KeyExpired {}.abi_encode())
                    } else {
                        OutcomeCheck::Succeeds
                    });
                }
                let outcome = (included == Some(true))
                    .then(|| match &keychain_case {
                        Some(case) => case.expected.clone().map(|answer| match answer {
                            Some(answer) => OutcomeCheck::Returns(answer),
                            None => OutcomeCheck::Fails,
                        }),
                        None => match &op.call {
                            ZoneCall::Batch { calls, listed, keys } => self.batch_outcome(
                                op,
                                calls,
                                listed,
                                *keys,
                                signing_key,
                                from,
                                &maybe_warm,
                                s.fork_at(block as u64 + 1),
                            ),
                            _ => self.outcome(
                                &op.call,
                                &anchored,
                                from,
                                &maybe_warm,
                                verify.as_ref(),
                            ),
                        },
                    })
                    .flatten();
                // The keychain refuses an out-of-scope call before any call runs.
                let outcome = if scope_blocked && included == Some(true) {
                    Some(OutcomeCheck::Reverts(IAccountKeychain::CallNotAllowed {}.abi_encode().into()))
                } else {
                    outcome
                };
                // A limited key's pathUSD transfers spend its limit; an approval raises the
                // allowance to the maximum (spending all of it) or not at all.
                let outcome = match signing_key {
                    Some(key) if included == Some(true) && !scope_blocked => {
                        let pair = (from, key);
                        let direct = op.call.direct();
                        let forwarded = matches!(op.call, ZoneCall::Forward(_));
                        let spends = matches!(direct, ZoneCall::Transfer(_) | ZoneCall::Approve(_));
                        if lost_limits.contains(&pair) && spends {
                            None
                        } else if let (true, Some(limit)) = (spends, limits.get(&pair).copied()) {
                            match direct {
                                // The forwarder's call may or may not count as the origin's.
                                _ if forwarded => {
                                    limits.remove(&pair);
                                    lost_limits.insert(pair);
                                    None
                                }
                                ZoneCall::Approve(_) => None,
                                ZoneCall::Transfer(to) => {
                                    let mut limit = limit.at(now);
                                    // A transfer of one unit to an actor, all members of the
                                    // zone's one identity org, succeeds unless the limit refuses.
                                    let to_actor = matches!(to, Target::Actor(_))
                                        && !s.target(*to).is_zero();
                                    // Before T15 the zone's token admits no user transfer.
                                    let t15 = s.fork_at(block as u64 + 1) >= TempoHardfork::T15;
                                    if !t15 {
                                        Some(OutcomeCheck::Reverts(Bytes::from_static(&[0x82, 0xb4, 0x29, 0x00])))
                                    } else if limit.remaining == 0 {
                                        to_actor.then(|| {
                                            OutcomeCheck::Reverts(
                                                IAccountKeychain::SpendingLimitExceeded {}.abi_encode().into(),
                                            )
                                        })
                                    } else if to_actor {
                                        limit.remaining -= 1;
                                        limits.insert(pair, limit);
                                        Some(OutcomeCheck::Succeeds)
                                    } else {
                                        limits.remove(&pair);
                                        lost_limits.insert(pair);
                                        None
                                    }
                                }
                                _ => outcome,
                            }
                        } else {
                            outcome
                        }
                    }
                    _ => outcome,
                };
                // setAllowedCalls replaces the target's entry and scopes the key; removeAllowedCalls
                // drops the target's entry of a scoped key.
                if included == Some(true) && outcome == Some(OutcomeCheck::Succeeds) {
                    let pair = (from, self.revoke);
                    match op.call {
                        ZoneCall::SetScope(_, scope) => {
                            let target = Scenario::scope_target(scope, from);
                            let entries = scopes.entry(pair).or_default();
                            // The keychain's target set keeps a rescoped target where it was.
                            match entries.iter_mut().find(|entry| Scenario::scope_target(**entry, from) == target) {
                                Some(entry) => *entry = scope,
                                None => entries.push(scope),
                            }
                        }
                        ZoneCall::RemoveScope(_, own) => {
                            let target = if own { from } else { PATH_USD_ADDRESS };
                            if let Some(entries) = scopes.get_mut(&pair) {
                                entries.retain(|entry| Scenario::scope_target(*entry, from) != target);
                            }
                        }
                        _ => {}
                    }
                }
                if let ZoneCall::BurnWitness(w) = op.call
                    && included == Some(true)
                    && outcome == Some(OutcomeCheck::Succeeds)
                {
                    burned.insert((from, w));
                }
                // The new limit is both the cap and what remains; the period carries on.
                if let ZoneCall::UpdateLimit(_, amount) = op.call
                    && included == Some(true)
                    && outcome == Some(OutcomeCheck::Succeeds)
                {
                    let pair = (from, self.revoke);
                    if !lost_limits.contains(&pair) {
                        let amount = u64::from(amount);
                        let limit = limits.entry(pair).or_insert(Limit { remaining: 0, max: 0, period: 0, period_end: 0 });
                        limit.remaining = amount;
                        limit.max = amount;
                    }
                }
                if matches!(op.call, ZoneCall::Revoke(_))
                    && included == Some(true)
                    && outcome == Some(OutcomeCheck::Succeeds)
                {
                    authorized.remove(&(from, self.revoke));
                    admins.remove(&(from, self.revoke));
                    revoked.insert((from, self.revoke));
                    expiries.remove(&(from, self.revoke));
                    scopes.remove(&(from, self.revoke));
                    limits.remove(&(from, self.revoke));
                }
                if let ZoneCall::Permit { owner, .. } = *op.call.direct() {
                    let owner = EOA_KEYS[usize::from(owner)].address();
                    let nonce = self.permit_nonces.entry(owner).or_insert(Some(0));
                    *nonce = match (included, &outcome) {
                        (Some(false), _) | (Some(true), Some(OutcomeCheck::Fails)) => *nonce,
                        (Some(true), Some(OutcomeCheck::Returns(_))) => nonce.map(|n| n + 1),
                        _ => None,
                    };
                }
                expect.push(Expect {
                    block: block as u64,
                    index: txs.len() as u64,
                    from,
                    included,
                    why,
                    outcome,
                });
                txs.push(bytes);
                senders.push(from);
            }
            if s.recover {
                senders.clear();
            }
            let timestamp = block as u64 + 1;
            zone_blocks.push(TempoBlock {
                header: BlockHeaderInput::Context(BlockContextInput {
                    block_number: timestamp,
                    timestamp,
                    hardfork: s.fork_at(timestamp),
                    ..Default::default()
                }),
                txs,
                senders,
            });
        }
        let tempo = TempoBlockchainInput {
            chain_spec: ChainSpecInput {
                chain_id: L1_CHAIN_ID,
                hardforks: s.hardforks(),
            },
            pre_state: PreState::Genesis(tempo_pre_state()),
            blocks: tempo_blocks.try_into().expect("at least one Tempo block"),
        };
        let zone = TempoBlockchainInput {
            chain_spec: ChainSpecInput {
                chain_id: zone_chain(),
                hardforks: s.hardforks(),
            },
            pre_state: PreState::Genesis(zone_pre_state(&s.actors())),
            blocks: zone_blocks.try_into().expect("at least one zone block"),
        };
        Built {
            input: ZoneHarnessInput {
                l1: L1Input::Chain(tempo),
                input: TempoHarnessInput::Blockchain(zone),
            },
            expect,
            committed: snapshots,
        }
    }

    fn zone_call(
        &self,
        op: &ZoneOp,
        from: Address,
        anchored: &Committed,
        verify: Option<&VerifyCase>,
    ) -> Call {
        let s = self.s;
        match &op.call {
            ZoneCall::Transfer(to) => call(
                PATH_USD_ADDRESS,
                ITIP20::transferCall {
                    to: s.target(*to),
                    amount: U256::from(1),
                }
                .abi_encode(),
            ),
            ZoneCall::Approve(to) => approve(s.target(*to)),
            ZoneCall::GetCommitment(of) => call(
                CONFIGURABLE_ACCOUNT_ADDRESS,
                IConfigurableAccount::getConfigCommitmentCall {
                    account: s.target(*of),
                }
                .abi_encode(),
            ),
            ZoneCall::Marker(to) => call(
                s.target(*to),
                IConfigurableAccountShim::onERC721ReceivedCall {
                    operator: Address::ZERO,
                    from: Address::ZERO,
                    tokenId: U256::ZERO,
                    data: Bytes::new(),
                }
                .abi_encode(),
            ),
            ZoneCall::Update(next) => {
                let current = anchored.get(&from).cloned().unwrap_or_else(|| match op.from {
                    Actor::Account(i) => s.initial_config(i),
                    Actor::Eoa(_) => next.config(upgrade_salt(from), 1),
                });
                let replacement = next.config(current.salt, current.version + 1);
                call(
                    CONFIGURABLE_ACCOUNT_ADDRESS,
                    IConfigurableAccount::updateConfigCall {
                        current: abi(&current),
                        threshold: replacement.threshold,
                        owners: abi_owners(&replacement.owners),
                    }
                    .abi_encode(),
                )
            }
            ZoneCall::Upgrade(owners) => call(
                CONFIGURABLE_ACCOUNT_ADDRESS,
                IConfigurableAccount::upgradeAccountCall {
                    threshold: owners.threshold,
                    owners: abi_owners(&owners.sorted()),
                }
                .abi_encode(),
            ),
            ZoneCall::SelfCall => call(from, Vec::new()),
            ZoneCall::Probe(target) => call(PROBE, word(s.target(*target).into_word()).to_vec()),
            ZoneCall::CodeCopy(target) => {
                call(CODE_COPIER, word(s.target(*target).into_word()).to_vec())
            }
            ZoneCall::GasProbe(target) => {
                call(GAS_METER, word(s.target(*target).into_word()).to_vec())
            }
            ZoneCall::Keychain { .. } => unreachable!("keychain calls are built in place"),
            ZoneCall::Revoke(_) => call(
                ACCOUNT_KEYCHAIN_ADDRESS,
                IAccountKeychain::revokeKeyCall { keyId: self.revoke }.abi_encode(),
            ),
            ZoneCall::SetScope(_, scope) => call(
                ACCOUNT_KEYCHAIN_ADDRESS,
                IAccountKeychain::setAllowedCallsCall {
                    keyId: self.revoke,
                    scopes: s
                        .call_scopes(*scope, from)
                        .into_iter()
                        .map(|scope| IAccountKeychain::CallScope {
                            target: scope.target,
                            selectorRules: scope
                                .selector_rules
                                .into_iter()
                                .map(|rule| IAccountKeychain::SelectorRule {
                                    selector: rule.selector.into(),
                                    recipients: rule.recipients,
                                })
                                .collect(),
                        })
                        .collect(),
                }
                .abi_encode(),
            ),
            ZoneCall::RemoveScope(_, own) => call(
                ACCOUNT_KEYCHAIN_ADDRESS,
                IAccountKeychain::removeAllowedCallsCall {
                    keyId: self.revoke,
                    target: if *own { from } else { PATH_USD_ADDRESS },
                }
                .abi_encode(),
            ),
            ZoneCall::UpdateLimit(_, amount) => call(
                ACCOUNT_KEYCHAIN_ADDRESS,
                IAccountKeychain::updateSpendingLimitCall {
                    keyId: self.revoke,
                    token: PATH_USD_ADDRESS,
                    newLimit: U256::from(*amount),
                }
                .abi_encode(),
            ),
            ZoneCall::BurnWitness(w) => call(
                ACCOUNT_KEYCHAIN_ADDRESS,
                IAccountKeychain::burnKeyAuthorizationWitnessCall { witness: witness_of(*w) }.abi_encode(),
            ),
            ZoneCall::TxKey => call(
                ACCOUNT_KEYCHAIN_ADDRESS,
                IAccountKeychain::getTransactionKeyCall {}.abi_encode(),
            ),
            // The batch's calls replace this one.
            ZoneCall::Batch { .. } => call(from, Vec::new()),
            ZoneCall::Forward(inner) => {
                let inner = ZoneOp {
                    call: (**inner).clone(),
                    ..op.clone()
                };
                let made = self.zone_call(&inner, from, anchored, verify);
                let TxKind::Call(to) = made.to else {
                    unreachable!("zone calls call")
                };
                call(FORWARDER, [to.into_word().as_slice(), &made.input].concat())
            }
            ZoneCall::Verify { erc1271, .. } => {
                let v = verify.expect("a verify case");
                if *erc1271 {
                    call(
                        v.account,
                        IConfigurableAccountShim::isValidSignatureCall {
                            hash: VERIFY_HASH,
                            signature: v.signature.clone(),
                        }
                        .abi_encode(),
                    )
                } else {
                    call(
                        SIGNATURE_VERIFIER_ADDRESS,
                        ISignatureVerifier::verifyConfigurableAccountCall {
                            account: v.account,
                            hash: VERIFY_HASH,
                            signature: v.signature.clone(),
                        }
                        .abi_encode(),
                    )
                }
            }
            ZoneCall::Permit { owner, spender } => {
                let key = &EOA_KEYS[usize::from(*owner)];
                let nonce = self
                    .permit_nonces
                    .get(&key.address())
                    .copied()
                    .unwrap_or(Some(0))
                    .unwrap_or(u64::MAX);
                permit(key, s.target(*spender), nonce)
            }
        }
    }
}

/// A Keychain call's encoding and the answer the model expects, if it knows.
struct KeychainCase {
    call: Call,
    /// None when the model doesn't know; Some(None) when the call must fail.
    expected: Option<Option<Bytes>>,
}

/// The key standing for an access key: a fresh key stands for the i-th key the account authorized,
/// when it has any.
fn resolve_key(
    authorized: &BTreeSet<(Address, Address)>,
    account: Address,
    access: AccessKey,
) -> &'static PrivateKeySigner {
    let mine: Vec<Address> = authorized
        .iter()
        .filter(|(a, key)| *a == account && signer_of(*key).is_some())
        .map(|(_, key)| *key)
        .collect();
    match access {
        AccessKey::Fresh(i) if !mine.is_empty() => {
            let id = mine[usize::from(i) % mine.len()];
            FRESH
                .iter()
                .chain(EOA_KEYS.iter())
                .find(|key| key.address() == id)
                .expect("a known key")
        }
        _ => access_key(access),
    }
}

/// The private key of a key ID, unless it is a delegate account.
fn signer_of(id: Address) -> Option<&'static PrivateKeySigner> {
    FRESH.iter().chain(EOA_KEYS.iter()).find(|key| key.address() == id)
}

/// The hash Verify calls sign.
const VERIFY_HASH: B256 = B256::repeat_byte(0x5a);

/// A Verify call's signature and what the model makes of it.
struct VerifyCase {
    account: Address,
    signature: Bytes,
    matches: bool,
    approvals: Approvals,
}

/// Who signs for a zone transaction's sender, and whether the model expects the zone to accept it.
struct Authority {
    signer: Signer,
    valid: bool,
    why: String,
}

enum Signer {
    Key(&'static PrivateKeySigner),
    Quorum {
        account: Address,
        config: ConfigurableAccountConfig,
        approvers: Vec<Address>,
    },
}

impl Authority {
    /// The authority's approval of the digest; None for a witness of invalid shape.
    fn approve(&self, digest: B256) -> Option<AccountSignature> {
        Some(match &self.signer {
            Signer::Key(key) => {
                PrimitiveSignature::Secp256k1(key.sign_hash_sync(&digest).expect("signs")).into()
            }
            Signer::Quorum {
                account,
                config,
                approvers,
            } => {
                let digest = configurable_account_digest(digest, *account, config.version);
                let signatures = approvers
                    .iter()
                    .map(|&owner| {
                        PrimitiveSignature::Secp256k1(
                            owner_key(owner).sign_hash_sync(&digest).expect("signs"),
                        )
                    })
                    .collect();
                ConfigurableAccountSignature::try_new(*account, config.clone(), signatures)
                    .ok()?
                    .into()
            }
        })
    }
}

fn envelope(tx: TempoTransaction, signature: TempoSignature) -> Bytes {
    let envelope: TempoTxEnvelope = tx.into_signed(signature).into();
    envelope.encoded_2718().into()
}

fn access_key(access: AccessKey) -> &'static PrivateKeySigner {
    match access {
        AccessKey::Fresh(i) => &FRESH[usize::from(i)],
        AccessKey::Eoa(i) => &EOA_KEYS[usize::from(i)],
    }
}

/// The transaction signed by the access key for the account.
fn keychain(tx: &TempoTransaction, account: Address, key: &PrivateKeySigner) -> TempoSignature {
    let digest = KeychainSignature::signing_hash(tx.signature_hash(), account);
    let approval = PrimitiveSignature::Secp256k1(key.sign_hash_sync(&digest).expect("signs"));
    TempoSignature::Keychain(KeychainSignature::new(account, approval))
}

fn tempo_authorization(eoa: u8) -> TempoSignedAuthorization {
    let key = &EOA_KEYS[usize::from(eoa)];
    let auth = Authorization {
        chain_id: U256::from(zone_chain()),
        address: PROBE,
        nonce: 0,
    };
    let signature = key.sign_hash_sync(&auth.signature_hash()).expect("signs");
    TempoSignedAuthorization::new_unchecked(auth, TempoSignature::from(signature))
}

/// A permit of the owner's pathUSD to the spender, signed by the owner's root key.
fn permit(owner: &PrivateKeySigner, spender: Address, nonce: u64) -> Call {
    let value = U256::from(5);
    let deadline = U256::MAX;
    let domain = keccak256(
        (
            keccak256(
                "EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)",
            ),
            keccak256("pathUSD"),
            keccak256("1"),
            U256::from(zone_chain()),
            PATH_USD_ADDRESS,
        )
            .abi_encode(),
    );
    let typehash = keccak256(
        "Permit(address owner,address spender,uint256 value,uint256 nonce,uint256 deadline)",
    );
    let structure = keccak256(
        (typehash, owner.address(), spender, value, U256::from(nonce), deadline).abi_encode(),
    );
    let digest = keccak256([&[0x19, 0x01][..], domain.as_slice(), structure.as_slice()].concat());
    let signature = owner.sign_hash_sync(&digest).expect("signs");
    call(
        PATH_USD_ADDRESS,
        ITIP20::permitCall {
            owner: owner.address(),
            spender,
            value,
            deadline,
            v: 27 + u8::from(signature.v()),
            r: signature.r().into(),
            s: signature.s().into(),
        }
        .abi_encode(),
    )
}

fn word(value: B256) -> Bytes {
    Bytes::copy_from_slice(value.as_slice())
}

fn probe_answer(size: u64, hash: B256) -> Bytes {
    [B256::from(U256::from(size)).as_slice(), hash.as_slice()].concat().into()
}

impl Builder<'_> {
    fn authority(
        &self,
        op: &ZoneOp,
        from: Address,
        anchored: &Committed,
        last: &Committed,
        history: &History,
    ) -> Option<Authority> {
        let s = self.s;
        Some(match op.auth {
            Auth::Root => {
                let key = match op.from {
                    Actor::Eoa(i) => &EOA_KEYS[usize::from(i)],
                    // A derived account has no root key. With declared senders the harness takes
                    // the sender as given, so an owner's key stands in for one; recovering
                    // senders, it would recover to the owner instead.
                    Actor::Account(_) if s.recover => return None,
                    Actor::Account(_) => &OWNERS[0],
                };
                let commitment = anchored.contains_key(&from);
                Authority {
                    signer: Signer::Key(key),
                    valid: !commitment,
                    why: format!("root key, commitment at anchor: {commitment}"),
                }
            }
            Auth::Quorum(pick, approvals) => {
                let config = pick_config(s, op.from, from, pick, anchored, last, history)?;
                let minimal = minimal(&config)?;
                // Recovery checks a quorum's shape, so a sender the harness recovers needs a
                // minimal one; the harness rejects the input otherwise.
                if s.recover && approvals != Approvals::Minimal {
                    return None;
                }
                let (approvers, sufficient) = match approvals {
                    Approvals::Minimal => (minimal, true),
                    Approvals::Short if minimal.len() > 1 => {
                        let mut short = minimal;
                        short.pop();
                        (short, false)
                    }
                    Approvals::Short => return None,
                    Approvals::Excess => {
                        let extra = config
                            .owners
                            .iter()
                            .map(|o| o.owner)
                            .find(|o| !minimal.contains(o))?;
                        let mut more = minimal;
                        more.push(extra);
                        more.sort();
                        (more, false)
                    }
                };
                let matches = match anchored.get(&from) {
                    Some(committed) => committed == &config,
                    None => config.version == 0 && config.derive_account().ok() == Some(from),
                };
                let why = format!(
                    "quorum {pick:?}/{approvals:?} v{} (anchored {:?}), matches Tempo: {matches}",
                    config.version,
                    anchored.get(&from).map(|c| c.version)
                );
                Authority {
                    signer: Signer::Quorum {
                        account: from,
                        config,
                        approvers,
                    },
                    valid: matches && sufficient,
                    why,
                }
            }
        })
    }

    /// A batch from an EOA's root key, alone or sponsored, must succeed using exactly the
    /// intrinsic gas TIP-1154 prices: a base, the fee payer's access, the zone's cost of each
    /// access-list address, L1_COMMITMENT_READ_GAS for a first call target that could be an
    /// account other than the sender, and for each later call a warm access if its target is warm
    /// (the sender, the first target, the fee payer, a listed address or an earlier target) or a
    /// zone cold access otherwise. Other batches must succeed.
    fn batch_outcome(
        &self,
        op: &ZoneOp,
        callees: &[Callee],
        listed: &[Callee],
        keys: u8,
        signing_key: Option<Address>,
        from: Address,
        maybe_warm: &[Address],
        fork: TempoHardfork,
    ) -> Option<OutcomeCheck> {
        let s = self.s;
        // Zone code runs on an empty call: the precompile's and ZoneIdentity's answers aren't
        // modeled.
        if callees
            .iter()
            .chain(listed)
            .any(|c| matches!(c, Callee::Target(Target::Precompile | Target::Identity)))
        {
            return None;
        }
        let base = match (op.from, op.auth, op.extra) {
            (Actor::Eoa(_), Auth::Root, Extra::None) => BATCH_BASE,
            (Actor::Eoa(_), Auth::Root, Extra::Sponsor(_)) => BATCH_BASE_SPONSORED,
            (Actor::Eoa(_), Auth::Root, Extra::UseKey(_)) => BATCH_BASE_KEYCHAIN,
            (Actor::Eoa(_), Auth::Root, Extra::Authorize(_)) => BATCH_BASE_AUTHORIZE,
            _ => return Some(OutcomeCheck::Succeeds),
        };
        let sponsor = match op.extra {
            Extra::Sponsor(i) => Some(EOA_KEYS[usize::from(i)].address()),
            _ => None,
        };
        let targets: Vec<Address> = callees.iter().map(|c| s.callee(*c)).collect();
        let first = targets[0];
        // The first call target and the access list are warm before validation loads the fee
        // payer and the access key.
        let listed_addresses: Vec<Address> = listed.iter().map(|c| s.callee(*c)).collect();
        let prewarm = |a: Address| a == first || listed_addresses.contains(&a);
        let fee_payer = match sponsor {
            Some(sponsor) if prewarm(sponsor) => WARM_ACCESS,
            Some(_) => ZONE_COLD_ACCESS,
            None => 0,
        };
        let key = match signing_key {
            Some(key) if prewarm(key) => WARM_ACCESS,
            Some(_) => ZONE_COLD_ACCESS,
            None => 0,
        };
        let mut totals = vec![
            base + fee_payer + key
                + signing_key.map_or(0, |_| KEYCHAIN_PER_CALL * (targets.len() as u64 - 1))
                + ZONE_ACCESS_LIST_ADDRESS * listed.len() as u64
                // Storage keys keep Tempo's EIP-2930 price: zones add the Tempo read only to addresses.
                + ACCESS_LIST_STORAGE_KEY * listed.len() as u64 * u64::from(keys) + if first != from && tempo_chainspec::is_valid_native_account(first, fork) {
                L1_READ
            } else {
                0
            },
        ];
        let mut seen = vec![from, first];
        seen.extend(sponsor);
        seen.extend(signing_key);
        seen.extend(listed.iter().map(|c| s.callee(*c)));
        for &to in &targets[1..] {
            let options: &[u64] = if seen.contains(&to) {
                &[WARM_ACCESS]
            } else if to.is_zero() || maybe_warm.contains(&to) {
                &[WARM_ACCESS, ZONE_COLD_ACCESS]
            } else {
                &[ZONE_COLD_ACCESS]
            };
            totals = totals
                .iter()
                .flat_map(|t| options.iter().map(move |o| t + o))
                .collect();
            totals.sort_unstable();
            totals.dedup();
            seen.push(to);
        }
        Some(OutcomeCheck::GasUsed(totals))
    }

    /// What an included transaction making the call must show in its receipt.
    fn outcome(
        &self,
        zone_call: &ZoneCall,
        anchored: &Committed,
        from: Address,
        maybe_warm: &[Address],
        verify: Option<&VerifyCase>,
    ) -> Option<OutcomeCheck> {
        let s = self.s;
        let commitment = |target: Target| match target {
            Target::Actor(actor) => anchored
                .get(&s.actor(actor))
                .map(|config| config.commitment().expect("a committed configuration")),
            _ => None,
        };
        Some(match zone_call {
            // A nested call answers as the transaction's own call would.
            ZoneCall::Forward(inner) => {
                return self.outcome(inner, anchored, from, maybe_warm, verify);
            }
            ZoneCall::GetCommitment(target) => {
                OutcomeCheck::Returns(word(commitment(*target).unwrap_or_default()))
            }
            ZoneCall::Revoke(_)
            | ZoneCall::UpdateLimit(..)
            | ZoneCall::SetScope(..)
            | ZoneCall::RemoveScope(..)
            | ZoneCall::BurnWitness(_) => {
                return self.revoke_expect.clone();
            }
            ZoneCall::TxKey => OutcomeCheck::Returns(word(self.tx_key.into_word())),
            ZoneCall::Marker(target @ Target::Actor(_)) => match commitment(*target) {
                Some(_) => OutcomeCheck::Returns(word(B256::right_padding_from(
                    &IConfigurableAccountShim::onERC721ReceivedCall::SELECTOR,
                ))),
                None => OutcomeCheck::Returns(Bytes::new()),
            },
            // TIP-1154: both revert with UnsupportedOnZone() on zones.
            ZoneCall::Update(_) | ZoneCall::Upgrade(_) => OutcomeCheck::Reverts(Bytes::copy_from_slice(
                &keccak256("UnsupportedOnZone()")[..4],
            )),
            ZoneCall::Probe(target @ Target::Actor(_)) => match commitment(*target) {
                Some(_) => OutcomeCheck::Returns(probe_answer(1, keccak256([0xef]))),
                None => OutcomeCheck::ReturnsOneOf(vec![
                    probe_answer(0, B256::ZERO),
                    probe_answer(0, keccak256([])),
                ]),
            },
            ZoneCall::Probe(Target::Nobody) => OutcomeCheck::Returns(probe_answer(0, B256::ZERO)),
            ZoneCall::CodeCopy(target @ (Target::Actor(_) | Target::Nobody)) => {
                OutcomeCheck::Returns(word(match commitment(*target) {
                    Some(_) => B256::right_padding_from(&[0xef]),
                    None => B256::ZERO,
                }))
            }
            ZoneCall::Verify { erc1271, .. } => {
                let v = verify.expect("a verify case");
                let selector = IConfigurableAccountShim::isValidSignatureCall::SELECTOR;
                let answer = |valid: bool| -> Bytes {
                    if *erc1271 {
                        word(B256::right_padding_from(if valid { &selector } else { &[0xff; 4] }))
                    } else {
                        word(B256::with_last_byte(u8::from(valid)))
                    }
                };
                if *erc1271 && !anchored.contains_key(&v.account) {
                    // No marker: a call to an account without code.
                    OutcomeCheck::Returns(Bytes::new())
                } else if !v.matches {
                    OutcomeCheck::Returns(answer(false))
                } else {
                    match v.approvals {
                        Approvals::Minimal => OutcomeCheck::Returns(answer(true)),
                        Approvals::Short => OutcomeCheck::Fails,
                        Approvals::Excess => return None,
                    }
                }
            }
            ZoneCall::GasProbe(target) => {
                let target = s.target(*target);
                let cost = |gas: u64| word(B256::from(U256::from(gas + 7)));
                if target == from {
                    OutcomeCheck::Returns(cost(WARM_ACCESS))
                } else if target.is_zero() {
                    // An underivable account stands at zero, the coinbase of the zone's blocks,
                    // which stays warm (EIP-3651).
                    OutcomeCheck::Returns(cost(WARM_ACCESS))
                } else if maybe_warm.contains(&target) {
                    OutcomeCheck::ReturnsOneOf(vec![cost(WARM_ACCESS), cost(ZONE_COLD_ACCESS)])
                } else {
                    OutcomeCheck::Returns(cost(ZONE_COLD_ACCESS))
                }
            }
            ZoneCall::Permit { owner, .. } => {
                let owner = EOA_KEYS[usize::from(*owner)].address();
                if self.permit_nonces.get(&owner).copied().flatten().is_none()
                    && self.permit_nonces.contains_key(&owner)
                {
                    return None;
                }
                if anchored.contains_key(&owner) {
                    OutcomeCheck::Fails
                } else {
                    OutcomeCheck::Returns(Bytes::new())
                }
            }
            _ => return None,
        })
    }
}

fn pick_config(
    s: &Scenario,
    actor: Actor,
    account: Address,
    pick: Pick,
    anchored: &Committed,
    last: &Committed,
    history: &History,
) -> Option<ConfigurableAccountConfig> {
    let configs = history.get(&account).cloned().unwrap_or_default();
    let at = anchored.get(&account).cloned().or_else(|| match actor {
        Actor::Account(i) => Some(s.initial_config(i)),
        Actor::Eoa(_) => None,
    });
    let position = at
        .as_ref()
        .and_then(|at| configs.iter().position(|c| c == at));
    match pick {
        Pick::Anchored => at.or_else(|| configs.first().cloned()),
        Pick::Initial => configs.first().cloned(),
        Pick::Previous => position
            .and_then(|p| p.checked_sub(1))
            .and_then(|p| configs.get(p).cloned()),
        Pick::Next => match position {
            Some(p) => configs.get(p + 1).cloned(),
            None => configs.first().cloned(),
        },
        Pick::Latest => last.get(&account).cloned().or(at),
    }
}

fn genesis_account(address: Address) -> AccountInput {
    let Some(account) = GENESIS.alloc.get(&address) else {
        return AccountInput::default();
    };
    AccountInput {
        balance: account.balance,
        nonce: account.nonce.unwrap_or_default(),
        code: account.code.clone().unwrap_or_default(),
        storage: account
            .storage
            .iter()
            .flatten()
            .map(|(slot, value)| ((*slot).into(), (*value).into()))
            .collect(),
    }
}

/// The Tempo state a zone reads at each of the scenario's Tempo blocks, as a zone corpus records
/// it: the genesis storage with the portal's, and each block's commitments by the model.
pub fn recorded_l1(built: &Built) -> L1RecordedInput {
    let mut storage: BTreeMap<Address, BTreeMap<U256, U256>> = BTreeMap::new();
    for (address, account) in GENESIS.alloc.iter() {
        let slots: BTreeMap<U256, U256> = account
            .storage
            .iter()
            .flatten()
            .map(|(slot, value)| ((*slot).into(), (*value).into()))
            .collect();
        if !slots.is_empty() {
            storage.insert(*address, slots);
        }
    }
    for (address, account) in tempo_pre_state().accounts {
        storage.entry(address).or_default().extend(account.storage);
    }
    let block = |committed: Option<&Committed>| L1StateInput {
        storage: storage.clone(),
        commitments: committed
            .into_iter()
            .flatten()
            .map(|(address, config)| (*address, config.commitment().expect("a valid configuration")))
            .collect(),
    };
    let mut blocks = BTreeMap::from([(0, block(None))]);
    for (i, committed) in built.committed.iter().enumerate() {
        blocks.insert(i as u64 + 1, block(Some(committed)));
    }
    L1RecordedInput { blocks, ..Default::default() }
}

/// Tempo's genesis with the zone's portal enforcing ZoneIdentity and pathUSD enabled.
fn tempo_pre_state() -> StateInput {
    let mut storage = HashMapStorageProvider::new_with_spec(1, TempoHardfork::T15);
    StorageCtx::enter(&mut storage, || {
        let mut portal = ZonePortalStorage::new(portal_address(ZONE_ID));
        portal.identity_enforced.write(true)?;
        portal.token_configs[PATH_USD_ADDRESS].write(PortalTokenConfig {
            enabled: true,
            deposits_active: true,
        })
    })
    .expect("the portal writes");
    let mut accounts: BTreeMap<Address, AccountInput> = BTreeMap::new();
    for (account, slot, value) in storage.into_storage() {
        accounts.entry(account).or_default().storage.insert(slot, value);
    }
    StateInput { accounts }
}

/// The zone genesis with every actor holding pathUSD and in one ZoneIdentity org open to itself.
fn zone_pre_state(actors: &[Address]) -> StateInput {
    let mut path_usd = genesis_account(PATH_USD_ADDRESS);
    for actor in actors {
        path_usd
            .storage
            .insert(actor.mapping_slot(BALANCES), U256::from(FUNDS));
        *path_usd.storage.entry(TOTAL_SUPPLY).or_default() += U256::from(FUNDS);
    }
    let registrar = address!("00000000000000000000000000000000000000c3");
    let tokens = [PATH_USD_ADDRESS];
    let mut storage = HashMapStorageProvider::new_with_spec(1, TempoHardfork::T15);
    StorageCtx::enter(&mut storage, || {
        let mut identity = ZoneIdentity::new();
        let org = identity.create_org(registrar, registrar, registrar)?;
        identity.add_members(registrar, org, actors)?;
        identity.set_edge(registrar, org, org, &tokens, true)?;
        identity.set_l1_policy(
            registrar,
            org,
            &tokens,
            L1Policy {
                open_deposit: true,
                open_withdrawal: true,
            },
        )
    })
    .expect("the identity writes");
    let mut identity = genesis_account(ZONE_IDENTITY_ADDRESS);
    // Zones only give ZoneIdentity its marker code at the T15 boundary; seeding its storage
    // earlier needs a nonce, or an empty call before T15 clears the account (EIP-161).
    identity.nonce = identity.nonce.max(1);
    for (address, slot, value) in storage.into_storage() {
        assert_eq!(address, ZONE_IDENTITY_ADDRESS);
        identity.storage.insert(slot, value);
    }
    let mut accounts = BTreeMap::from([
        (PATH_USD_ADDRESS, path_usd),
        (ZONE_IDENTITY_ADDRESS, identity),
    ]);
    accounts.insert(
        PROBE,
        AccountInput {
            code: Bytes::from_static(&PROBE_CODE),
            ..Default::default()
        },
    );
    accounts.insert(
        CODE_COPIER,
        AccountInput {
            code: Bytes::from_static(&CODE_COPIER_CODE),
            ..Default::default()
        },
    );
    accounts.insert(
        FORWARDER,
        AccountInput {
            code: Bytes::from_static(&FORWARDER_CODE),
            ..Default::default()
        },
    );
    accounts.insert(
        GAS_METER,
        AccountInput {
            code: Bytes::from_static(&GAS_METER_CODE),
            ..Default::default()
        },
    );
    // Every actor is named, so the account checks watch it.
    for actor in actors {
        accounts.entry(*actor).or_default();
    }
    StateInput { accounts }
}


/// Genesis accounts holding storage while EIP-161 counts them empty (no code, nonce or balance).
pub fn empty_genesis_accounts_with_storage() -> Vec<Address> {
    GENESIS
        .alloc
        .iter()
        .filter(|(_, a)| {
            a.storage.as_ref().is_some_and(|s| !s.is_empty())
                && a.code.as_ref().is_none_or(|c| c.is_empty())
                && a.nonce.unwrap_or_default() == 0
                && a.balance.is_zero()
        })
        .map(|(address, _)| *address)
        .collect()
}
