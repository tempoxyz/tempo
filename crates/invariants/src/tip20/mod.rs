//! TIP-20, TIP-20 factory and TIP-1026 invariants over each token's storage writes, logs and
//! committed calls.

use std::collections::BTreeSet;

use alloy_primitives::{Address, Log, LogData, U256, keccak256};
use alloy_sol_types::SolEvent;
use tempo_contracts::precompiles::{
    ITIP20::{Burn, BurnAt, BurnBlocked, Mint},
    ITIP403Registry::PolicyType,
};
use tempo_precompiles::{
    storage::{ContractStorage, bytes_like::BytesLikeHandler},
    tip20::{PROTECTED, TIP20Token, USD_CURRENCY},
    tip403_registry::{
        ALLOW_ALL_POLICY_ID, ALWAYS_AUTHORIZED, REJECT_ALL_POLICY_ID, TIP403Registry,
    },
};
use tempo_primitives::{TempoAddressExt, is_tip20_prefix};

use crate::{
    TempoHardfork,
    model::{Reader, Scope},
    storage::Changed,
};

pub use tempo_contracts::precompiles::ITIP20::{self, Transfer};

pub mod calls;
mod checks;
pub mod factory;
pub mod rewards;
pub mod roles;

pub use checks::{
    CHECKS, DIFF_CHECKS, LOGO_CHECKS, LOGO_URI, LOGO_URI_PRE_T5, OPTED_IN_FROZEN, OPTED_IN_SUPPLY,
    PERMIT_NONCE_MONOTONIC, QUOTE_CHECKS, QUOTE_GRAPH, SUPPLY_BALANCES, SUPPLY_CAP,
    TRANSFER_EVENTS,
};
pub use roles::{ROLE_AUTHZ, Roles};

/// Maximum quote-token hops walked before reporting a cycle.
const MAX_QUOTE_DEPTH: usize = 64;
/// Safety cap on decoded metadata string slots (well above any EVM block's SSTORE capacity).
const MAX_METADATA_BYTES: usize = 4 << 20;

/// Checks each token's storage invariants and, when a step ran, its traced calls, roles, rewards
/// and factory deployments.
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
            let opted_in_supply = reader.read(&handler.opted_in_supply);
            let ledger = Ledger {
                token,
                supply,
                supply_cap,
                opted_in_supply,
            };
            reader.run(CHECKS, &ledger);
        }
        let check_quote = scope
            .diff
            .is_none_or(|diff| handler.quote_token.changed(diff).is_some());
        if check_quote && let Some(chain) = read_quote_chain(reader, token) {
            reader.run(QUOTE_CHECKS, &chain);
        }
        let check_logo = scope.diff.is_none_or(|diff| handler.logo_uri.changed(diff));
        if check_logo && let Some(logo) = read_logo_uri(reader, &handler) {
            reader.run(LOGO_CHECKS, &logo);
        }
    }
    if let Some(diff) = scope.diff {
        let mut touched: Vec<Address> = scope
            .tokens
            .iter()
            .copied()
            .chain(diff.contracts().filter(|&c| is_tip20_prefix(c)))
            .chain(
                diff.logs
                    .iter()
                    .map(|log| log.address)
                    .filter(|&c| is_tip20_prefix(c)),
            )
            .collect();
        touched.sort_unstable();
        touched.dedup();
        for token in touched {
            roles::check(reader, token, diff);
            calls::check(reader, token, diff, scope);
            rewards::check(reader, token, diff, scope);
        }
        factory::check(reader, diff);
    }
}

/// A token's supply, supply cap and opted-in supply, as stored.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ledger {
    pub token: Address,
    pub supply: U256,
    pub supply_cap: U256,
    /// Opted-in reward supply, `None` when the state lacks it.
    pub opted_in_supply: Option<u128>,
}

/// A token's quote-token graph walk and USD quote currency check.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QuoteChain {
    /// The token whose quote chain was walked.
    pub token: Address,
    /// Whether walking quote tokens hit a cycle or exceeded `MAX_QUOTE_DEPTH`.
    pub cycle: bool,
    /// For a USD token with a nonzero quote token, its quote token's currency when readable.
    pub usd_quote_currency: Option<String>,
}

/// A token's stored logo URI length and TIP-1026 validity.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LogoUri {
    /// The token whose logo URI was read.
    pub token: Address,
    /// Byte length encoded in storage.
    pub len: usize,
    /// Whether the stored URI passes TIP-1026 length and scheme validation.
    pub valid: bool,
}

/// Authorization role checked against a TIP-403 transfer policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PolicyRole {
    Sender,
    Recipient,
    MintRecipient,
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

/// Byte length encoded in `field`'s base slot, `None` when unreadable or malformed.
pub(crate) fn read_bytes_len<R: Reader>(
    reader: &mut R,
    field: &BytesLikeHandler<String>,
) -> Option<usize> {
    let base = reader.sload(field.address(), field.base_slot())?;
    if (base.byte(0) & 1) == 0 {
        let len = usize::from(base.byte(0) >> 1);
        (len <= 31).then_some(len)
    } else {
        usize::try_from((base - U256::ONE) >> 1).ok()
    }
}

/// Result of decoding a Solidity-encoded `String` from storage.
pub(crate) enum ReadString {
    /// A required storage slot was absent from the reader.
    Missing,
    /// Decoded UTF-8 string.
    Ok(String),
    /// Malformed Solidity length encoding, oversized length, or invalid UTF-8.
    Invalid(&'static str),
}

impl ReadString {
    pub(crate) fn ok(self) -> Option<String> {
        match self {
            Self::Ok(value) => Some(value),
            Self::Missing | Self::Invalid(_) => None,
        }
    }
}

/// Decodes a Solidity-encoded `String` from storage up to `max_len` bytes.
pub(crate) fn read_string<R: Reader>(
    reader: &mut R,
    field: &BytesLikeHandler<String>,
    max_len: Option<usize>,
) -> ReadString {
    let Some(base) = reader.sload(field.address(), field.base_slot()) else {
        return ReadString::Missing;
    };
    if (base.byte(0) & 1) == 0 {
        let len = usize::from(base.byte(0) >> 1);
        if len > 31 {
            return ReadString::Invalid("short string length exceeds 31");
        }
        if max_len.is_some_and(|max| len > max) {
            return ReadString::Invalid("string exceeds maximum length");
        }
        let bytes = base.to_be_bytes::<32>();
        return match String::from_utf8(bytes[..len].to_vec()) {
            Ok(value) => ReadString::Ok(value),
            Err(_) => ReadString::Invalid("invalid UTF-8"),
        };
    }
    let Ok(len) = usize::try_from((base - U256::ONE) >> 1) else {
        return ReadString::Invalid("string length overflows usize");
    };
    if len < 32 {
        return ReadString::Invalid("long string shorter than 32 bytes");
    }
    if max_len.is_some_and(|max| len > max) {
        return ReadString::Invalid("string exceeds maximum length");
    }
    let slot_start: U256 = keccak256(field.base_slot().to_be_bytes::<32>()).into();
    let chunks = len.div_ceil(32);
    let mut data = Vec::with_capacity(len);
    for i in 0..chunks {
        let Some(word) = reader.sload(field.address(), slot_start + U256::from(i)) else {
            return ReadString::Missing;
        };
        let chunk = word.to_be_bytes::<32>();
        let take = if i + 1 == chunks { len - i * 32 } else { 32 };
        data.extend_from_slice(&chunk[..take]);
    }
    match String::from_utf8(data) {
        Ok(value) => ReadString::Ok(value),
        Err(_) => ReadString::Invalid("invalid UTF-8"),
    }
}

/// Whether `uri` passes TIP-1026 length and scheme rules: empty, or at most 256 bytes with a
/// valid RFC 3986 scheme in `ALLOWED_LOGO_URI_SCHEMES`.
pub(crate) fn is_valid_logo_uri(uri: &str) -> bool {
    if uri.len() > TIP20Token::MAX_LOGO_URI_BYTES {
        return false;
    }
    if uri.is_empty() {
        return true;
    }
    let Some((scheme, _)) = uri.split_once(':') else {
        return false;
    };
    let mut bytes = scheme.bytes();
    let Some(first) = bytes.next() else {
        return false;
    };
    if !first.is_ascii_alphabetic()
        || !bytes.all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'))
    {
        return false;
    }
    TIP20Token::ALLOWED_LOGO_URI_SCHEMES
        .iter()
        .any(|allowed| scheme.eq_ignore_ascii_case(allowed))
}

/// Whether `account` is protected from privileged burns on `token` at `spec`.
pub(crate) fn is_protected_burn_address(
    token: Address,
    account: Address,
    spec: TempoHardfork,
) -> bool {
    PROTECTED
        .iter()
        .any(|(hf, addrs)| spec >= *hf && addrs.contains(&account))
        || (spec.is_t5() && account == token)
        || (spec.is_t12() && account.as_slice().starts_with(&Address::ZONE_PORTAL_PREFIX))
}

/// Reads `token`'s active TIP-403 transfer policy ID at `spec`.
pub(crate) fn token_policy_id<R: Reader>(
    reader: &mut R,
    token: Address,
    spec: TempoHardfork,
) -> Option<u64> {
    if spec.is_t9() {
        let registry = TIP403Registry::new();
        let binding = &registry.token_transfer_policies[token];
        if reader.read(&binding.is_set) == Some(true) {
            return reader.read(&binding.policy_id);
        }
    }
    let handler = TIP20Token::from_address_unchecked(token);
    reader.read(&handler.transfer_policy_id)
}

/// Evaluates whether `user` is authorized under `policy_id` for `role` at `spec`, reading
/// TIP-403 storage directly. Returns `None` when any required slot is absent.
pub(crate) fn policy_authorized<R: Reader>(
    reader: &mut R,
    policy_id: u64,
    user: Address,
    role: PolicyRole,
    spec: TempoHardfork,
) -> Option<bool> {
    if ALWAYS_AUTHORIZED
        .iter()
        .any(|(hf, addrs)| spec >= *hf && addrs.contains(&user))
    {
        return Some(true);
    }
    if let Some(builtin) = builtin_policy_auth(policy_id) {
        return Some(builtin);
    }
    let registry = TIP403Registry::new();
    let policy_type = reader.read(&registry.policy_records[policy_id].base.policy_type)?;
    if policy_type == PolicyType::COMPOUND as u8 {
        let compound = &registry.policy_records[policy_id].compound;
        let sub_id = match role {
            PolicyRole::Sender => reader.read(&compound.sender_policy_id)?,
            PolicyRole::Recipient => reader.read(&compound.recipient_policy_id)?,
            PolicyRole::MintRecipient => reader.read(&compound.mint_recipient_policy_id)?,
        };
        return simple_policy_authorized(reader, sub_id, user);
    }
    simple_policy_authorized_with_type(reader, policy_id, user, policy_type)
}

/// Non-builtin TIP-403 policy IDs whose whitelist/blacklist mutations can affect `policy_id`.
pub(crate) fn watched_policy_ids<R: Reader>(reader: &mut R, policy_id: u64) -> Vec<u64> {
    if builtin_policy_auth(policy_id).is_some() {
        return Vec::new();
    }
    let registry = TIP403Registry::new();
    if reader.read(&registry.policy_records[policy_id].base.policy_type)
        == Some(PolicyType::COMPOUND as u8)
    {
        let compound = &registry.policy_records[policy_id].compound;
        return [
            reader.read(&compound.sender_policy_id),
            reader.read(&compound.recipient_policy_id),
            reader.read(&compound.mint_recipient_policy_id),
        ]
        .into_iter()
        .flatten()
        .filter(|id| builtin_policy_auth(*id).is_none())
        .collect();
    }
    vec![policy_id]
}

fn builtin_policy_auth(policy_id: u64) -> Option<bool> {
    match policy_id {
        ALLOW_ALL_POLICY_ID => Some(true),
        REJECT_ALL_POLICY_ID => Some(false),
        _ => None,
    }
}

fn simple_policy_authorized<R: Reader>(
    reader: &mut R,
    policy_id: u64,
    user: Address,
) -> Option<bool> {
    if let Some(builtin) = builtin_policy_auth(policy_id) {
        return Some(builtin);
    }
    let registry = TIP403Registry::new();
    let policy_type = reader.read(&registry.policy_records[policy_id].base.policy_type)?;
    simple_policy_authorized_with_type(reader, policy_id, user, policy_type)
}

fn simple_policy_authorized_with_type<R: Reader>(
    reader: &mut R,
    policy_id: u64,
    user: Address,
    policy_type: u8,
) -> Option<bool> {
    let registry = TIP403Registry::new();
    let in_set = reader.read(&registry.policy_set[policy_id][user])?;
    if policy_type == PolicyType::WHITELIST as u8 {
        Some(in_set)
    } else if policy_type == PolicyType::BLACKLIST as u8 {
        Some(!in_set)
    } else {
        None
    }
}

fn read_quote_chain<R: Reader>(reader: &mut R, token: Address) -> Option<QuoteChain> {
    let handler = TIP20Token::from_address_unchecked(token);
    let first_quote = reader.read(&handler.quote_token)?;
    let mut seen = BTreeSet::from([token]);
    let mut cur = first_quote;
    let mut cycle = false;
    for _ in 0..MAX_QUOTE_DEPTH {
        if cur.is_zero() || !is_tip20_prefix(cur) {
            break;
        }
        if !seen.insert(cur) {
            cycle = true;
            break;
        }
        let Some(next) = reader.read(&TIP20Token::from_address_unchecked(cur).quote_token) else {
            break;
        };
        cur = next;
    }
    if !cycle && !cur.is_zero() && is_tip20_prefix(cur) && seen.len() > MAX_QUOTE_DEPTH {
        cycle = true;
    }
    let usd_quote_currency = if !first_quote.is_zero()
        && is_tip20_prefix(first_quote)
        && read_string(reader, &handler.currency, Some(MAX_METADATA_BYTES))
            .ok()
            .as_deref()
            == Some(USD_CURRENCY)
    {
        read_string(
            reader,
            &TIP20Token::from_address_unchecked(first_quote).currency,
            Some(MAX_METADATA_BYTES),
        )
        .ok()
    } else {
        None
    };
    Some(QuoteChain {
        token,
        cycle,
        usd_quote_currency,
    })
}

fn read_logo_uri<R: Reader>(reader: &mut R, handler: &TIP20Token) -> Option<LogoUri> {
    let len = read_bytes_len(reader, &handler.logo_uri)?;
    let valid = if len > TIP20Token::MAX_LOGO_URI_BYTES {
        false
    } else {
        match read_string(
            reader,
            &handler.logo_uri,
            Some(TIP20Token::MAX_LOGO_URI_BYTES),
        ) {
            ReadString::Missing => return None,
            ReadString::Ok(uri) => is_valid_logo_uri(&uri),
            ReadString::Invalid(_) => false,
        }
    };
    Some(LogoUri {
        token: handler.address(),
        len,
        valid,
    })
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
