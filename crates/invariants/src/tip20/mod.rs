//! TIP-20, TIP-20 factory and TIP-1026 invariants over each token's storage writes, logs and
//! committed calls.

use std::{collections::BTreeSet, fmt};

use alloy_primitives::{Address, Log, LogData, U256, keccak256};
use alloy_sol_types::{SolEvent, SolType};
use invariants_core::Frame;
use tempo_contracts::precompiles::{
    IReceivePolicyGuard::{ClaimReceiptV1, TransferBlocked},
    ITIP20::{Burn, BurnAt, BurnBlocked, Mint},
    ITIP403Registry::PolicyType,
    RECEIVE_POLICY_GUARD_ADDRESS, TIP20_FACTORY_ADDRESS, TIP403_REGISTRY_ADDRESS,
};
use tempo_precompiles::{
    storage::{Slot, Storable, bytes_like::BytesLikeHandler},
    tip20::{PROTECTED, TIP20Token, USD_CURRENCY},
    tip403_registry::{
        ALLOW_ALL_POLICY_ID, ALWAYS_AUTHORIZED, REJECT_ALL_POLICY_ID, TIP403Registry,
    },
};
use tempo_primitives::{TempoAddressExt, is_tip20_prefix};

use crate::{
    TempoHardfork, Verdict,
    model::{Reader, Scope},
    storage::{Change, Changed, Diff},
};

pub use tempo_contracts::precompiles::ITIP20::{self, Transfer};

pub mod calls;
mod checks;
pub mod factory;
pub mod rewards;
pub mod roles;

pub use checks::{
    CHECKS, DIFF_CHECKS, LOGO_URI, LOGO_URI_PRE_T5, OPTED_IN_FROZEN, OPTED_IN_SUPPLY,
    PERMIT_NONCE_MONOTONIC, QUOTE_GRAPH, SUPPLY_BALANCES, SUPPLY_CAP, TRANSFER_EVENTS,
    ZONE_DEPOSIT_CREDIT, ZONE_DEPOSIT_INTERCEPT,
};
pub use roles::{ROLE_AUTHZ, Roles};

/// Safety cap on decoded metadata string slots (well above any EVM block's SSTORE capacity).
const MAX_METADATA_BYTES: usize = 4 << 20;

/// Checks each token's storage invariants and, when a step ran, its traced calls, roles, rewards
/// and factory deployments.
pub(crate) fn check<R: Reader>(reader: &mut R, scope: &Scope<'_>) {
    let spec = reader.spec();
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
        let supply = reader
            .read(&handler.total_supply)
            .zip(reader.read(&handler.supply_cap));
        let opted_in_supply = (!spec.is_t8())
            .then(|| reader.read(&handler.opted_in_supply))
            .flatten();
        // Zones disable TIP20Factory, StablecoinDEX, and quote-token updates, and
        // ZoneInbox::enable_tokens hardcodes PATH_USD_ADDRESS as quote_token for every enabled
        // token (including pathUSD itself).
        let quote = (reader.is_precompile(&TIP20_FACTORY_ADDRESS)
            && scope
                .diff
                .is_none_or(|diff| handler.quote_token.changed(diff).is_some()))
        .then(|| read_quote_chain(reader, token))
        .flatten();
        let logo = (spec.is_t5() && scope.diff.is_none_or(|diff| handler.logo_uri.changed(diff)))
            .then(|| read_logo_uri(reader, &handler))
            .flatten();
        if supply.is_some() || quote.is_some() || logo.is_some() {
            reader.run(
                CHECKS,
                &Ledger {
                    token,
                    supply,
                    opted_in_supply,
                    quote,
                    logo,
                },
            );
        }
    }
    if let Some(diff) = scope.diff {
        let mut touched: Vec<Address> = diff
            .contracts()
            .chain(diff.logs.iter().map(|log| log.address))
            .chain(diff.calls.iter().flatten().map(|frame| frame.target))
            .filter(|&c| is_tip20_prefix(c))
            .collect();
        touched.sort_unstable();
        touched.dedup();
        let traced = diff.calls.is_some() && diff.ran.tx().is_some();
        for token in touched {
            roles::check(reader, token, diff);
            let frames: Vec<&Frame> = if traced {
                diff.calls_to(token)
                    .filter(|frame| frame.committed)
                    .collect()
            } else {
                Vec::new()
            };
            if traced {
                calls::check(reader, token, diff, scope, &frames);
            }
            rewards::check(reader, token, diff, &frames);
        }
        factory::check(reader, diff);
    }
}

/// A token's supply, supply cap, opted-in supply, quote chain and logo URI, as stored.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ledger {
    pub token: Address,
    /// `(total_supply, supply_cap)`, `None` when the state lacks either.
    pub supply: Option<(U256, U256)>,
    /// Opted-in reward supply, `None` from T8 or when the state lacks it.
    pub opted_in_supply: Option<u128>,
    /// Quote-token graph walk and USD quote currency check, `Some` when checked.
    pub quote: Option<Result<(), String>>,
    /// Stored TIP-1026 logo URI check, `Some` when checked.
    pub logo: Option<Result<(), String>>,
}

/// Outcome of checking one committed call frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct CallCheck {
    pub(crate) caller: Address,
    pub(crate) function: &'static str,
    pub(crate) result: Result<(), String>,
}

impl fmt::Display for CallCheck {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} called {}", self.caller, self.function)
    }
}

/// `slot`'s value before and after the step, `None` when the state lacks it.
pub(crate) fn around<R: Reader, T: Storable + Copy>(
    reader: &mut R,
    diff: &Diff,
    slot: &Slot<T>,
) -> Option<Change<T>> {
    slot.changed(diff).or_else(|| {
        reader.read(slot).map(|value| Change {
            before: value,
            after: value,
        })
    })
}

/// First 4 bytes of a call frame's calldata.
pub(crate) fn selector(frame: &Frame) -> Option<[u8; 4]> {
    frame.input.get(..4)?.try_into().ok()
}

/// Slice of step logs emitted within `frame`.
pub(crate) fn frame_logs<'a>(diff: &'a Diff, frame: &Frame) -> &'a [Log] {
    diff.logs.get(frame.logs.clone()).unwrap_or_default()
}

/// Decoded events of type `E` emitted by `emitter` within `logs`.
pub(crate) fn events<'a, E: SolEvent>(
    logs: &'a [Log],
    emitter: Address,
) -> impl Iterator<Item = E> + 'a {
    logs.iter()
        .filter(move |log| log.address == emitter)
        .filter_map(|log| E::decode_log_data(&log.data).ok())
}

/// Whether `logs` contains an event of type `E` from `emitter` matching `pred`.
pub(crate) fn has_event<E: SolEvent>(
    logs: &[Log],
    emitter: Address,
    pred: impl Fn(&E) -> bool,
) -> bool {
    events::<E>(logs, emitter).any(|e| pred(&e))
}

/// Maps a check result to a [`Verdict`].
pub(crate) fn verdict(result: &Result<(), String>) -> Option<Verdict> {
    Some(match result {
        Ok(()) => Verdict::Holds,
        Err(err) => Verdict::Broken(err.clone()),
    })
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

/// What `from` sent `to` of `token` in `logs`, including what the receive policy guard holds for
/// `to`. Each receipt of `from`'s, whatever its recipient, consumes the earlier transfer to the
/// guard that funds it.
pub(crate) fn received(logs: &[Log], from: Address, to: Address, token: Address) -> U256 {
    let mut sum = U256::ZERO;
    let mut funded = Vec::new();
    // The guard numbers its receipts, so a repeated one holds nothing more.
    let mut seen = Vec::new();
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
            && let Ok(r) = ClaimReceiptV1::abi_decode(&b.receipt)
            && r.originator == from
            && !seen.contains(&b.receipt)
            && let Some(i) = funded.iter().position(|&amount| amount == b.amount)
        {
            seen.push(b.receipt.clone());
            let amount = funded.swap_remove(i);
            if r.recipient == to {
                sum = sum.saturating_add(amount);
            }
        }
    }
    sum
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
        // Packed `TokenTransferPolicy { policy_id: u64 (bytes 0..8), is_set: bool (byte 8) }`.
        let slot = TIP403Registry::new().token_transfer_policies[token].base_slot();
        if let Some(word) = reader.sload(TIP403_REGISTRY_ADDRESS, slot)
            && word.byte(8) != 0
        {
            return Some(word.as_limbs()[0]);
        }
    }
    reader.read(&TIP20Token::from_address_unchecked(token).transfer_policy_id)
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
        if let Some(builtin) = builtin_policy_auth(sub_id) {
            return Some(builtin);
        }
        let sub_type = reader.read(&registry.policy_records[sub_id].base.policy_type)?;
        return simple_policy_authorized(reader, sub_id, user, sub_type);
    }
    simple_policy_authorized(reader, policy_id, user, policy_type)
}

/// Non-builtin TIP-403 policy IDs whose whitelist/blacklist mutations can affect `policy_id`.
pub(crate) fn watched_policy_ids<R: Reader>(reader: &mut R, policy_id: u64) -> [Option<u64>; 3] {
    if builtin_policy_auth(policy_id).is_some() {
        return [None; 3];
    }
    let registry = TIP403Registry::new();
    if reader.read(&registry.policy_records[policy_id].base.policy_type)
        == Some(PolicyType::COMPOUND as u8)
    {
        let compound = &registry.policy_records[policy_id].compound;
        return [
            reader
                .read(&compound.sender_policy_id)
                .filter(|id| builtin_policy_auth(*id).is_none()),
            reader
                .read(&compound.recipient_policy_id)
                .filter(|id| builtin_policy_auth(*id).is_none()),
            reader
                .read(&compound.mint_recipient_policy_id)
                .filter(|id| builtin_policy_auth(*id).is_none()),
        ];
    }
    [Some(policy_id), None, None]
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

fn read_quote_chain<R: Reader>(reader: &mut R, token: Address) -> Option<Result<(), String>> {
    let handler = TIP20Token::from_address_unchecked(token);
    let first_quote = reader.read(&handler.quote_token)?;
    let mut seen = BTreeSet::from([token]);
    let mut cur = first_quote;
    while !cur.is_zero() && is_tip20_prefix(cur) {
        if !seen.insert(cur) {
            return Some(Err("quote token chain cycles".to_string()));
        }
        let Some(next) = reader.read(&TIP20Token::from_address_unchecked(cur).quote_token) else {
            break;
        };
        cur = next;
    }
    if !first_quote.is_zero()
        && is_tip20_prefix(first_quote)
        && matches!(
            read_string(reader, &handler.currency, Some(MAX_METADATA_BYTES)),
            ReadString::Ok(ref c) if c == USD_CURRENCY
        )
        && let ReadString::Ok(currency) = read_string(
            reader,
            &TIP20Token::from_address_unchecked(first_quote).currency,
            Some(MAX_METADATA_BYTES),
        )
        && currency != USD_CURRENCY
    {
        return Some(Err(format!(
            "USD token has non-USD quote currency {currency}"
        )));
    }
    Some(Ok(()))
}

fn read_logo_uri<R: Reader>(reader: &mut R, handler: &TIP20Token) -> Option<Result<(), String>> {
    match read_string(
        reader,
        &handler.logo_uri,
        Some(TIP20Token::MAX_LOGO_URI_BYTES),
    ) {
        ReadString::Missing => None,
        ReadString::Ok(uri) if is_valid_logo_uri(&uri) => Some(Ok(())),
        ReadString::Ok(uri) => Some(Err(format!("invalid logoURI {uri:?}"))),
        ReadString::Invalid(reason) => Some(Err(format!("invalid logoURI: {reason}"))),
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    use std::{cell::RefCell, collections::BTreeMap, iter};

    use alloy_primitives::{B256, address};
    use alloy_sol_types::SolCall;
    use invariants_core::{Effects, Outcome, SlotChange};
    use tempo_contracts::{precompiles::TIP20_FACTORY_ADDRESS, zones::ZONE_OUTBOX_ADDRESS};
    use tempo_precompiles::{storage::slot_keys, tip20::TIP20Token};
    use test_case::test_case;

    use crate::{
        Check, Checked, Ran, Report, Views, configurable_account::LeafChange, storage::Diff, tx,
    };

    pub(crate) struct NoViews;

    impl Views for NoViews {
        type Error = std::convert::Infallible;
        fn call(
            &mut self,
            _: &[invariants_core::Call],
        ) -> Result<Vec<Option<Outcome>>, Self::Error> {
            unreachable!()
        }
        fn partial(&self) -> bool {
            false
        }
    }

    pub(crate) struct MemReader {
        pub(crate) storage: BTreeMap<(Address, U256), U256>,
        pub(crate) report: Report,
        pub(crate) spec: TempoHardfork,
        pub(crate) is_zone: bool,
    }

    impl Reader for MemReader {
        type Views = NoViews;
        fn after(&mut self) -> &mut NoViews {
            unreachable!()
        }
        fn spec(&self) -> TempoHardfork {
            self.spec
        }
        fn is_precompile(&self, address: &Address) -> bool {
            if self.is_zone {
                *address == ZONE_OUTBOX_ADDRESS
            } else {
                *address == TIP20_FACTORY_ADDRESS
            }
        }
        fn check<M>(&mut self, _: M::At<'_>, _: Address, _: &'static str)
        where
            M: crate::Observe + Checked<TempoHardfork> + crate::StepChecked<Ran, TempoHardfork>,
        {
            unreachable!()
        }
        fn sload(&mut self, address: Address, slot: U256) -> Option<U256> {
            Some(
                self.storage
                    .get(&(address, slot))
                    .copied()
                    .unwrap_or_default(),
            )
        }
        fn leaf(&mut self, _: Address) -> Option<LeafChange> {
            None
        }
        fn run<C>(&mut self, checks: &[Check<C>], ctx: &C) {
            self.report.run(checks, ctx, Some(&self.spec));
        }
        fn probe<M>(&mut self, _: M::At<'_>, _: Address, _: &'static str)
        where
            M: invariants_core::Probe + Checked<TempoHardfork>,
        {
            unreachable!()
        }
    }

    pub(crate) fn insert_string(
        storage: &mut BTreeMap<(Address, U256), U256>,
        address: Address,
        base_slot: U256,
        value: &str,
    ) {
        let bytes = value.as_bytes();
        if bytes.len() <= 31 {
            let mut word = [0u8; 32];
            word[..bytes.len()].copy_from_slice(bytes);
            word[31] = (bytes.len() as u8) << 1;
            storage.insert((address, base_slot), U256::from_be_bytes(word));
        } else {
            storage.insert((address, base_slot), U256::from(bytes.len() * 2 + 1));
            let start: U256 = keccak256(base_slot.to_be_bytes::<32>()).into();
            for (idx, chunk) in bytes.chunks(32).enumerate() {
                let mut word = [0u8; 32];
                word[..chunk.len()].copy_from_slice(chunk);
                storage.insert(
                    (address, start + U256::from(idx)),
                    U256::from_be_bytes(word),
                );
            }
        }
    }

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
        diff_with(tx, logs, supply, balances, None)
    }

    /// Like [`diff`], with the step's `calls`.
    fn diff_with(
        tx: bool,
        logs: Vec<Log>,
        supply: i64,
        balances: &[(Address, i64)],
        calls: Option<Vec<Frame>>,
    ) -> Diff {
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
            calls,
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

    /// A zone 1 deposit address.
    const DEPOSIT: Address = address!("0x00000001fcfcfcfcfcfcfcfcfc01aabbccddeeff");

    fn frame(parent: Option<usize>, caller: Address, target: Address, call: impl SolCall) -> Frame {
        Frame {
            parent,
            kind: invariants_core::CallKind::Call,
            caller,
            target,
            input: call.abi_encode().into(),
            value: U256::ZERO,
            outcome: Outcome::Return(Default::default()),
            committed: true,
            logs: 0..0,
        }
    }

    /// Fired count of the diff check `id` at `spec`.
    fn fired_at(id: &str, diff: &Diff, spec: TempoHardfork) -> u64 {
        let mut report = Report::default();
        report.run(DIFF_CHECKS, diff, Some(&spec));
        report.counts[id].fired
    }

    #[test]
    fn zone_deposit_addresses_are_never_credited_from_t15() {
        assert_eq!(
            tempo_contracts::zones::ZoneDepositAddress::decode(&DEPOSIT).map(|d| d.zone_id),
            Some(1)
        );
        let pay = |caller, to| {
            frame(
                None,
                caller,
                TOKEN,
                ITIP20::transferCall {
                    to,
                    amount: U256::from(3),
                },
            )
        };
        let credited = |calls| diff_with(true, Vec::new(), 0, &[(HOLDER, -3), (DEPOSIT, 3)], calls);
        let (t15, t14) = (TempoHardfork::T15, TempoHardfork::T14);
        let reserve = tempo_contracts::precompiles::TIP20_CHANNEL_RESERVE_ADDRESS;
        assert_eq!(
            fired_at(
                ZONE_DEPOSIT_CREDIT,
                &credited(Some(vec![pay(HOLDER, DEPOSIT)])),
                t15
            ),
            1
        );
        assert_eq!(
            fired_at(
                ZONE_DEPOSIT_CREDIT,
                &credited(Some(vec![pay(HOLDER, DEPOSIT)])),
                t14
            ),
            0
        );
        // A channel reserve payout to the deposit address reverts from T15, so none exempts it.
        assert_eq!(
            fired_at(
                ZONE_DEPOSIT_CREDIT,
                &credited(Some(vec![pay(reserve, DEPOSIT)])),
                t15
            ),
            1
        );
        // Nor does an unrelated reserve payout in the same step.
        assert_eq!(
            fired_at(
                ZONE_DEPOSIT_CREDIT,
                &credited(Some(vec![pay(reserve, OTHER), pay(HOLDER, DEPOSIT)])),
                t15
            ),
            1
        );
        assert_eq!(fired_at(ZONE_DEPOSIT_CREDIT, &credited(None), t15), 1);
        let debited = diff_with(
            true,
            Vec::new(),
            0,
            &[(DEPOSIT, -3), (HOLDER, 3)],
            Some(vec![pay(HOLDER, DEPOSIT)]),
        );
        assert_eq!(fired_at(ZONE_DEPOSIT_CREDIT, &debited, t15), 0);
    }

    #[test]
    fn zone_deposit_transfers_queue_one_matching_deposit() {
        use tempo_contracts::zones::ZonePortal::depositVirtualCall;
        let portal = tempo_precompiles::zone_factory::portal_address(1);
        let deposit = |amount: u128, memo: Option<B256>| depositVirtualCall {
            originator: HOLDER,
            grossAmount: amount,
            destination: DEPOSIT,
            hasMemo: memo.is_some(),
            memo: memo.unwrap_or_default(),
        };
        let transfer = frame(
            None,
            HOLDER,
            TOKEN,
            ITIP20::transferCall {
                to: DEPOSIT,
                amount: U256::from(3),
            },
        );
        let fired = |calls: Vec<Frame>| {
            fired_at(
                ZONE_DEPOSIT_INTERCEPT,
                &diff_with(true, Vec::new(), 0, &[], Some(calls)),
                TempoHardfork::T15,
            )
        };
        assert_eq!(
            fired(vec![
                transfer.clone(),
                frame(Some(0), TOKEN, portal, deposit(3, None))
            ]),
            0
        );
        assert_eq!(fired(vec![transfer.clone()]), 1);
        assert_eq!(
            fired(vec![
                transfer.clone(),
                frame(Some(0), TOKEN, portal, deposit(2, None))
            ]),
            1
        );
        assert_eq!(
            fired(vec![
                transfer.clone(),
                frame(Some(0), TOKEN, portal, deposit(3, Some(B256::ZERO)))
            ]),
            1
        );
        assert_eq!(
            fired(vec![
                transfer.clone(),
                frame(Some(0), TOKEN, OTHER, deposit(3, None))
            ]),
            1
        );
        assert_eq!(
            fired(vec![
                transfer,
                frame(Some(0), TOKEN, portal, deposit(3, None)),
                frame(Some(0), TOKEN, portal, deposit(3, None))
            ]),
            1
        );
        let from = frame(
            None,
            OTHER,
            TOKEN,
            ITIP20::transferFromWithMemoCall {
                from: HOLDER,
                to: DEPOSIT,
                amount: U256::from(3),
                memo: B256::repeat_byte(7),
            },
        );
        assert_eq!(
            fired(vec![
                from,
                frame(
                    Some(0),
                    TOKEN,
                    portal,
                    deposit(3, Some(B256::repeat_byte(7)))
                )
            ]),
            0
        );
        let mint = frame(
            None,
            OTHER,
            TOKEN,
            ITIP20::mintCall {
                to: DEPOSIT,
                amount: U256::from(3),
            },
        );
        assert_eq!(fired(vec![mint]), 1);
        let plain = frame(
            None,
            HOLDER,
            TOKEN,
            ITIP20::transferCall {
                to: OTHER,
                amount: U256::from(3),
            },
        );
        assert_eq!(fired(vec![plain]), 0);
    }

    #[test]
    fn quote_chain_handles_missing_slots_and_long_chains() {
        struct ExactReader(BTreeMap<(Address, U256), U256>);
        impl Reader for ExactReader {
            type Views = NoViews;
            fn after(&mut self) -> &mut NoViews {
                unreachable!()
            }
            fn spec(&self) -> TempoHardfork {
                TempoHardfork::default()
            }
            fn is_precompile(&self, _: &Address) -> bool {
                false
            }
            fn check<M>(&mut self, _: M::At<'_>, _: Address, _: &'static str)
            where
                M: crate::Observe + Checked<TempoHardfork> + crate::StepChecked<Ran, TempoHardfork>,
            {
                unreachable!()
            }
            fn sload(&mut self, address: Address, slot: U256) -> Option<U256> {
                self.0.get(&(address, slot)).copied()
            }
            fn leaf(&mut self, _: Address) -> Option<LeafChange> {
                None
            }
            fn run<C>(&mut self, _: &[Check<C>], _: &C) {}
            fn probe<M>(&mut self, _: M::At<'_>, _: Address, _: &'static str)
            where
                M: invariants_core::Probe + Checked<TempoHardfork>,
            {
                unreachable!()
            }
        }

        let tok = |id: u8| {
            let mut bytes = TOKEN.into_array();
            bytes[19] = id;
            Address::from(bytes)
        };
        let set_quote = |map: &mut BTreeMap<(Address, U256), U256>, token: Address, q: Address| {
            let slot = TIP20Token::from_address_unchecked(token).quote_token.slot();
            map.insert((token, slot), q.into_word().into());
        };

        // Missing quote_token slot on hop must not report a false cycle.
        let mut missing = ExactReader(BTreeMap::new());
        set_quote(&mut missing.0, tok(1), tok(2));
        assert_eq!(read_quote_chain(&mut missing, tok(1)), Some(Ok(())));

        // Acyclic chain longer than 64 hops passes, and closing it into a cycle fails.
        let mut long = ExactReader(BTreeMap::new());
        for i in 1..=70u8 {
            let next = if i == 70 { Address::ZERO } else { tok(i + 1) };
            set_quote(&mut long.0, tok(i), next);
        }
        assert_eq!(read_quote_chain(&mut long, tok(1)), Some(Ok(())));
        set_quote(&mut long.0, tok(70), tok(1));
        assert!(matches!(read_quote_chain(&mut long, tok(1)), Some(Err(_))));
    }

    #[test]
    fn quote_graph_is_skipped_when_tip20_factory_is_absent() {
        let quote_slot = TIP20Token::from_address_unchecked(TOKEN).quote_token.slot();
        let run_as = |is_zone: bool| {
            let mut reader = MemReader {
                storage: BTreeMap::from([((TOKEN, quote_slot), TOKEN.into_word().into())]),
                report: Report::default(),
                spec: TempoHardfork::latest(),
                is_zone,
            };
            let tokens = [TOKEN];
            let scope = Scope {
                diff: None,
                changed: &[],
                tokens: &tokens,
                holders: &[],
                beneficiary: Address::ZERO,
                selected: &|_| true,
                timestamp: U256::ZERO,
                chain_id: 1,
                block_number: 1,
            };
            check(&mut reader, &scope);
            reader.report
        };

        let l1 = run_as(false);
        assert_eq!(l1.violations.len(), 1);
        assert_eq!(l1.violations[0].id, QUOTE_GRAPH);

        let zone = run_as(true);
        assert!(zone.violations.is_empty(), "{:?}", zone.violations);
        assert_eq!(
            zone.counts.get(QUOTE_GRAPH).map(|c| c.armed).unwrap_or(0),
            0
        );
    }
}
