//! Committed TIP-20 calls judged against storage changes, events, pause state, TIP-403 policies,
//! EIP-2612 permits and protected burn addresses.

use std::{collections::BTreeMap, fmt};

use alloy_primitives::{Address, B256, Log, Signature, U256, keccak256};
use alloy_sol_types::{SolCall, SolEvent, SolValue};
use invariants_core::{Frame, check, ensure};
use tempo_contracts::{
    precompiles::{
        IReceivePolicyGuard::TransferBlocked,
        ITIP20::{
            self, Approval, Burn, BurnAt, BurnBlocked, LogoURIUpdated, Mint, NextQuoteTokenSet,
            PauseStateUpdate, QuoteTokenUpdate, SupplyCapUpdate, TransferPolicyUpdate,
            TransferWithMemo,
        },
        ITIP20Factory::TokenCreated,
        ITIP403Registry::{BlacklistUpdated, WhitelistUpdated},
        PATH_USD_ADDRESS, RECEIVE_POLICY_GUARD_ADDRESS, TIP20_FACTORY_ADDRESS,
        TIP403_REGISTRY_ADDRESS,
    },
    zones::{ZONE_OUTBOX_ADDRESS, ZoneDepositAddress},
};
use tempo_precompiles::{
    storage::ContractStorage,
    tip20::{EIP712_DOMAIN_TYPEHASH, PERMIT_TYPEHASH, TIP20Token, U128_MAX, VERSION_HASH},
};
use tempo_primitives::{TempoAddressExt, is_tip20_prefix, transaction::PrimitiveSignature};

use super::{
    CallCheck, MAX_METADATA_BYTES, PolicyRole, ReadString, around, events, frame_logs, has_event,
    is_protected_burn_address, is_valid_logo_uri, policy_authorized, read_string, selector,
    token_policy_id, transfer, verdict, watched_policy_ids,
};
use crate::{
    Check, Checked, TempoHardfork,
    model::{Reader, Scope},
    storage::{Change, Changed, Diff},
};

pub const ALLOWANCE: &str = "TEMPO-TIP20-ALLOWANCE";
pub const PERMIT: &str = "TEMPO-TIP20-PERMIT";
pub const PAUSE: &str = "TEMPO-TIP20-PAUSE";
pub const POLICY: &str = "TEMPO-TIP20-POLICY";
pub const PROTECTED_BURN: &str = "TEMPO-TIP20-PROTECTED-BURN";
pub const CALL: &str = "TEMPO-TIP20-CALL";

/// Checks committed calls, allowances, permits, pause state, policy enforcement and protected
/// burns for `token` in `diff`.
pub(crate) fn check<R: Reader>(
    reader: &mut R,
    token: Address,
    diff: &Diff,
    scope: &Scope<'_>,
    frames: &[&Frame],
) {
    let spec = reader.spec();
    let handler = TIP20Token::from_address_unchecked(token);
    let allowances = build_allowances(reader, &handler, diff, frames);
    let permits = build_permits(reader, &handler, diff, scope, frames);
    let pause = build_pause(reader, &handler, diff, frames);
    let policies = build_policies(reader, token, diff, frames);
    let burns = build_protected_burns(token, spec, frames);
    let calls = build_calls(reader, token, diff, frames);

    if allowances.is_empty()
        && permits.is_empty()
        && pause.is_none()
        && policies.is_empty()
        && burns.is_empty()
        && calls.is_empty()
    {
        return;
    }
    reader.run(
        CHECKS,
        &TokenCalls {
            token,
            allowances,
            permits,
            pause,
            policies,
            burns,
            calls,
        },
    );
}

/// Traced TIP-20 call checks for one token in one step.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TokenCalls {
    pub token: Address,
    allowances: Vec<AllowanceReplay>,
    permits: Vec<PermitReplay>,
    pause: Option<Result<(), String>>,
    policies: Vec<CallCheck>,
    burns: Vec<ProtectedBurn>,
    calls: Vec<CallCheck>,
}

impl fmt::Display for TokenCalls {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "token={}", self.token)
    }
}

/// Committed TIP-20 call, allowance, permit, pause, policy and protected-burn checks.
pub const CHECKS: &[Check<TokenCalls>] = &[
    check! {
        id: ALLOWANCE,
        doc: "Each allowance changes only through `approve`, `permit`, `transferFrom` and `transferFromWithMemo`: approvals and permits set it and emit `Approval`, finite allowances fall by each transfer's amount, and `U256::MAX` allowances stay unchanged.",
        covers: ["TEMPO-TIP3", "TEMPO-TIP4", "TEMPO-TIP5", "TEMPO-TIP36"],
        over: |c: &TokenCalls| &c.allowances,
        judge: |_, replay| verdict(&replay.result),
    },
    check! {
        id: PERMIT,
        doc: "Each committed `permit` has `deadline >= block.timestamp`, recovers `owner` from the EIP-712 permit digest for the owner's current nonce, and increments `permit_nonces[owner]` by one, while nonces change only on committed permits.",
        covers: ["TEMPO-TIP32", "TEMPO-TIP33", "TEMPO-TIP34", "TEMPO-TIP35"],
        over: |c: &TokenCalls| &c.permits,
        judge: |_, replay| verdict(&replay.result),
    },
    check! {
        id: PAUSE,
        doc: "No transfer or `claimRewards` commits while a token is paused (nor mint, burn, `burnBlocked` or `burnAt`), and `paused` changes only through `pause` and `unpause`.",
        covers: ["TEMPO-TIP17"],
        judge: |c: &TokenCalls| verdict(c.pause.as_ref()?),
    },
    check! {
        id: POLICY,
        doc: "Committed transfers, mints, `claimRewards` and `burnBlocked` obey the token's TIP-403 transfer policy: transfer senders and recipients are authorized, and `burnBlocked` targets are blocked from sending.",
        covers: ["TEMPO-TIP16", "TEMPO-TIP23"],
        over: |c: &TokenCalls| &c.policies,
        judge: |_, call| verdict(&call.result),
    },
    check! {
        id: PROTECTED_BURN,
        doc: "Neither `burnBlocked` nor `burnAt` ever commits on a protected system custody address.",
        covers: ["TEMPO-TIP24"],
        over: |c: &TokenCalls| &c.burns,
        judge: |_, burn| {
            ensure!(
                !burn.protected,
                "{} burned from protected address {}",
                burn.function,
                burn.from
            )
        },
    },
    check! {
        id: CALL,
        doc: "Each committed transfer, mint, burn, `burnBlocked`, `burnAt`, `setSupplyCap`, `setLogoURI`, `changeTransferPolicyId`, `setNextQuoteToken` and `completeQuoteTokenUpdate` returns its expected value and emits the matching events; `completeQuoteTokenUpdate` installs the staged next quote token, and each setter's last call in a step leaves the value it set stored.",
        covers: ["TEMPO-TIP1", "TEMPO-TIP2", "TEMPO-TIP6", "TEMPO-TIP8", "TEMPO-TIP9", "TEMPO-TIP23"],
        over: |c: &TokenCalls| &c.calls,
        judge: |_, call| verdict(&call.result),
    },
];

impl Checked<TempoHardfork> for TokenCalls {
    const CHECKS: &'static [Check<Self>] = CHECKS;
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct AllowanceReplay {
    owner: Address,
    spender: Address,
    result: Result<(), String>,
}

impl fmt::Display for AllowanceReplay {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "owner={} spender={}", self.owner, self.spender)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct PermitReplay {
    owner: Address,
    result: Result<(), String>,
}

impl fmt::Display for PermitReplay {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "owner={}", self.owner)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ProtectedBurn {
    function: &'static str,
    from: Address,
    protected: bool,
}

impl fmt::Display for ProtectedBurn {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}({})", self.function, self.from)
    }
}

enum AllowanceOp {
    Approve {
        amount: U256,
        returned: Option<bool>,
        event: bool,
    },
    Permit {
        value: U256,
        event: bool,
    },
    Spend {
        function: &'static str,
        amount: U256,
        returned: Option<bool>,
    },
}

fn has_approval(
    logs: &[Log],
    token: Address,
    owner: Address,
    spender: Address,
    amount: U256,
) -> bool {
    has_event::<Approval>(logs, token, |e| {
        e.owner == owner && e.spender == spender && e.amount == amount
    })
}

fn build_allowances<R: Reader>(
    reader: &mut R,
    handler: &TIP20Token,
    diff: &Diff,
    frames: &[&Frame],
) -> Vec<AllowanceReplay> {
    let is_zone = reader.is_precompile(&ZONE_OUTBOX_ADDRESS);
    let token = handler.address();
    let mut ops_by_pair: BTreeMap<(Address, Address), Vec<AllowanceOp>> = BTreeMap::new();
    for (owner, spenders) in handler.allowances.changed(diff) {
        for (spender, slot) in spenders.changed(diff) {
            if slot.changed(diff).is_some() {
                ops_by_pair.entry((owner, spender)).or_default();
            }
        }
    }
    for &frame in frames {
        let Some(sel) = selector(frame) else {
            continue;
        };
        let logs = frame_logs(diff, frame);
        let (pair, op) = match sel {
            ITIP20::approveCall::SELECTOR => {
                let Some(c) = frame.decode::<ITIP20::approveCall>() else {
                    continue;
                };
                let pair = (frame.caller, c.spender);
                (
                    pair,
                    AllowanceOp::Approve {
                        amount: c.amount,
                        returned: frame.outcome.returns::<ITIP20::approveCall>(),
                        event: has_approval(logs, token, pair.0, pair.1, c.amount),
                    },
                )
            }
            ITIP20::permitCall::SELECTOR => {
                let Some(c) = frame.decode::<ITIP20::permitCall>() else {
                    continue;
                };
                let pair = (c.owner, c.spender);
                (
                    pair,
                    AllowanceOp::Permit {
                        value: c.value,
                        event: has_approval(logs, token, pair.0, pair.1, c.value),
                    },
                )
            }
            ITIP20::transferFromCall::SELECTOR => {
                let Some(c) = frame.decode::<ITIP20::transferFromCall>() else {
                    continue;
                };
                (
                    (c.from, frame.caller),
                    AllowanceOp::Spend {
                        function: "transferFrom",
                        amount: c.amount,
                        returned: frame.outcome.returns::<ITIP20::transferFromCall>(),
                    },
                )
            }
            ITIP20::transferFromWithMemoCall::SELECTOR => {
                let Some(c) = frame.decode::<ITIP20::transferFromWithMemoCall>() else {
                    continue;
                };
                (
                    (c.from, frame.caller),
                    AllowanceOp::Spend {
                        function: "transferFromWithMemo",
                        amount: c.amount,
                        returned: frame.outcome.returns::<ITIP20::transferFromWithMemoCall>(),
                    },
                )
            }
            _ => continue,
        };
        ops_by_pair.entry(pair).or_default().push(op);
    }

    ops_by_pair
        .into_iter()
        .filter_map(|((owner, spender), ops)| {
            let change = around(reader, diff, &handler.allowances[owner][spender])?;
            let result = replay_allowance(diff, is_zone, spender, change, &ops);
            Some(AllowanceReplay {
                owner,
                spender,
                result,
            })
        })
        .collect()
}

fn replay_allowance(
    diff: &Diff,
    is_zone: bool,
    spender: Address,
    change: Change<U256>,
    ops: &[AllowanceOp],
) -> Result<(), String> {
    let mut cur = change.before;
    for op in ops {
        match *op {
            AllowanceOp::Approve {
                amount,
                returned,
                event,
            } => {
                if returned != Some(true) {
                    return Err(format!("approve returned {returned:?}, expected true"));
                }
                if !event {
                    return Err("approve did not emit matching Approval".to_string());
                }
                cur = amount;
            }
            AllowanceOp::Permit { value, event } => {
                if !event {
                    return Err("permit did not emit matching Approval".to_string());
                }
                cur = value;
            }
            AllowanceOp::Spend {
                function,
                amount,
                returned,
            } => {
                if returned != Some(true) {
                    return Err(format!("{function} returned {returned:?}, expected true"));
                }
                if amount > cur {
                    return Err(format!("{function} spent {amount} over allowance {cur}"));
                }
                if cur != U256::MAX {
                    cur -= amount;
                }
            }
        }
    }
    if cur != change.after {
        // A zone's ZoneOutbox spends allowances via direct in-process TIP-20 calls with no EVM
        // frame targeting the token.
        let in_process = is_zone
            && spender == ZONE_OUTBOX_ADDRESS
            && diff.calls_to(spender).any(|frame| frame.committed);
        if !in_process || cur == U256::MAX || change.after > cur {
            return Err(format!(
                "allowance ended at {}, replayed to {cur} (before {})",
                change.after, change.before
            ));
        }
    }
    Ok(())
}

fn build_permits<R: Reader>(
    reader: &mut R,
    handler: &TIP20Token,
    diff: &Diff,
    scope: &Scope<'_>,
    frames: &[&Frame],
) -> Vec<PermitReplay> {
    let token = handler.address();
    let mut by_owner: BTreeMap<Address, Vec<ITIP20::permitCall>> = BTreeMap::new();
    for (owner, slot) in handler.permit_nonces.changed(diff) {
        if slot.changed(diff).is_some() {
            by_owner.entry(owner).or_default();
        }
    }
    let mut has_permits = false;
    for &frame in frames {
        if selector(frame) == Some(ITIP20::permitCall::SELECTOR)
            && let Some(call) = frame.decode::<ITIP20::permitCall>()
        {
            has_permits = true;
            by_owner.entry(call.owner).or_default().push(call);
        }
    }
    if by_owner.is_empty() {
        return Vec::new();
    }

    let domain_separator: Result<Option<B256>, &'static str> = if !has_permits {
        Ok(None)
    } else {
        match read_string(reader, &handler.name, Some(MAX_METADATA_BYTES)) {
            ReadString::Ok(name) => Ok(Some(keccak256(
                (
                    EIP712_DOMAIN_TYPEHASH,
                    keccak256(name.as_bytes()),
                    VERSION_HASH,
                    U256::from(scope.block.chain_id),
                    token,
                )
                    .abi_encode(),
            ))),
            ReadString::Missing => Ok(None),
            ReadString::Invalid(reason) => Err(reason),
        }
    };

    by_owner
        .into_iter()
        .filter_map(|(owner, owner_permits)| {
            let change = around(reader, diff, &handler.permit_nonces[owner]);
            if change.is_none() && owner_permits.is_empty() {
                return None;
            }
            let result = replay_permits(
                U256::from(scope.block.timestamp),
                domain_separator,
                change,
                &owner_permits,
            );
            Some(PermitReplay { owner, result })
        })
        .collect()
}

fn replay_permits(
    now: U256,
    domain_separator: Result<Option<B256>, &'static str>,
    change: Option<Change<U256>>,
    permits: &[ITIP20::permitCall],
) -> Result<(), String> {
    let mut nonce = change.map(|c| c.before);
    for call in permits {
        if call.deadline < now {
            return Err(format!(
                "permit committed past deadline {} < timestamp {now}",
                call.deadline
            ));
        }
        if call.v != 27 && call.v != 28 {
            return Err(format!("permit committed with non-canonical v={}", call.v));
        }
        let domain = domain_separator
            .map_err(|reason| format!("token name invalid for EIP-712 domain: {reason}"))?;
        if let (Some(domain), Some(cur_nonce)) = (domain, nonce) {
            let struct_hash = keccak256(
                (
                    PERMIT_TYPEHASH,
                    call.owner,
                    call.spender,
                    call.value,
                    cur_nonce,
                    call.deadline,
                )
                    .abi_encode(),
            );
            let mut preimage = [0u8; 66];
            preimage[0] = 0x19;
            preimage[1] = 0x01;
            preimage[2..34].copy_from_slice(domain.as_slice());
            preimage[34..66].copy_from_slice(struct_hash.as_slice());
            let sig = Signature::from_scalars_and_parity(call.r, call.s, call.v == 28);
            let recovered = PrimitiveSignature::Secp256k1(sig)
                .recover_signer(&keccak256(preimage))
                .ok()
                .filter(|addr| !addr.is_zero());
            if recovered != Some(call.owner) {
                return Err(format!(
                    "permit signer {recovered:?} does not match owner {}",
                    call.owner
                ));
            }
        }
        if let Some(cur_nonce) = nonce {
            nonce = Some(
                cur_nonce
                    .checked_add(U256::ONE)
                    .ok_or_else(|| "permit nonce overflowed U256".to_string())?,
            );
        }
    }
    if let (Some(change), Some(expected)) = (change, nonce)
        && expected != change.after
    {
        return Err(format!(
            "permit nonce ended at {}, expected {expected} (before {})",
            change.after, change.before
        ));
    }
    Ok(())
}

fn is_pause_gated(sel: [u8; 4]) -> Option<&'static str> {
    Some(match sel {
        ITIP20::transferCall::SELECTOR => "transfer",
        ITIP20::transferWithMemoCall::SELECTOR => "transferWithMemo",
        ITIP20::transferFromCall::SELECTOR => "transferFrom",
        ITIP20::transferFromWithMemoCall::SELECTOR => "transferFromWithMemo",
        ITIP20::claimRewardsCall::SELECTOR => "claimRewards",
        ITIP20::mintCall::SELECTOR => "mint",
        ITIP20::mintWithMemoCall::SELECTOR => "mintWithMemo",
        ITIP20::burnCall::SELECTOR => "burn",
        ITIP20::burnWithMemoCall::SELECTOR => "burnWithMemo",
        ITIP20::burnBlockedCall::SELECTOR => "burnBlocked",
        ITIP20::burnAtCall::SELECTOR => "burnAt",
        _ => return None,
    })
}

fn build_pause<R: Reader>(
    reader: &mut R,
    handler: &TIP20Token,
    diff: &Diff,
    frames: &[&Frame],
) -> Option<Result<(), String>> {
    let relevant = handler.paused.changed(diff).is_some()
        || frames.iter().any(|frame| {
            selector(frame).is_some_and(|sel| {
                sel == ITIP20::pauseCall::SELECTOR
                    || sel == ITIP20::unpauseCall::SELECTOR
                    || is_pause_gated(sel).is_some()
            })
        });
    if !relevant {
        return None;
    }
    let change = around(reader, diff, &handler.paused)?;
    Some(replay_pause(handler.address(), diff, change, frames))
}

fn replay_pause(
    token: Address,
    diff: &Diff,
    Change { before, after }: Change<bool>,
    frames: &[&Frame],
) -> Result<(), String> {
    let mut paused = before;
    for &frame in frames {
        let Some(sel) = selector(frame) else {
            continue;
        };
        let logs = frame_logs(diff, frame);
        match sel {
            ITIP20::pauseCall::SELECTOR => {
                if !has_event::<PauseStateUpdate>(logs, token, |e| {
                    e.updater == frame.caller && e.isPaused
                }) {
                    return Err("pause did not emit PauseStateUpdate(caller, true)".to_string());
                }
                paused = true;
            }
            ITIP20::unpauseCall::SELECTOR => {
                if !has_event::<PauseStateUpdate>(logs, token, |e| {
                    e.updater == frame.caller && !e.isPaused
                }) {
                    return Err("unpause did not emit PauseStateUpdate(caller, false)".to_string());
                }
                paused = false;
            }
            _ => {
                if let Some(function) = is_pause_gated(sel)
                    && paused
                {
                    return Err(format!("{function} committed while token was paused"));
                }
            }
        }
    }
    if paused != after {
        return Err(format!(
            "paused ended at {after}, replayed to {paused} (before {before})"
        ));
    }
    Ok(())
}

fn policy_mutated_after(
    diff: &Diff,
    token: Address,
    watched: &[Option<u64>; 3],
    log_end: usize,
) -> bool {
    let has_watched = watched.iter().any(Option::is_some);
    diff.logs
        .get(log_end..)
        .unwrap_or_default()
        .iter()
        .any(|log| {
            if log.address == token {
                return TransferPolicyUpdate::decode_log_data(&log.data).is_ok();
            }
            if log.address != TIP403_REGISTRY_ADDRESS || !has_watched {
                return false;
            }
            let id = WhitelistUpdated::decode_log_data(&log.data)
                .map(|e| e.policyId)
                .or_else(|_| BlacklistUpdated::decode_log_data(&log.data).map(|e| e.policyId));
            id.is_ok_and(|id| watched.contains(&Some(id)))
        })
}

/// Returns the resolved receiver from a `TransferBlocked` log emitted directly by `frame`,
/// ignoring logs from nested child frames such as `ZonePortal.depositVirtual` fee payouts.
fn guard_blocked_receiver(diff: &Diff, frame: &Frame, token: Address) -> Option<Address> {
    let logs = frame_logs(diff, frame);
    let mut frame_idx = None;
    for (offset, log) in logs.iter().enumerate() {
        if log.address != RECEIVE_POLICY_GUARD_ADDRESS {
            continue;
        }
        let Ok(event) = TransferBlocked::decode_log_data(&log.data) else {
            continue;
        };
        if event.token != token {
            continue;
        }
        let log_idx = frame.logs.start + offset;
        let idx = *frame_idx.get_or_insert_with(|| {
            diff.calls
                .as_deref()
                .and_then(|all| all.iter().position(|f| std::ptr::eq(f, frame)))
        });
        let from_child = idx.is_some_and(|parent| {
            diff.calls.as_deref().unwrap_or_default()[parent + 1..]
                .iter()
                .any(|child| child.parent == Some(parent) && child.logs.contains(&log_idx))
        });
        if !from_child {
            return Some(event.receiver);
        }
    }
    None
}

/// Resolves the physical recipient target from a call's logs (either the receiver in its own
/// `TransferBlocked` event or a virtual/zone-deposit second-hop `Transfer(to, master, amount)`).
fn resolved_target(
    diff: &Diff,
    frame: &Frame,
    token: Address,
    to: Address,
    amount: U256,
) -> Address {
    if !(to.is_virtual() || ZoneDepositAddress::decode(&to).is_some()) {
        return to;
    }
    if let Some(receiver) = guard_blocked_receiver(diff, frame, token) {
        return receiver;
    }
    let mut prev: Option<super::Transfer> = None;
    for cur in frame_logs(diff, frame)
        .iter()
        .filter(|log| log.address == token)
        .filter_map(|log| transfer(&log.data))
    {
        if let Some(first) = prev
            && first.to == to
            && first.amount == amount
            && cur.from == to
            && cur.amount == amount
        {
            return cur.to;
        }
        prev = Some(cur);
    }
    to
}

fn build_policies<R: Reader>(
    reader: &mut R,
    token: Address,
    diff: &Diff,
    frames: &[&Frame],
) -> Vec<CallCheck> {
    let spec = reader.spec();
    let is_zone = reader.is_precompile(&ZONE_OUTBOX_ADDRESS);
    let mut out = Vec::new();
    let Some(policy_id) = token_policy_id(reader, token) else {
        return out;
    };
    let watched = watched_policy_ids(reader, policy_id);
    for &frame in frames {
        let Some(sel) = selector(frame) else {
            continue;
        };
        if policy_mutated_after(diff, token, &watched, frame.logs.end) {
            continue;
        }
        let entry = match sel {
            ITIP20::transferCall::SELECTOR
            | ITIP20::transferWithMemoCall::SELECTOR
            | ITIP20::transferFromCall::SELECTOR
            | ITIP20::transferFromWithMemoCall::SELECTOR => {
                let (function, from, to, amount) = match sel {
                    ITIP20::transferCall::SELECTOR => {
                        let Some(c) = frame.decode::<ITIP20::transferCall>() else {
                            continue;
                        };
                        ("transfer", frame.caller, c.to, c.amount)
                    }
                    ITIP20::transferWithMemoCall::SELECTOR => {
                        let Some(c) = frame.decode::<ITIP20::transferWithMemoCall>() else {
                            continue;
                        };
                        ("transferWithMemo", frame.caller, c.to, c.amount)
                    }
                    ITIP20::transferFromCall::SELECTOR => {
                        let Some(c) = frame.decode::<ITIP20::transferFromCall>() else {
                            continue;
                        };
                        ("transferFrom", c.from, c.to, c.amount)
                    }
                    ITIP20::transferFromWithMemoCall::SELECTOR => {
                        let Some(c) = frame.decode::<ITIP20::transferFromWithMemoCall>() else {
                            continue;
                        };
                        ("transferFromWithMemo", c.from, c.to, c.amount)
                    }
                    _ => continue,
                };
                let Some(sender_ok) =
                    policy_authorized(reader, policy_id, from, PolicyRole::Sender, spec)
                else {
                    continue;
                };
                let target = resolved_target(diff, frame, token, to, amount);
                let recipient_ok =
                    policy_authorized(reader, policy_id, target, PolicyRole::Recipient, spec);
                let result = if !sender_ok {
                    Err(format!("sender {from} forbidden by policy {policy_id}"))
                } else if recipient_ok == Some(false) {
                    Err(format!("recipient {to} forbidden by policy {policy_id}"))
                } else {
                    Ok(())
                };
                (function, result)
            }
            ITIP20::mintCall::SELECTOR | ITIP20::mintWithMemoCall::SELECTOR => {
                let (function, to, amount) = if sel == ITIP20::mintCall::SELECTOR {
                    let Some(c) = frame.decode::<ITIP20::mintCall>() else {
                        continue;
                    };
                    ("mint", c.to, c.amount)
                } else {
                    let Some(c) = frame.decode::<ITIP20::mintWithMemoCall>() else {
                        continue;
                    };
                    ("mintWithMemo", c.to, c.amount)
                };
                let target = resolved_target(diff, frame, token, to, amount);
                // Zones credit L1-escrowed tokens under recipient authorization.
                let role = if is_zone {
                    PolicyRole::Recipient
                } else {
                    PolicyRole::MintRecipient
                };
                let Some(ok) = policy_authorized(reader, policy_id, target, role, spec) else {
                    continue;
                };
                let result = if ok {
                    Ok(())
                } else {
                    Err(format!(
                        "mint recipient {target} forbidden by policy {policy_id}"
                    ))
                };
                (function, result)
            }
            ITIP20::burnBlockedCall::SELECTOR => {
                let Some(c) = frame.decode::<ITIP20::burnBlockedCall>() else {
                    continue;
                };
                let Some(sender_ok) =
                    policy_authorized(reader, policy_id, c.from, PolicyRole::Sender, spec)
                else {
                    continue;
                };
                let result = if sender_ok {
                    Err(format!(
                        "burnBlocked burned from authorized account {}",
                        c.from
                    ))
                } else {
                    Ok(())
                };
                ("burnBlocked", result)
            }
            ITIP20::claimRewardsCall::SELECTOR => {
                let Some(res) =
                    auth_pair(reader, policy_id, spec, token, frame.caller, "claimRewards")
                else {
                    continue;
                };
                ("claimRewards", res)
            }
            _ => continue,
        };
        out.push(CallCheck {
            function: entry.0,
            caller: frame.caller,
            result: entry.1,
        });
    }
    out
}

fn auth_pair<R: Reader>(
    reader: &mut R,
    policy_id: u64,
    spec: TempoHardfork,
    sender: Address,
    recipient: Address,
    function: &str,
) -> Option<Result<(), String>> {
    let a = policy_authorized(reader, policy_id, sender, PolicyRole::Sender, spec)?;
    let b = policy_authorized(reader, policy_id, recipient, PolicyRole::Recipient, spec)?;
    Some(if a && b {
        Ok(())
    } else {
        Err(format!("{function} forbidden by policy {policy_id}"))
    })
}

fn build_protected_burns(
    token: Address,
    spec: TempoHardfork,
    frames: &[&Frame],
) -> Vec<ProtectedBurn> {
    frames
        .iter()
        .filter_map(|frame| {
            let (function, from) = match selector(frame)? {
                ITIP20::burnBlockedCall::SELECTOR => (
                    "burnBlocked",
                    frame.decode::<ITIP20::burnBlockedCall>()?.from,
                ),
                ITIP20::burnAtCall::SELECTOR => {
                    ("burnAt", frame.decode::<ITIP20::burnAtCall>()?.from)
                }
                _ => return None,
            };
            Some(ProtectedBurn {
                function,
                from,
                protected: is_protected_burn_address(token, from, spec),
            })
        })
        .collect()
}

fn build_calls<R: Reader>(
    reader: &mut R,
    token: Address,
    diff: &Diff,
    frames: &[&Frame],
) -> Vec<CallCheck> {
    frames
        .iter()
        .enumerate()
        .filter_map(|(idx, frame)| {
            let (function, result) = check_call(reader, token, diff, frames, idx)?;
            Some(CallCheck {
                function,
                caller: frame.caller,
                result,
            })
        })
        .collect()
}

fn check_call<R: Reader>(
    reader: &mut R,
    token: Address,
    diff: &Diff,
    frames: &[&Frame],
    idx: usize,
) -> Option<(&'static str, Result<(), String>)> {
    let frame = frames[idx];
    let sel = selector(frame)?;
    // Setters store what they set only when no later call to them in the step overwrites it.
    let is_last = frames[idx + 1..]
        .iter()
        .all(|later| selector(later) != Some(sel));
    let handler = TIP20Token::from_address_unchecked(token);
    let logs = frame_logs(diff, frame);
    let blocked = guard_blocked_receiver(diff, frame, token).is_some();
    let check_xfer = |from, to, amount, memo: Option<B256>, guard: bool| -> Result<(), String> {
        let actual_to = if guard {
            RECEIVE_POLICY_GUARD_ADDRESS
        } else {
            to
        };
        let has_xfer = logs
            .iter()
            .filter(|log| log.address == token)
            .filter_map(|log| transfer(&log.data))
            .any(|t| t.from == from && t.to == actual_to && t.amount == amount);
        if !has_xfer {
            return Err(format!("missing Transfer({from}, {actual_to}, {amount})"));
        }
        if let Some(memo) = memo
            && !guard
            && !has_event::<TransferWithMemo>(logs, token, |e| {
                e.from == from && e.to == to && e.amount == amount && e.memo == memo
            })
        {
            return Err("missing TransferWithMemo event".to_string());
        }
        Ok(())
    };
    Some(match sel {
        ITIP20::transferCall::SELECTOR
        | ITIP20::transferWithMemoCall::SELECTOR
        | ITIP20::transferFromCall::SELECTOR
        | ITIP20::transferFromWithMemoCall::SELECTOR => {
            let (function, from, to, amount, memo, ret_ok) = match sel {
                ITIP20::transferCall::SELECTOR => {
                    let c = frame.decode::<ITIP20::transferCall>()?;
                    (
                        "transfer",
                        frame.caller,
                        c.to,
                        c.amount,
                        None,
                        frame.outcome.returns::<ITIP20::transferCall>() == Some(true),
                    )
                }
                ITIP20::transferWithMemoCall::SELECTOR => {
                    let c = frame.decode::<ITIP20::transferWithMemoCall>()?;
                    (
                        "transferWithMemo",
                        frame.caller,
                        c.to,
                        c.amount,
                        Some(c.memo),
                        true,
                    )
                }
                ITIP20::transferFromCall::SELECTOR => {
                    let c = frame.decode::<ITIP20::transferFromCall>()?;
                    (
                        "transferFrom",
                        c.from,
                        c.to,
                        c.amount,
                        None,
                        frame.outcome.returns::<ITIP20::transferFromCall>() == Some(true),
                    )
                }
                _ => {
                    let c = frame.decode::<ITIP20::transferFromWithMemoCall>()?;
                    (
                        "transferFromWithMemo",
                        c.from,
                        c.to,
                        c.amount,
                        Some(c.memo),
                        frame.outcome.returns::<ITIP20::transferFromWithMemoCall>() == Some(true),
                    )
                }
            };
            let res = if !ret_ok {
                Err(format!("{function} did not return true"))
            } else {
                check_xfer(from, to, amount, memo, blocked)
            };
            (function, res)
        }
        ITIP20::mintCall::SELECTOR | ITIP20::mintWithMemoCall::SELECTOR => {
            let (function, to, amount, memo) = if sel == ITIP20::mintCall::SELECTOR {
                let c = frame.decode::<ITIP20::mintCall>()?;
                ("mint", c.to, c.amount, None)
            } else {
                let c = frame.decode::<ITIP20::mintWithMemoCall>()?;
                ("mintWithMemo", c.to, c.amount, Some(c.memo))
            };
            let actual_to = if blocked {
                RECEIVE_POLICY_GUARD_ADDRESS
            } else {
                to
            };
            let res = check_xfer(Address::ZERO, to, amount, memo, blocked).and_then(|()| {
                if !has_event::<Mint>(logs, token, |e| e.to == actual_to && e.amount == amount) {
                    return Err(format!("{function} missing Mint({actual_to}, {amount})"));
                }
                Ok(())
            });
            (function, res)
        }
        ITIP20::burnCall::SELECTOR | ITIP20::burnWithMemoCall::SELECTOR => {
            let (function, amount, memo) = if sel == ITIP20::burnCall::SELECTOR {
                let c = frame.decode::<ITIP20::burnCall>()?;
                ("burn", c.amount, None)
            } else {
                let c = frame.decode::<ITIP20::burnWithMemoCall>()?;
                ("burnWithMemo", c.amount, Some(c.memo))
            };
            let res = check_xfer(frame.caller, Address::ZERO, amount, memo, false).and_then(|()| {
                if !has_event::<Burn>(logs, token, |e| {
                    e.from == frame.caller && e.amount == amount
                }) {
                    return Err(format!("{function} missing Burn event"));
                }
                Ok(())
            });
            (function, res)
        }
        ITIP20::burnBlockedCall::SELECTOR => {
            let c = frame.decode::<ITIP20::burnBlockedCall>()?;
            let res = check_xfer(c.from, Address::ZERO, c.amount, None, false).and_then(|()| {
                if !has_event::<BurnBlocked>(logs, token, |e| {
                    e.from == c.from && e.amount == c.amount
                }) {
                    return Err("burnBlocked missing BurnBlocked event".to_string());
                }
                Ok(())
            });
            ("burnBlocked", res)
        }
        ITIP20::burnAtCall::SELECTOR => {
            let c = frame.decode::<ITIP20::burnAtCall>()?;
            let res = check_xfer(c.from, Address::ZERO, c.amount, None, false).and_then(|()| {
                if !has_event::<BurnAt>(logs, token, |e| {
                    e.burner == frame.caller && e.from == c.from && e.amount == c.amount
                }) {
                    return Err("burnAt missing BurnAt event".to_string());
                }
                Ok(())
            });
            ("burnAt", res)
        }
        ITIP20::setSupplyCapCall::SELECTOR => {
            let c = frame.decode::<ITIP20::setSupplyCapCall>()?;
            let res = if c.newSupplyCap > U128_MAX {
                Err(format!("setSupplyCap {} exceeds U128_MAX", c.newSupplyCap))
            } else if !has_event::<SupplyCapUpdate>(logs, token, |e| {
                e.updater == frame.caller && e.newSupplyCap == c.newSupplyCap
            }) {
                Err("setSupplyCap missing SupplyCapUpdate event".to_string())
            } else if is_last
                && let Some(stored) = reader.read(&handler.supply_cap)
                && stored != c.newSupplyCap
            {
                Err(format!(
                    "setSupplyCap stored {stored} != {}",
                    c.newSupplyCap
                ))
            } else {
                Ok(())
            };
            ("setSupplyCap", res)
        }
        ITIP20::setLogoURICall::SELECTOR => {
            let c = frame.decode::<ITIP20::setLogoURICall>()?;
            let res = if !is_valid_logo_uri(&c.newLogoURI) {
                Err("setLogoURI accepted invalid logoURI".to_string())
            } else if !has_event::<LogoURIUpdated>(logs, token, |e| {
                e.updater == frame.caller && e.newLogoURI == c.newLogoURI
            }) {
                Err("setLogoURI missing LogoURIUpdated event".to_string())
            } else if is_last {
                match read_string(
                    reader,
                    &handler.logo_uri,
                    Some(TIP20Token::MAX_LOGO_URI_BYTES),
                ) {
                    ReadString::Ok(stored) if stored != c.newLogoURI => Err(format!(
                        "setLogoURI stored {stored:?} != {:?}",
                        c.newLogoURI
                    )),
                    ReadString::Invalid(reason) => {
                        Err(format!("setLogoURI stored invalid logoURI: {reason}"))
                    }
                    ReadString::Ok(_) | ReadString::Missing => Ok(()),
                }
            } else {
                Ok(())
            };
            ("setLogoURI", res)
        }
        ITIP20::changeTransferPolicyIdCall::SELECTOR => {
            let c = frame.decode::<ITIP20::changeTransferPolicyIdCall>()?;
            let res = if !has_event::<TransferPolicyUpdate>(logs, token, |e| {
                e.updater == frame.caller && e.newPolicyId == c.newPolicyId
            }) {
                Err("changeTransferPolicyId missing TransferPolicyUpdate".to_string())
            } else if is_last
                && let Some(stored) = token_policy_id(reader, token)
                && stored != c.newPolicyId
            {
                Err(format!(
                    "changeTransferPolicyId stored policy {stored} != {}",
                    c.newPolicyId
                ))
            } else {
                Ok(())
            };
            ("changeTransferPolicyId", res)
        }
        ITIP20::setNextQuoteTokenCall::SELECTOR => {
            let c = frame.decode::<ITIP20::setNextQuoteTokenCall>()?;
            let res = if token == PATH_USD_ADDRESS {
                Err("pathUSD accepted setNextQuoteToken".to_string())
            } else if !is_tip20_prefix(c.newQuoteToken) {
                Err(format!(
                    "setNextQuoteToken accepted non-TIP20 {}",
                    c.newQuoteToken
                ))
            } else if !has_event::<NextQuoteTokenSet>(logs, token, |e| {
                e.updater == frame.caller && e.nextQuoteToken == c.newQuoteToken
            }) {
                Err("setNextQuoteToken missing NextQuoteTokenSet".to_string())
            } else if is_last
                && let Some(stored) = reader.read(&handler.next_quote_token)
                && stored != c.newQuoteToken
            {
                Err(format!(
                    "setNextQuoteToken stored {stored} != {}",
                    c.newQuoteToken
                ))
            } else {
                Ok(())
            };
            ("setNextQuoteToken", res)
        }
        ITIP20::completeQuoteTokenUpdateCall::SELECTOR => {
            // The quote token staged by the step's latest earlier `setNextQuoteToken`, else by its
            // earlier creation of the token, else before it.
            let staged = frames[..idx]
                .iter()
                .rev()
                .filter(|earlier| {
                    selector(earlier) == Some(ITIP20::setNextQuoteTokenCall::SELECTOR)
                })
                .find_map(|earlier| earlier.decode::<ITIP20::setNextQuoteTokenCall>())
                .map(|c| c.newQuoteToken)
                .or_else(|| {
                    let earlier = diff.logs.get(..frame.logs.start).unwrap_or_default();
                    events::<TokenCreated>(earlier, TIP20_FACTORY_ADDRESS)
                        .find(|e| e.token == token)
                        .map(|e| e.quoteToken)
                })
                .or_else(|| around(reader, diff, &handler.next_quote_token).map(|c| c.before));
            let res = if !has_event::<QuoteTokenUpdate>(logs, token, |e| {
                e.updater == frame.caller && staged.is_none_or(|next| e.newQuoteToken == next)
            }) {
                Err(format!(
                    "completeQuoteTokenUpdate missing QuoteTokenUpdate for staged {staged:?}"
                ))
            } else if is_last
                && let Some(next) = staged
                && let Some(stored) = reader.read(&handler.quote_token)
                && stored != next
            {
                Err(format!(
                    "completeQuoteTokenUpdate stored {stored} != staged {next}"
                ))
            } else {
                Ok(())
            };
            ("completeQuoteTokenUpdate", res)
        }
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::cell::RefCell;

    use alloy_primitives::{Bytes, address};
    use invariants_core::{Effects, Outcome, Report, SlotChange};
    use tempo_contracts::precompiles::{
        ITIP403Registry::{self, PolicyCreated, PolicyType},
        STABLECOIN_DEX_ADDRESS, TIP_FEE_MANAGER_ADDRESS,
    };
    use tempo_precompiles::{
        storage::{
            Handler, PrecompileStorageProvider, StorageCtx,
            hashmap::HashMapStorageProvider,
            slot_keys::{self, SlotKeys},
        },
        tip403_registry::{ALLOW_ALL_POLICY_ID, REJECT_ALL_POLICY_ID, TIP403Registry},
    };
    use test_case::test_case;

    use crate::{
        BlockEnv, MIN_INV_HARDFORK, Ran,
        tip20::tests::{MemReader, insert_string},
        tx,
    };

    const TOKEN: Address = address!("0x20C0000000000000000000000000000000000001");
    const ALICE: Address = address!("0x00000000000000000000000000000000000000a1");
    const BOB: Address = address!("0x00000000000000000000000000000000000000b2");

    fn empty_tx() -> Effects<Ran> {
        Effects {
            changes: Vec::new(),
            logs: Vec::new(),
            calls: None,
            ran: Ran::Tx(tx::tests::tx(21_000, 21_000)),
        }
    }

    fn ret_true() -> Outcome {
        Outcome::Return(Bytes::from(U256::ONE.to_be_bytes::<32>()))
    }

    fn run_calls(
        spec: TempoHardfork,
        is_zone: bool,
        timestamp: u64,
        storage: BTreeMap<(Address, U256), U256>,
        effects: Effects<Ran>,
        keys: &SlotKeys,
    ) -> Report {
        let diff = Diff::new(effects, keys, |_| true);
        let frames: Vec<&Frame> = diff.calls_to(TOKEN).filter(|f| f.committed).collect();
        let mut reader = MemReader {
            storage,
            report: Report::default(),
            spec,
            is_zone,
        };
        let scope = Scope {
            tokens: &[TOKEN],
            holders: &[],
            block: BlockEnv {
                chain_id: 42431,
                timestamp,
                ..Default::default()
            },
            changed: &[],
            diff: Some(&diff),
            selected: &|_| true,
        };
        check(&mut reader, TOKEN, &diff, &scope, &frames);
        reader.report
    }

    #[test_case(MIN_INV_HARDFORK, false, BOB, U256::from(5), U256::ZERO, true => 1 ; "overspend")]
    #[test_case(MIN_INV_HARDFORK, false, BOB, U256::MAX, U256::MAX - U256::from(10), true => 1 ; "infinite mutated on transferFrom")]
    #[test_case(MIN_INV_HARDFORK, false, STABLECOIN_DEX_ADDRESS, U256::from(100), U256::from(60), false => 1 ; "DEX does not spend allowance")]
    #[test_case(MIN_INV_HARDFORK, true, ZONE_OUTBOX_ADDRESS, U256::from(100), U256::from(60), false => 0 ; "zone outbox finite spend")]
    #[test_case(MIN_INV_HARDFORK, true, ZONE_OUTBOX_ADDRESS, U256::MAX, U256::MAX - U256::ONE, false => 1 ; "infinite mutated in-process")]
    #[test_case(MIN_INV_HARDFORK, true, ZONE_OUTBOX_ADDRESS, U256::from(100), U256::from(120), false => 1 ; "increased without approve")]
    fn allowance_checks(
        spec: TempoHardfork,
        is_zone: bool,
        spender: Address,
        before: U256,
        after: U256,
        via_transfer_from: bool,
    ) -> u64 {
        let handler = TIP20Token::from_address_unchecked(TOKEN);
        let keys = RefCell::default();
        let slot = slot_keys::record(&keys, || handler.allowances[ALICE][spender].slot());
        let mut effects = empty_tx();
        effects.changes.push(SlotChange {
            address: TOKEN,
            slot,
            before,
            after,
        });
        let effects = if via_transfer_from {
            let c = ITIP20::transferFromCall {
                from: ALICE,
                to: spender,
                amount: U256::from(10),
            };
            effects.call(spender, TOKEN, &c, ret_true())
        } else {
            effects.call(
                ALICE,
                spender,
                &ITIP20::pauseCall {},
                Outcome::Return(Bytes::new()),
            )
        };
        run_calls(
            spec,
            is_zone,
            0,
            BTreeMap::new(),
            effects,
            &keys.into_inner(),
        )
        .counts[ALLOWANCE]
            .fired
    }

    #[test_case(100, 99, "" => 1 ; "expired deadline")]
    #[test_case(100, 200, "" => 1 ; "invalid signer")]
    #[test_case(100, 200, &"T".repeat(5000) => 1 ; "long token name still recovers signer")]
    fn permit_violation_fires(timestamp: u64, deadline: u64, name: &str) -> u64 {
        let handler = TIP20Token::from_address_unchecked(TOKEN);
        let keys = RefCell::default();
        let slot = slot_keys::record(&keys, || handler.permit_nonces[ALICE].slot());
        let mut storage = BTreeMap::new();
        if !name.is_empty() {
            insert_string(&mut storage, TOKEN, handler.name.base_slot(), name);
        }
        let permit = ITIP20::permitCall {
            owner: ALICE,
            spender: BOB,
            value: U256::ONE,
            deadline: U256::from(deadline),
            v: 27,
            r: B256::repeat_byte(1),
            s: B256::repeat_byte(2),
        };
        let mut effects = empty_tx();
        effects.changes.push(SlotChange {
            address: TOKEN,
            slot,
            before: U256::ZERO,
            after: U256::ONE,
        });
        let effects = effects.call(BOB, TOKEN, &permit, Outcome::Return(Bytes::new()));
        run_calls(
            MIN_INV_HARDFORK,
            false,
            timestamp,
            storage,
            effects,
            &keys.into_inner(),
        )
        .counts[PERMIT]
            .fired
    }

    #[test]
    fn paused_transfer_and_protected_burn_fire() {
        let handler = TIP20Token::from_address_unchecked(TOKEN);
        let storage = BTreeMap::from([((TOKEN, handler.paused.slot()), U256::ONE)]);
        let effects = empty_tx()
            .call(
                ALICE,
                TOKEN,
                &ITIP20::transferCall {
                    to: BOB,
                    amount: U256::ONE,
                },
                ret_true(),
            )
            .call(
                ALICE,
                TOKEN,
                &ITIP20::burnBlockedCall {
                    from: TIP_FEE_MANAGER_ADDRESS,
                    amount: U256::ONE,
                },
                Outcome::Return(Bytes::new()),
            );
        let report = run_calls(
            MIN_INV_HARDFORK,
            false,
            0,
            storage,
            effects,
            &SlotKeys::default(),
        );
        assert_eq!(report.counts[PAUSE].fired, 1);
        assert_eq!(report.counts[PROTECTED_BURN].fired, 1);
        assert_eq!(report.counts[CALL].fired, 2);
    }

    #[test_case(false => 1 ; "L1 requires MintRecipient")]
    #[test_case(true => 0 ; "Zone uses Recipient from T13")]
    fn mint_policy_uses_exact_role_per_evm_kind(is_zone: bool) -> u64 {
        let mut provider = HashMapStorageProvider::new_with_spec(1, MIN_INV_HARDFORK);
        let policy_id = StorageCtx::enter(&mut provider, || {
            let mut registry = TIP403Registry::new();
            registry.initialize()?;
            let id = registry.create_compound_policy(
                ALICE,
                ITIP403Registry::createCompoundPolicyCall {
                    senderPolicyId: ALLOW_ALL_POLICY_ID,
                    recipientPolicyId: ALLOW_ALL_POLICY_ID,
                    mintRecipientPolicyId: REJECT_ALL_POLICY_ID,
                },
            )?;
            registry.set_token_transfer_policy(TOKEN, id)?;
            Ok::<_, tempo_precompiles::error::TempoPrecompileError>(id)
        })
        .unwrap();
        let reg = TIP403Registry::new();
        let storage = [
            reg.token_transfer_policies[TOKEN].base_slot(),
            reg.policy_records[policy_id].base.policy_type.slot(),
            reg.policy_records[policy_id]
                .compound
                .recipient_policy_id
                .slot(),
            reg.policy_records[policy_id]
                .compound
                .mint_recipient_policy_id
                .slot(),
        ]
        .into_iter()
        .map(|s| {
            (
                (TIP403_REGISTRY_ADDRESS, s),
                provider.sload(TIP403_REGISTRY_ADDRESS, s).unwrap(),
            )
        })
        .collect();
        let effects = empty_tx().call(
            ALICE,
            TOKEN,
            &ITIP20::mintCall {
                to: BOB,
                amount: U256::from(10),
            },
            Outcome::Return(Bytes::new()),
        );
        let report = run_calls(
            MIN_INV_HARDFORK,
            is_zone,
            0,
            storage,
            effects,
            &SlotKeys::default(),
        );
        assert_eq!(report.counts[POLICY].armed, 1);
        report.counts[POLICY].fired
    }

    #[test]
    fn policy_ignores_unrelated_tip403_events() {
        let handler = TIP20Token::from_address_unchecked(TOKEN);
        let storage = BTreeMap::from([((TOKEN, handler.transfer_policy_id.slot()), U256::ZERO)]);
        let mut effects = empty_tx().call(
            ALICE,
            TOKEN,
            &ITIP20::transferCall {
                to: BOB,
                amount: U256::ONE,
            },
            ret_true(),
        );
        effects.logs.push(Log {
            address: TIP403_REGISTRY_ADDRESS,
            data: PolicyCreated {
                policyId: 5,
                updater: ALICE,
                policyType: PolicyType::WHITELIST,
            }
            .encode_log_data(),
        });
        effects.logs.push(Log {
            address: TIP403_REGISTRY_ADDRESS,
            data: WhitelistUpdated {
                policyId: 5,
                updater: ALICE,
                account: ALICE,
                allowed: true,
            }
            .encode_log_data(),
        });
        let report = run_calls(
            MIN_INV_HARDFORK,
            false,
            0,
            storage,
            effects,
            &SlotKeys::default(),
        );
        assert_eq!(
            (report.counts[POLICY].armed, report.counts[POLICY].fired),
            (1, 1)
        );
    }

    #[test_case("" => 1 ; "announced logoURI not persisted")]
    #[test_case("https://example.com/other.png" => 1 ; "persisted logoURI differs from calldata")]
    #[test_case("https://example.com/logo.png" => 0 ; "persisted logoURI matches calldata")]
    fn set_logo_uri_verifies_stored_value(stored_uri: &str) -> u64 {
        let handler = TIP20Token::from_address_unchecked(TOKEN);
        let mut storage = BTreeMap::new();
        insert_string(
            &mut storage,
            TOKEN,
            handler.logo_uri.base_slot(),
            stored_uri,
        );
        let uri = "https://example.com/logo.png".to_string();
        let mut effects = empty_tx().call(
            ALICE,
            TOKEN,
            &ITIP20::setLogoURICall {
                newLogoURI: uri.clone(),
            },
            Outcome::Return(Bytes::new()),
        );
        effects.logs.push(Log {
            address: TOKEN,
            data: LogoURIUpdated {
                updater: ALICE,
                newLogoURI: uri,
            }
            .encode_log_data(),
        });
        effects.calls.as_mut().unwrap()[0].logs = 0..1;
        let report = run_calls(
            MIN_INV_HARDFORK,
            false,
            0,
            storage,
            effects,
            &SlotKeys::default(),
        );
        assert_eq!(report.counts[CALL].armed, 1);
        report.counts[CALL].fired
    }

    fn written_storage(
        write: impl FnOnce() -> tempo_precompiles::error::Result<()>,
        slots: &[(Address, U256)],
    ) -> BTreeMap<(Address, U256), U256> {
        let mut provider = HashMapStorageProvider::new_with_spec(1, MIN_INV_HARDFORK);
        StorageCtx::enter(&mut provider, write).unwrap();
        slots
            .iter()
            .map(|&(address, slot)| ((address, slot), provider.sload(address, slot).unwrap()))
            .collect()
    }

    #[test_case(&[1000], 500 => 1 ; "stored cap differs from calldata")]
    #[test_case(&[1000], 1000 => 0 ; "stored cap matches calldata")]
    #[test_case(&[500, 1000], 1000 => 0 ; "only the last cap is stored")]
    fn set_supply_cap_verifies_stored_value(caps: &[u64], stored: u64) -> u64 {
        let handler = TIP20Token::from_address_unchecked(TOKEN);
        let storage = BTreeMap::from([((TOKEN, handler.supply_cap.slot()), U256::from(stored))]);
        let mut effects = empty_tx();
        for (idx, &cap) in caps.iter().enumerate() {
            let cap = U256::from(cap);
            effects = effects
                .call(
                    ALICE,
                    TOKEN,
                    &ITIP20::setSupplyCapCall { newSupplyCap: cap },
                    Outcome::Return(Bytes::new()),
                )
                .event(
                    TOKEN,
                    &SupplyCapUpdate {
                        updater: ALICE,
                        newSupplyCap: cap,
                    },
                );
            effects.calls.as_mut().unwrap()[idx].logs = idx..idx + 1;
        }
        let report = run_calls(
            MIN_INV_HARDFORK,
            false,
            0,
            storage,
            effects,
            &SlotKeys::default(),
        );
        assert_eq!(report.counts[CALL].armed, caps.len() as u64);
        report.counts[CALL].fired
    }

    #[test_case(3 => 1 ; "stored policy differs from calldata")]
    #[test_case(7 => 0 ; "stored policy matches calldata")]
    fn change_transfer_policy_id_verifies_stored_value(stored: u64) -> u64 {
        let storage = written_storage(
            || TIP403Registry::new().set_token_transfer_policy(TOKEN, stored),
            &[(
                TIP403_REGISTRY_ADDRESS,
                TIP403Registry::new().token_transfer_policies[TOKEN].base_slot(),
            )],
        );
        let mut effects = empty_tx()
            .call(
                ALICE,
                TOKEN,
                &ITIP20::changeTransferPolicyIdCall { newPolicyId: 7 },
                Outcome::Return(Bytes::new()),
            )
            .event(
                TOKEN,
                &TransferPolicyUpdate {
                    updater: ALICE,
                    newPolicyId: 7,
                },
            );
        effects.calls.as_mut().unwrap()[0].logs = 0..1;
        let report = run_calls(
            MIN_INV_HARDFORK,
            false,
            0,
            storage,
            effects,
            &SlotKeys::default(),
        );
        assert_eq!(report.counts[CALL].armed, 1);
        report.counts[CALL].fired
    }

    const QUOTE_A: Address = address!("0x20C0000000000000000000000000000000000002");
    const QUOTE_B: Address = address!("0x20C0000000000000000000000000000000000003");

    #[test_case(None, QUOTE_A, QUOTE_A, QUOTE_A => 0 ; "installs next quote token staged before the step")]
    #[test_case(None, QUOTE_A, QUOTE_B, QUOTE_B => 1 ; "installs other than the staged next quote token")]
    #[test_case(None, QUOTE_A, QUOTE_A, QUOTE_B => 1 ; "stored quote token differs from announced")]
    #[test_case(Some(QUOTE_B), QUOTE_B, QUOTE_B, QUOTE_B => 0 ; "installs next quote token staged earlier in the step")]
    #[test_case(Some(QUOTE_B), QUOTE_A, QUOTE_B, QUOTE_B => 1 ; "stored next quote token differs from calldata")]
    fn quote_token_update_verifies_staged_and_stored_values(
        set_next: Option<Address>,
        stored_next: Address,
        announced: Address,
        stored_quote: Address,
    ) -> u64 {
        let handler = TIP20Token::from_address_unchecked(TOKEN);
        let storage = written_storage(
            || {
                let mut token = TIP20Token::from_address_unchecked(TOKEN);
                token.next_quote_token.write(stored_next)?;
                token.quote_token.write(stored_quote)
            },
            &[
                (TOKEN, handler.next_quote_token.slot()),
                (TOKEN, handler.quote_token.slot()),
            ],
        );
        let mut effects = empty_tx();
        if let Some(next) = set_next {
            effects = effects
                .call(
                    ALICE,
                    TOKEN,
                    &ITIP20::setNextQuoteTokenCall {
                        newQuoteToken: next,
                    },
                    Outcome::Return(Bytes::new()),
                )
                .event(
                    TOKEN,
                    &NextQuoteTokenSet {
                        updater: ALICE,
                        nextQuoteToken: next,
                    },
                );
            effects.calls.as_mut().unwrap()[0].logs = 0..1;
        }
        // One call and one log per call so far.
        let idx = effects.logs.len();
        effects = effects
            .call(
                ALICE,
                TOKEN,
                &ITIP20::completeQuoteTokenUpdateCall {},
                Outcome::Return(Bytes::new()),
            )
            .event(
                TOKEN,
                &QuoteTokenUpdate {
                    updater: ALICE,
                    newQuoteToken: announced,
                },
            );
        effects.calls.as_mut().unwrap()[idx].logs = idx..idx + 1;
        let report = run_calls(
            MIN_INV_HARDFORK,
            false,
            0,
            storage,
            effects,
            &SlotKeys::default(),
        );
        assert_eq!(report.counts[CALL].armed, 1 + u64::from(set_next.is_some()));
        report.counts[CALL].fired
    }

    #[test_case(QUOTE_A, QUOTE_A => 0 ; "installs the quote token it was created with")]
    #[test_case(QUOTE_B, QUOTE_B => 1 ; "installs other than the quote token it was created with")]
    fn quote_token_update_after_creation_stages_the_created_quote_token(
        announced: Address,
        stored_quote: Address,
    ) -> u64 {
        let handler = TIP20Token::from_address_unchecked(TOKEN);
        let next_slot = handler.next_quote_token.slot();
        let storage = written_storage(
            || {
                let mut token = TIP20Token::from_address_unchecked(TOKEN);
                token.next_quote_token.write(QUOTE_A)?;
                token.quote_token.write(stored_quote)
            },
            &[(TOKEN, next_slot), (TOKEN, handler.quote_token.slot())],
        );
        let mut effects = empty_tx();
        effects.changes.push(SlotChange {
            address: TOKEN,
            slot: next_slot,
            before: U256::ZERO,
            after: storage[&(TOKEN, next_slot)],
        });
        effects = effects
            .event(
                TIP20_FACTORY_ADDRESS,
                &TokenCreated {
                    token: TOKEN,
                    name: "Token".into(),
                    symbol: "TKN".into(),
                    currency: "USD".into(),
                    quoteToken: QUOTE_A,
                    admin: ALICE,
                    salt: B256::ZERO,
                },
            )
            .call(
                ALICE,
                TOKEN,
                &ITIP20::completeQuoteTokenUpdateCall {},
                Outcome::Return(Bytes::new()),
            )
            .event(
                TOKEN,
                &QuoteTokenUpdate {
                    updater: ALICE,
                    newQuoteToken: announced,
                },
            );
        effects.calls.as_mut().unwrap()[0].logs = 1..2;
        let report = run_calls(
            MIN_INV_HARDFORK,
            false,
            0,
            storage,
            effects,
            &SlotKeys::default(),
        );
        assert_eq!(report.counts[CALL].armed, 1);
        report.counts[CALL].fired
    }

    #[test]
    fn nested_guard_block_does_not_mark_outer_transfer_blocked() {
        let deposit = address!("00000000000000000000000000000000000000dd");
        let portal = address!("00000000000000000000000000000000000000ee");
        let admin = address!("00000000000000000000000000000000000000ff");
        let amount = U256::from(100);
        let fee = U256::from(5);

        let mut effects = empty_tx()
            .call(
                ALICE,
                TOKEN,
                &ITIP20::transferCall {
                    to: deposit,
                    amount,
                },
                ret_true(),
            )
            .call(
                portal,
                TOKEN,
                &ITIP20::transferCall {
                    to: admin,
                    amount: fee,
                },
                ret_true(),
            );
        effects.logs = vec![
            Log {
                address: TOKEN,
                data: super::super::Transfer {
                    from: ALICE,
                    to: deposit,
                    amount,
                }
                .encode_log_data(),
            },
            Log {
                address: TOKEN,
                data: super::super::Transfer {
                    from: deposit,
                    to: portal,
                    amount,
                }
                .encode_log_data(),
            },
            Log {
                address: TOKEN,
                data: super::super::Transfer {
                    from: portal,
                    to: RECEIVE_POLICY_GUARD_ADDRESS,
                    amount: fee,
                }
                .encode_log_data(),
            },
            Log {
                address: RECEIVE_POLICY_GUARD_ADDRESS,
                data: TransferBlocked {
                    token: TOKEN,
                    receiver: admin,
                    blockedNonce: 1,
                    amount: fee,
                    receiptVersion: 1,
                    receipt: Bytes::new(),
                }
                .encode_log_data(),
            },
        ];
        let calls = effects.calls.as_mut().unwrap();
        calls[0].logs = 0..4;
        calls[1].parent = Some(0);
        calls[1].logs = 2..4;

        let report = run_calls(
            MIN_INV_HARDFORK,
            false,
            0,
            BTreeMap::new(),
            effects,
            &SlotKeys::default(),
        );
        assert_eq!(
            (report.counts[CALL].armed, report.counts[CALL].fired),
            (2, 0)
        );
    }
}
