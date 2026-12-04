//! Committed TIP-20 calls judged against storage changes, events, pause state, TIP-403 policies,
//! EIP-2612 permits and protected burn addresses.

use std::{collections::BTreeSet, fmt};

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
        ITIP403Registry::{BlacklistUpdated, WhitelistUpdated},
        PATH_USD_ADDRESS, RECEIVE_POLICY_GUARD_ADDRESS, STABLECOIN_DEX_ADDRESS,
        TIP403_REGISTRY_ADDRESS,
    },
    zones::{ZONE_OUTBOX_ADDRESS, ZoneDepositAddress},
};
use tempo_precompiles::{
    storage::ContractStorage,
    tip20::{EIP712_DOMAIN_TYPEHASH, PERMIT_TYPEHASH, TIP20Token, U128_MAX, VERSION_HASH},
};
use tempo_primitives::{
    TempoAddressExt, TempoEvmKind, is_tip20_prefix, transaction::PrimitiveSignature,
};

use super::{
    MAX_METADATA_BYTES, PolicyRole, ReadString, is_protected_burn_address, is_valid_logo_uri,
    policy_authorized, read_string, token_policy_id, transfer, watched_policy_ids,
};
use crate::{
    Check, Checked, TempoHardfork, Verdict,
    model::{self, Reader, Scope},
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
pub(crate) fn check<R: Reader>(reader: &mut R, token: Address, diff: &Diff, scope: &Scope<'_>) {
    if diff.calls.is_none() || diff.ran.tx().is_none() {
        return;
    }
    let handler = TIP20Token::from_address_unchecked(token);
    let frames: Vec<&Frame> = diff
        .calls_to(token)
        .filter(|frame| frame.committed)
        .collect();

    let allowances = build_allowances(reader, &handler, diff, scope, &frames);
    let permits = build_permits(reader, &handler, diff, scope, &frames);
    let pause = build_pause(reader, &handler, diff, scope.spec, &frames);
    let policies = build_policies(reader, token, diff, scope, &frames);
    let burns = build_protected_burns(token, scope.spec, &frames);
    let calls = build_calls(reader, token, diff, &frames);

    if allowances.is_empty()
        && permits.is_empty()
        && pause.is_none()
        && policies.is_empty()
        && burns.is_empty()
        && calls.is_empty()
    {
        return;
    }
    let ctx = TokenCalls {
        token,
        allowances,
        permits,
        pause,
        policies,
        burns,
        calls,
    };
    reader.run(CHECKS, &ctx);
}

/// Traced TIP-20 call checks for one token in one step.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TokenCalls {
    /// The token judged.
    pub token: Address,
    allowances: Vec<AllowanceReplay>,
    permits: Vec<PermitReplay>,
    pause: Option<PauseReplay>,
    policies: Vec<PolicyCall>,
    burns: Vec<ProtectedBurn>,
    calls: Vec<TokenCall>,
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
        judge: |_, replay| {
            if let Some(err) = &replay.error {
                return Some(Verdict::Broken(err.clone()));
            }
            Some(Verdict::Holds)
        },
    },
    check! {
        id: PERMIT,
        doc: "From T2, each committed `permit` has `deadline >= block.timestamp`, recovers `owner` from the EIP-712 permit digest for the owner's current nonce, and increments `permit_nonces[owner]` by one, while nonces change only on committed permits.",
        covers: ["TEMPO-TIP32", "TEMPO-TIP33", "TEMPO-TIP34", "TEMPO-TIP35"],
        since: TempoHardfork::T2,
        over: |c: &TokenCalls| &c.permits,
        judge: |_, replay| {
            if let Some(err) = &replay.error {
                return Some(Verdict::Broken(err.clone()));
            }
            Some(Verdict::Holds)
        },
    },
    check! {
        id: PAUSE,
        doc: "No transfer or active reward call commits while a token is paused (nor mint, burn, `burnBlocked` or `burnAt` from T3), and `paused` changes only through `pause` and `unpause`.",
        covers: ["TEMPO-TIP17"],
        judge: |c: &TokenCalls| {
            let pause = c.pause.as_ref()?;
            if let Some(err) = &pause.error {
                return Some(Verdict::Broken(err.clone()));
            }
            Some(Verdict::Holds)
        },
    },
    check! {
        id: POLICY,
        doc: "Committed transfers, mints, reward calls and `burnBlocked` obey the token's TIP-403 transfer policy: transfer senders and recipients are authorized, and `burnBlocked` targets are blocked from sending.",
        covers: ["TEMPO-TIP16", "TEMPO-TIP23"],
        over: |c: &TokenCalls| &c.policies,
        judge: |_, call| {
            if let Some(err) = &call.error {
                return Some(Verdict::Broken(err.clone()));
            }
            Some(Verdict::Holds)
        },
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
        doc: "Each committed transfer, mint, burn, `burnBlocked`, `burnAt`, `setSupplyCap`, `setLogoURI`, `changeTransferPolicyId`, `setNextQuoteToken` and `completeQuoteTokenUpdate` returns its expected value and emits the matching events.",
        covers: ["TEMPO-TIP1", "TEMPO-TIP2", "TEMPO-TIP6", "TEMPO-TIP8", "TEMPO-TIP9", "TEMPO-TIP23"],
        over: |c: &TokenCalls| &c.calls,
        judge: |_, call| {
            if let Some(err) = &call.error {
                return Some(Verdict::Broken(err.clone()));
            }
            Some(Verdict::Holds)
        },
    },
];

impl Checked<TempoHardfork> for TokenCalls {
    const CHECKS: &'static [Check<Self>] = CHECKS;
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct AllowanceReplay {
    owner: Address,
    spender: Address,
    error: Option<String>,
}

impl fmt::Display for AllowanceReplay {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "owner={} spender={}", self.owner, self.spender)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct PermitReplay {
    owner: Address,
    error: Option<String>,
}

impl fmt::Display for PermitReplay {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "owner={}", self.owner)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct PauseReplay {
    error: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct PolicyCall {
    function: &'static str,
    caller: Address,
    error: Option<String>,
}

impl fmt::Display for PolicyCall {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} called {}", self.caller, self.function)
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

#[derive(Debug, Clone, PartialEq, Eq)]
struct TokenCall {
    function: &'static str,
    caller: Address,
    error: Option<String>,
}

impl fmt::Display for TokenCall {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} called {}", self.caller, self.function)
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

fn selector(frame: &Frame) -> Option<[u8; 4]> {
    frame.input.get(..4)?.try_into().ok()
}

fn frame_logs<'a>(diff: &'a Diff, frame: &Frame) -> &'a [Log] {
    diff.logs.get(frame.logs.clone()).unwrap_or_default()
}

fn has_approval(
    logs: &[Log],
    token: Address,
    owner: Address,
    spender: Address,
    amount: U256,
) -> bool {
    logs.iter()
        .filter(|log| log.address == token)
        .filter_map(|log| Approval::decode_log_data(&log.data).ok())
        .any(|e| e.owner == owner && e.spender == spender && e.amount == amount)
}

fn is_in_process_spender(spender: Address, spec: TempoHardfork, kind: TempoEvmKind) -> bool {
    (!spec.is_t5() && spender == STABLECOIN_DEX_ADDRESS)
        || (kind == TempoEvmKind::Zone && spender == ZONE_OUTBOX_ADDRESS)
}

fn build_allowances<R: Reader>(
    reader: &mut R,
    handler: &TIP20Token,
    diff: &Diff,
    scope: &Scope<'_>,
    frames: &[&Frame],
) -> Vec<AllowanceReplay> {
    let token = handler.address();
    let mut pairs = BTreeSet::new();
    for (owner, spenders) in handler.allowances.changed(diff) {
        for (spender, slot) in spenders.changed(diff) {
            if slot.changed(diff).is_some() {
                pairs.insert((owner, spender));
            }
        }
    }
    let mut ops: Vec<((Address, Address), AllowanceOp)> = Vec::new();
    for &frame in frames {
        let Some(sel) = selector(frame) else {
            continue;
        };
        let logs = frame_logs(diff, frame);
        match sel {
            ITIP20::approveCall::SELECTOR => {
                let Some(call) = frame.decode::<ITIP20::approveCall>() else {
                    continue;
                };
                let pair = (frame.caller, call.spender);
                pairs.insert(pair);
                ops.push((
                    pair,
                    AllowanceOp::Approve {
                        amount: call.amount,
                        returned: frame.outcome.returns::<ITIP20::approveCall>(),
                        event: has_approval(logs, token, pair.0, pair.1, call.amount),
                    },
                ));
            }
            ITIP20::permitCall::SELECTOR => {
                let Some(call) = frame.decode::<ITIP20::permitCall>() else {
                    continue;
                };
                let pair = (call.owner, call.spender);
                pairs.insert(pair);
                ops.push((
                    pair,
                    AllowanceOp::Permit {
                        value: call.value,
                        event: has_approval(logs, token, pair.0, pair.1, call.value),
                    },
                ));
            }
            ITIP20::transferFromCall::SELECTOR => {
                let Some(call) = frame.decode::<ITIP20::transferFromCall>() else {
                    continue;
                };
                let pair = (call.from, frame.caller);
                pairs.insert(pair);
                ops.push((
                    pair,
                    AllowanceOp::Spend {
                        function: "transferFrom",
                        amount: call.amount,
                        returned: frame.outcome.returns::<ITIP20::transferFromCall>(),
                    },
                ));
            }
            ITIP20::transferFromWithMemoCall::SELECTOR => {
                let Some(call) = frame.decode::<ITIP20::transferFromWithMemoCall>() else {
                    continue;
                };
                let pair = (call.from, frame.caller);
                pairs.insert(pair);
                ops.push((
                    pair,
                    AllowanceOp::Spend {
                        function: "transferFromWithMemo",
                        amount: call.amount,
                        returned: frame.outcome.returns::<ITIP20::transferFromWithMemoCall>(),
                    },
                ));
            }
            _ => {}
        }
    }

    pairs
        .into_iter()
        .filter_map(|(owner, spender)| {
            let change = model::around(reader, diff, &handler.allowances[owner][spender])?;
            let mut cur = change.before;
            let mut error = None;
            for (_, op) in ops.iter().filter(|(pair, _)| *pair == (owner, spender)) {
                match *op {
                    AllowanceOp::Approve {
                        amount,
                        returned,
                        event,
                    } => {
                        if returned != Some(true) {
                            error = Some(format!("approve returned {returned:?}, expected true"));
                            break;
                        }
                        if !event {
                            error = Some("approve did not emit matching Approval".to_string());
                            break;
                        }
                        cur = amount;
                    }
                    AllowanceOp::Permit { value, event } => {
                        if !event {
                            error = Some("permit did not emit matching Approval".to_string());
                            break;
                        }
                        cur = value;
                    }
                    AllowanceOp::Spend {
                        function,
                        amount,
                        returned,
                    } => {
                        if returned != Some(true) {
                            error =
                                Some(format!("{function} returned {returned:?}, expected true"));
                            break;
                        }
                        if amount > cur {
                            error = Some(format!("{function} spent {amount} over allowance {cur}"));
                            break;
                        }
                        if cur != U256::MAX {
                            cur -= amount;
                        }
                    }
                }
            }
            if error.is_none() && cur != change.after {
                // Pre-T5 StablecoinDEX and zone ZoneOutbox spend allowances via direct in-process
                // TIP-20 calls with no EVM frame targeting the token.
                let in_process = is_in_process_spender(spender, scope.spec, scope.kind)
                    && diff.calls_to(spender).any(|frame| frame.committed);
                if !in_process || cur == U256::MAX || change.after > cur {
                    error = Some(format!(
                        "allowance ended at {}, replayed to {cur} (before {})",
                        change.after, change.before
                    ));
                }
            }
            Some(AllowanceReplay {
                owner,
                spender,
                error,
            })
        })
        .collect()
}

fn build_permits<R: Reader>(
    reader: &mut R,
    handler: &TIP20Token,
    diff: &Diff,
    scope: &Scope<'_>,
    frames: &[&Frame],
) -> Vec<PermitReplay> {
    let token = handler.address();
    let mut owners = BTreeSet::new();
    for (owner, slot) in handler.permit_nonces.changed(diff) {
        if slot.changed(diff).is_some() {
            owners.insert(owner);
        }
    }
    let permits: Vec<ITIP20::permitCall> = frames
        .iter()
        .filter(|frame| selector(frame) == Some(ITIP20::permitCall::SELECTOR))
        .filter_map(|frame| frame.decode::<ITIP20::permitCall>())
        .inspect(|call| {
            owners.insert(call.owner);
        })
        .collect();
    if owners.is_empty() {
        return Vec::new();
    }

    let domain_separator: Result<Option<B256>, &'static str> = if permits.is_empty() {
        Ok(None)
    } else {
        match read_string(reader, &handler.name, Some(MAX_METADATA_BYTES)) {
            ReadString::Ok(name) => {
                let name_hash = keccak256(name.as_bytes());
                Ok(Some(keccak256(
                    (
                        EIP712_DOMAIN_TYPEHASH,
                        name_hash,
                        VERSION_HASH,
                        U256::from(scope.chain_id),
                        token,
                    )
                        .abi_encode(),
                )))
            }
            ReadString::Missing => Ok(None),
            ReadString::Invalid(reason) => Err(reason),
        }
    };
    let now = scope.timestamp;

    owners
        .into_iter()
        .filter_map(|owner| {
            let change = model::around(reader, diff, &handler.permit_nonces[owner]);
            let owner_permits: Vec<&ITIP20::permitCall> =
                permits.iter().filter(|p| p.owner == owner).collect();
            if change.is_none() && owner_permits.is_empty() {
                return None;
            }
            let mut nonce = change.map(|c| c.before);
            let mut error = None;
            for call in owner_permits {
                if call.deadline < now {
                    error = Some(format!(
                        "permit committed past deadline {} < timestamp {now}",
                        call.deadline
                    ));
                    break;
                }
                if call.v != 27 && call.v != 28 {
                    error = Some(format!("permit committed with non-canonical v={}", call.v));
                    break;
                }
                let domain = match domain_separator {
                    Ok(domain) => domain,
                    Err(reason) => {
                        error = Some(format!("token name invalid for EIP-712 domain: {reason}"));
                        break;
                    }
                };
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
                    let digest = keccak256(preimage);
                    let sig = Signature::from_scalars_and_parity(call.r, call.s, call.v == 28);
                    let recovered = PrimitiveSignature::Secp256k1(sig)
                        .recover_signer(&digest)
                        .ok()
                        .filter(|addr| !addr.is_zero());
                    if recovered != Some(call.owner) {
                        error = Some(format!(
                            "permit signer {recovered:?} does not match owner {}",
                            call.owner
                        ));
                        break;
                    }
                }
                if let Some(cur_nonce) = nonce {
                    let Some(next) = cur_nonce.checked_add(U256::ONE) else {
                        error = Some("permit nonce overflowed U256".to_string());
                        break;
                    };
                    nonce = Some(next);
                }
            }
            if error.is_none()
                && let (Some(change), Some(expected)) = (change, nonce)
                && expected != change.after
            {
                error = Some(format!(
                    "permit nonce ended at {}, expected {expected} (before {})",
                    change.after, change.before
                ));
            }
            Some(PermitReplay { owner, error })
        })
        .collect()
}

fn is_pause_gated(sel: [u8; 4], spec: TempoHardfork) -> Option<&'static str> {
    Some(match sel {
        ITIP20::transferCall::SELECTOR => "transfer",
        ITIP20::transferWithMemoCall::SELECTOR => "transferWithMemo",
        ITIP20::transferFromCall::SELECTOR => "transferFrom",
        ITIP20::transferFromWithMemoCall::SELECTOR => "transferFromWithMemo",
        ITIP20::claimRewardsCall::SELECTOR => "claimRewards",
        ITIP20::setRewardRecipientCall::SELECTOR if !spec.is_t7() => "setRewardRecipient",
        ITIP20::distributeRewardCall::SELECTOR if !spec.is_t7() => "distributeReward",
        ITIP20::mintCall::SELECTOR if spec.is_t3() => "mint",
        ITIP20::mintWithMemoCall::SELECTOR if spec.is_t3() => "mintWithMemo",
        ITIP20::burnCall::SELECTOR if spec.is_t3() => "burn",
        ITIP20::burnWithMemoCall::SELECTOR if spec.is_t3() => "burnWithMemo",
        ITIP20::burnBlockedCall::SELECTOR if spec.is_t3() => "burnBlocked",
        ITIP20::burnAtCall::SELECTOR if spec.is_t12() => "burnAt",
        _ => return None,
    })
}

fn build_pause<R: Reader>(
    reader: &mut R,
    handler: &TIP20Token,
    diff: &Diff,
    spec: TempoHardfork,
    frames: &[&Frame],
) -> Option<PauseReplay> {
    let token = handler.address();
    let relevant = handler.paused.changed(diff).is_some()
        || frames.iter().any(|frame| {
            selector(frame).is_some_and(|sel| {
                sel == ITIP20::pauseCall::SELECTOR
                    || sel == ITIP20::unpauseCall::SELECTOR
                    || is_pause_gated(sel, spec).is_some()
            })
        });
    if !relevant {
        return None;
    }
    let Change { before, after } = model::around(reader, diff, &handler.paused)?;
    let mut paused = before;
    let mut error = None;
    for &frame in frames {
        let Some(sel) = selector(frame) else {
            continue;
        };
        let logs = frame_logs(diff, frame);
        match sel {
            ITIP20::pauseCall::SELECTOR => {
                let announced = logs
                    .iter()
                    .filter(|log| log.address == token)
                    .filter_map(|log| PauseStateUpdate::decode_log_data(&log.data).ok())
                    .any(|e| e.updater == frame.caller && e.isPaused);
                if !announced {
                    error = Some("pause did not emit PauseStateUpdate(caller, true)".to_string());
                    break;
                }
                paused = true;
            }
            ITIP20::unpauseCall::SELECTOR => {
                let announced = logs
                    .iter()
                    .filter(|log| log.address == token)
                    .filter_map(|log| PauseStateUpdate::decode_log_data(&log.data).ok())
                    .any(|e| e.updater == frame.caller && !e.isPaused);
                if !announced {
                    error =
                        Some("unpause did not emit PauseStateUpdate(caller, false)".to_string());
                    break;
                }
                paused = false;
            }
            _ => {
                if let Some(function) = is_pause_gated(sel, spec)
                    && paused
                {
                    error = Some(format!("{function} committed while token was paused"));
                    break;
                }
            }
        }
    }
    if error.is_none() && paused != after {
        error = Some(format!(
            "paused ended at {after}, replayed to {paused} (before {before})"
        ));
    }
    Some(PauseReplay { error })
}

fn policy_mutated_after(diff: &Diff, token: Address, watched: &[u64], log_end: usize) -> bool {
    diff.logs
        .get(log_end..)
        .unwrap_or_default()
        .iter()
        .any(|log| {
            if log.address == token {
                return TransferPolicyUpdate::decode_log_data(&log.data).is_ok();
            }
            if log.address != TIP403_REGISTRY_ADDRESS || watched.is_empty() {
                return false;
            }
            if let Ok(e) = WhitelistUpdated::decode_log_data(&log.data) {
                return watched.contains(&e.policyId);
            }
            if let Ok(e) = BlacklistUpdated::decode_log_data(&log.data) {
                return watched.contains(&e.policyId);
            }
            false
        })
}

fn is_guard_blocked(logs: &[Log]) -> bool {
    logs.iter().any(|log| {
        log.address == RECEIVE_POLICY_GUARD_ADDRESS
            && TransferBlocked::decode_log_data(&log.data).is_ok()
    })
}

/// Resolves the physical recipient target from a call's logs (following a virtual or zone-deposit
/// second-hop `Transfer(to, master, amount)`). Returns `None` for guard-blocked virtual/zone
/// recipients whose master address is not logged directly.
fn resolved_target(logs: &[Log], token: Address, to: Address, amount: U256) -> Option<Address> {
    if is_guard_blocked(logs) {
        if to.is_virtual() || ZoneDepositAddress::decode(&to).is_some() {
            return None;
        }
        return Some(to);
    }
    let transfers: Vec<_> = logs
        .iter()
        .filter(|log| log.address == token)
        .filter_map(|log| transfer(&log.data))
        .collect();
    if let Some(hop) = transfers.windows(2).find(|w| {
        w[0].to == to && w[0].amount == amount && w[1].from == to && w[1].amount == amount
    }) {
        return Some(hop[1].to);
    }
    Some(to)
}

fn build_policies<R: Reader>(
    reader: &mut R,
    token: Address,
    diff: &Diff,
    scope: &Scope<'_>,
    frames: &[&Frame],
) -> Vec<PolicyCall> {
    let spec = scope.spec;
    let mut out = Vec::new();
    let Some(policy_id) = token_policy_id(reader, token, spec) else {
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
        let logs = frame_logs(diff, frame);
        match sel {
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
                let recipient_ok = resolved_target(logs, token, to, amount).and_then(|target| {
                    policy_authorized(reader, policy_id, target, PolicyRole::Recipient, spec)
                });
                let error = if !sender_ok {
                    Some(format!("sender {from} forbidden by policy {policy_id}"))
                } else if recipient_ok == Some(false) {
                    Some(format!("recipient {to} forbidden by policy {policy_id}"))
                } else {
                    None
                };
                out.push(PolicyCall {
                    function,
                    caller: frame.caller,
                    error,
                });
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
                let Some(target) = resolved_target(logs, token, to, amount) else {
                    continue;
                };
                // Zones credit L1-escrowed tokens under recipient authorization from T13.
                let role = match (scope.kind, spec) {
                    (TempoEvmKind::Zone, spec) if spec.is_t13() => PolicyRole::Recipient,
                    _ => PolicyRole::MintRecipient,
                };
                let Some(ok) = policy_authorized(reader, policy_id, target, role, spec) else {
                    continue;
                };
                out.push(PolicyCall {
                    function,
                    caller: frame.caller,
                    error: (!ok).then(|| {
                        format!("mint recipient {target} forbidden by policy {policy_id}")
                    }),
                });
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
                out.push(PolicyCall {
                    function: "burnBlocked",
                    caller: frame.caller,
                    error: sender_ok
                        .then(|| format!("burnBlocked burned from authorized account {}", c.from)),
                });
            }
            ITIP20::distributeRewardCall::SELECTOR if !spec.is_t7() => {
                let (Some(sender_ok), Some(token_ok)) = (
                    policy_authorized(reader, policy_id, frame.caller, PolicyRole::Sender, spec),
                    policy_authorized(reader, policy_id, token, PolicyRole::Recipient, spec),
                ) else {
                    continue;
                };
                let error = (!sender_ok || !token_ok)
                    .then(|| format!("distributeReward forbidden by policy {policy_id}"));
                out.push(PolicyCall {
                    function: "distributeReward",
                    caller: frame.caller,
                    error,
                });
            }
            ITIP20::claimRewardsCall::SELECTOR => {
                let (Some(token_ok), Some(caller_ok)) = (
                    policy_authorized(reader, policy_id, token, PolicyRole::Sender, spec),
                    policy_authorized(reader, policy_id, frame.caller, PolicyRole::Recipient, spec),
                ) else {
                    continue;
                };
                let error = (!token_ok || !caller_ok)
                    .then(|| format!("claimRewards forbidden by policy {policy_id}"));
                out.push(PolicyCall {
                    function: "claimRewards",
                    caller: frame.caller,
                    error,
                });
            }
            ITIP20::setRewardRecipientCall::SELECTOR if !spec.is_t7() => {
                let Some(c) = frame.decode::<ITIP20::setRewardRecipientCall>() else {
                    continue;
                };
                if c.recipient.is_zero() {
                    continue;
                }
                let (Some(sender_ok), Some(rec_ok)) = (
                    policy_authorized(reader, policy_id, frame.caller, PolicyRole::Sender, spec),
                    policy_authorized(reader, policy_id, c.recipient, PolicyRole::Recipient, spec),
                ) else {
                    continue;
                };
                let error = (!sender_ok || !rec_ok)
                    .then(|| format!("setRewardRecipient forbidden by policy {policy_id}"));
                out.push(PolicyCall {
                    function: "setRewardRecipient",
                    caller: frame.caller,
                    error,
                });
            }
            _ => {}
        }
    }
    out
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

fn has_transfer(logs: &[Log], token: Address, from: Address, to: Address, amount: U256) -> bool {
    logs.iter()
        .filter(|log| log.address == token)
        .filter_map(|log| transfer(&log.data))
        .any(|t| t.from == from && t.to == to && t.amount == amount)
}

fn has_memo(
    logs: &[Log],
    token: Address,
    from: Address,
    to: Address,
    amount: U256,
    memo: B256,
) -> bool {
    logs.iter()
        .filter(|log| log.address == token)
        .filter_map(|log| TransferWithMemo::decode_log_data(&log.data).ok())
        .any(|e| e.from == from && e.to == to && e.amount == amount && e.memo == memo)
}

fn build_calls<R: Reader>(
    reader: &mut R,
    token: Address,
    diff: &Diff,
    frames: &[&Frame],
) -> Vec<TokenCall> {
    let last_logo_idx = frames
        .iter()
        .enumerate()
        .rev()
        .find(|(_, frame)| selector(frame) == Some(ITIP20::setLogoURICall::SELECTOR))
        .map(|(idx, _)| idx);
    frames
        .iter()
        .enumerate()
        .filter_map(|(idx, frame)| {
            let sel = selector(frame)?;
            let logs = frame_logs(diff, frame);
            let blocked = is_guard_blocked(logs);
            let (function, error) = match sel {
                ITIP20::transferCall::SELECTOR => {
                    let c = frame.decode::<ITIP20::transferCall>()?;
                    let to = if blocked {
                        RECEIVE_POLICY_GUARD_ADDRESS
                    } else {
                        c.to
                    };
                    let err = if frame.outcome.returns::<ITIP20::transferCall>() != Some(true) {
                        Some("transfer did not return true".to_string())
                    } else if !has_transfer(logs, token, frame.caller, to, c.amount) {
                        Some(format!(
                            "transfer did not emit Transfer({}, {to}, {})",
                            frame.caller, c.amount
                        ))
                    } else {
                        None
                    };
                    ("transfer", err)
                }
                ITIP20::transferWithMemoCall::SELECTOR => {
                    let c = frame.decode::<ITIP20::transferWithMemoCall>()?;
                    let to = if blocked {
                        RECEIVE_POLICY_GUARD_ADDRESS
                    } else {
                        c.to
                    };
                    let err = if !has_transfer(logs, token, frame.caller, to, c.amount) {
                        Some(format!(
                            "transferWithMemo missing Transfer({}, {to}, {})",
                            frame.caller, c.amount
                        ))
                    } else if !blocked
                        && !has_memo(logs, token, frame.caller, c.to, c.amount, c.memo)
                    {
                        Some("transferWithMemo missing TransferWithMemo event".to_string())
                    } else {
                        None
                    };
                    ("transferWithMemo", err)
                }
                ITIP20::transferFromCall::SELECTOR => {
                    let c = frame.decode::<ITIP20::transferFromCall>()?;
                    let to = if blocked {
                        RECEIVE_POLICY_GUARD_ADDRESS
                    } else {
                        c.to
                    };
                    let err = if frame.outcome.returns::<ITIP20::transferFromCall>() != Some(true) {
                        Some("transferFrom did not return true".to_string())
                    } else if !has_transfer(logs, token, c.from, to, c.amount) {
                        Some(format!(
                            "transferFrom missing Transfer({}, {to}, {})",
                            c.from, c.amount
                        ))
                    } else {
                        None
                    };
                    ("transferFrom", err)
                }
                ITIP20::transferFromWithMemoCall::SELECTOR => {
                    let c = frame.decode::<ITIP20::transferFromWithMemoCall>()?;
                    let to = if blocked {
                        RECEIVE_POLICY_GUARD_ADDRESS
                    } else {
                        c.to
                    };
                    let err = if frame.outcome.returns::<ITIP20::transferFromWithMemoCall>()
                        != Some(true)
                    {
                        Some("transferFromWithMemo did not return true".to_string())
                    } else if !has_transfer(logs, token, c.from, to, c.amount) {
                        Some(format!(
                            "transferFromWithMemo missing Transfer({}, {to}, {})",
                            c.from, c.amount
                        ))
                    } else if !blocked && !has_memo(logs, token, c.from, c.to, c.amount, c.memo) {
                        Some("transferFromWithMemo missing TransferWithMemo event".to_string())
                    } else {
                        None
                    };
                    ("transferFromWithMemo", err)
                }
                ITIP20::mintCall::SELECTOR => {
                    let c = frame.decode::<ITIP20::mintCall>()?;
                    let to = if blocked {
                        RECEIVE_POLICY_GUARD_ADDRESS
                    } else {
                        c.to
                    };
                    let has_mint = logs
                        .iter()
                        .filter(|log| log.address == token)
                        .filter_map(|log| Mint::decode_log_data(&log.data).ok())
                        .any(|e| e.to == to && e.amount == c.amount);
                    let err = if !has_transfer(logs, token, Address::ZERO, to, c.amount) {
                        Some(format!("mint missing Transfer(0, {to}, {})", c.amount))
                    } else if !has_mint {
                        Some(format!("mint missing Mint({to}, {})", c.amount))
                    } else {
                        None
                    };
                    ("mint", err)
                }
                ITIP20::mintWithMemoCall::SELECTOR => {
                    let c = frame.decode::<ITIP20::mintWithMemoCall>()?;
                    let to = if blocked {
                        RECEIVE_POLICY_GUARD_ADDRESS
                    } else {
                        c.to
                    };
                    let has_mint = logs
                        .iter()
                        .filter(|log| log.address == token)
                        .filter_map(|log| Mint::decode_log_data(&log.data).ok())
                        .any(|e| e.to == to && e.amount == c.amount);
                    let err = if !has_transfer(logs, token, Address::ZERO, to, c.amount) {
                        Some(format!(
                            "mintWithMemo missing Transfer(0, {to}, {})",
                            c.amount
                        ))
                    } else if !has_mint {
                        Some(format!("mintWithMemo missing Mint({to}, {})", c.amount))
                    } else if !blocked
                        && !has_memo(logs, token, Address::ZERO, c.to, c.amount, c.memo)
                    {
                        Some("mintWithMemo missing TransferWithMemo event".to_string())
                    } else {
                        None
                    };
                    ("mintWithMemo", err)
                }
                ITIP20::burnCall::SELECTOR => {
                    let c = frame.decode::<ITIP20::burnCall>()?;
                    let has_burn = logs
                        .iter()
                        .filter(|log| log.address == token)
                        .filter_map(|log| Burn::decode_log_data(&log.data).ok())
                        .any(|e| e.from == frame.caller && e.amount == c.amount);
                    let err = if !has_transfer(logs, token, frame.caller, Address::ZERO, c.amount) {
                        Some("burn missing Transfer(caller, 0, amount)".to_string())
                    } else if !has_burn {
                        Some("burn missing Burn event".to_string())
                    } else {
                        None
                    };
                    ("burn", err)
                }
                ITIP20::burnWithMemoCall::SELECTOR => {
                    let c = frame.decode::<ITIP20::burnWithMemoCall>()?;
                    let has_burn = logs
                        .iter()
                        .filter(|log| log.address == token)
                        .filter_map(|log| Burn::decode_log_data(&log.data).ok())
                        .any(|e| e.from == frame.caller && e.amount == c.amount);
                    let err = if !has_transfer(logs, token, frame.caller, Address::ZERO, c.amount) {
                        Some("burnWithMemo missing Transfer(caller, 0, amount)".to_string())
                    } else if !has_memo(logs, token, frame.caller, Address::ZERO, c.amount, c.memo)
                    {
                        Some("burnWithMemo missing TransferWithMemo event".to_string())
                    } else if !has_burn {
                        Some("burnWithMemo missing Burn event".to_string())
                    } else {
                        None
                    };
                    ("burnWithMemo", err)
                }
                ITIP20::burnBlockedCall::SELECTOR => {
                    let c = frame.decode::<ITIP20::burnBlockedCall>()?;
                    let has_burn = logs
                        .iter()
                        .filter(|log| log.address == token)
                        .filter_map(|log| BurnBlocked::decode_log_data(&log.data).ok())
                        .any(|e| e.from == c.from && e.amount == c.amount);
                    let err = if !has_transfer(logs, token, c.from, Address::ZERO, c.amount) {
                        Some("burnBlocked missing Transfer(from, 0, amount)".to_string())
                    } else if !has_burn {
                        Some("burnBlocked missing BurnBlocked event".to_string())
                    } else {
                        None
                    };
                    ("burnBlocked", err)
                }
                ITIP20::burnAtCall::SELECTOR => {
                    let c = frame.decode::<ITIP20::burnAtCall>()?;
                    let has_burn = logs
                        .iter()
                        .filter(|log| log.address == token)
                        .filter_map(|log| BurnAt::decode_log_data(&log.data).ok())
                        .any(|e| {
                            e.burner == frame.caller && e.from == c.from && e.amount == c.amount
                        });
                    let err = if !has_transfer(logs, token, c.from, Address::ZERO, c.amount) {
                        Some("burnAt missing Transfer(from, 0, amount)".to_string())
                    } else if !has_burn {
                        Some("burnAt missing BurnAt event".to_string())
                    } else {
                        None
                    };
                    ("burnAt", err)
                }
                ITIP20::setSupplyCapCall::SELECTOR => {
                    let c = frame.decode::<ITIP20::setSupplyCapCall>()?;
                    let announced = logs
                        .iter()
                        .filter(|log| log.address == token)
                        .filter_map(|log| SupplyCapUpdate::decode_log_data(&log.data).ok())
                        .any(|e| e.updater == frame.caller && e.newSupplyCap == c.newSupplyCap);
                    let err = if c.newSupplyCap > U128_MAX {
                        Some(format!("setSupplyCap {} exceeds U128_MAX", c.newSupplyCap))
                    } else if !announced {
                        Some("setSupplyCap missing SupplyCapUpdate event".to_string())
                    } else {
                        None
                    };
                    ("setSupplyCap", err)
                }
                ITIP20::setLogoURICall::SELECTOR => {
                    let c = frame.decode::<ITIP20::setLogoURICall>()?;
                    let announced = logs
                        .iter()
                        .filter(|log| log.address == token)
                        .filter_map(|log| LogoURIUpdated::decode_log_data(&log.data).ok())
                        .any(|e| e.updater == frame.caller && e.newLogoURI == c.newLogoURI);
                    let mut err = if !is_valid_logo_uri(&c.newLogoURI) {
                        Some("setLogoURI accepted invalid logoURI".to_string())
                    } else if !announced {
                        Some("setLogoURI missing LogoURIUpdated event".to_string())
                    } else {
                        None
                    };
                    if err.is_none() && last_logo_idx == Some(idx) {
                        let handler = TIP20Token::from_address_unchecked(token);
                        match read_string(
                            reader,
                            &handler.logo_uri,
                            Some(TIP20Token::MAX_LOGO_URI_BYTES),
                        ) {
                            ReadString::Ok(stored) if stored != c.newLogoURI => {
                                err = Some(format!(
                                    "setLogoURI stored {stored:?} != {:?}",
                                    c.newLogoURI
                                ));
                            }
                            ReadString::Invalid(reason) => {
                                err = Some(format!("setLogoURI stored invalid logoURI: {reason}"));
                            }
                            ReadString::Ok(_) | ReadString::Missing => {}
                        }
                    }
                    ("setLogoURI", err)
                }
                ITIP20::changeTransferPolicyIdCall::SELECTOR => {
                    let c = frame.decode::<ITIP20::changeTransferPolicyIdCall>()?;
                    let announced = logs
                        .iter()
                        .filter(|log| log.address == token)
                        .filter_map(|log| TransferPolicyUpdate::decode_log_data(&log.data).ok())
                        .any(|e| e.updater == frame.caller && e.newPolicyId == c.newPolicyId);
                    let err = (!announced)
                        .then(|| "changeTransferPolicyId missing TransferPolicyUpdate".to_string());
                    ("changeTransferPolicyId", err)
                }
                ITIP20::setNextQuoteTokenCall::SELECTOR => {
                    let c = frame.decode::<ITIP20::setNextQuoteTokenCall>()?;
                    let announced = logs
                        .iter()
                        .filter(|log| log.address == token)
                        .filter_map(|log| NextQuoteTokenSet::decode_log_data(&log.data).ok())
                        .any(|e| e.updater == frame.caller && e.nextQuoteToken == c.newQuoteToken);
                    let err = if token == PATH_USD_ADDRESS {
                        Some("pathUSD accepted setNextQuoteToken".to_string())
                    } else if !is_tip20_prefix(c.newQuoteToken) {
                        Some(format!(
                            "setNextQuoteToken accepted non-TIP20 {}",
                            c.newQuoteToken
                        ))
                    } else if !announced {
                        Some("setNextQuoteToken missing NextQuoteTokenSet".to_string())
                    } else {
                        None
                    };
                    ("setNextQuoteToken", err)
                }
                ITIP20::completeQuoteTokenUpdateCall::SELECTOR => {
                    let announced = logs
                        .iter()
                        .filter(|log| log.address == token)
                        .filter_map(|log| QuoteTokenUpdate::decode_log_data(&log.data).ok())
                        .any(|e| e.updater == frame.caller);
                    let err = (!announced)
                        .then(|| "completeQuoteTokenUpdate missing QuoteTokenUpdate".to_string());
                    ("completeQuoteTokenUpdate", err)
                }
                _ => return None,
            };
            Some(TokenCall {
                function,
                caller: frame.caller,
                error,
            })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy_primitives::{Bytes, address};
    use invariants_core::{Effects, Outcome, Report, SlotChange};
    use std::{cell::RefCell, collections::BTreeMap};
    use tempo_contracts::precompiles::TIP_FEE_MANAGER_ADDRESS;
    use tempo_precompiles::storage::slot_keys;
    use test_case::test_case;

    use crate::{Ran, configurable_account::LeafChange, tx};

    const TOKEN: Address = address!("0x20C0000000000000000000000000000000000001");
    const ALICE: Address = address!("0x0000000000000000000000000000000000000a11");
    const BOB: Address = address!("0x0000000000000000000000000000000000000b0b");

    struct MemReader {
        storage: BTreeMap<(Address, U256), U256>,
        report: Report,
        spec: TempoHardfork,
    }

    struct NoViews;

    impl crate::Views for NoViews {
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

    impl Reader for MemReader {
        type Views = NoViews;
        fn after(&mut self) -> &mut NoViews {
            unreachable!()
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

    fn run_calls(
        spec: TempoHardfork,
        kind: TempoEvmKind,
        timestamp: u64,
        storage: BTreeMap<(Address, U256), U256>,
        effects: Effects<Ran>,
        keys: &tempo_precompiles::storage::slot_keys::SlotKeys,
    ) -> Report {
        let diff = Diff::new(effects, keys, |_| true);
        let mut reader = MemReader {
            storage,
            report: Report::default(),
            spec,
        };
        let scope = Scope {
            tokens: &[TOKEN],
            holders: &[],
            beneficiary: Address::ZERO,
            timestamp: U256::from(timestamp),
            chain_id: 42431,
            spec,
            kind,
            changed: &[],
            diff: Some(&diff),
            selected: &|_| true,
        };
        check(&mut reader, TOKEN, &diff, &scope);
        reader.report
    }

    #[test]
    fn allowance_replay_detects_overspend_and_infinite_mutation() {
        let handler = TIP20Token::from_address_unchecked(TOKEN);
        let keys = RefCell::default();
        let slot = slot_keys::record(&keys, || handler.allowances[ALICE][BOB].slot());
        let keys = keys.into_inner();
        let ret_true = Outcome::Return(Bytes::from(U256::from(1).to_be_bytes::<32>()));
        let call = ITIP20::transferFromCall {
            from: ALICE,
            to: BOB,
            amount: U256::from(10),
        };
        // Overspend: allowance 5 -> 0 on transferFrom of 10.
        let effects = Effects {
            changes: vec![SlotChange {
                address: TOKEN,
                slot,
                before: U256::from(5),
                after: U256::ZERO,
            }],
            logs: Vec::new(),
            calls: None,
            ran: Ran::Tx(tx::tests::tx(21_000, 21_000)),
        }
        .call(BOB, TOKEN, &call, ret_true.clone());
        let report = run_calls(
            TempoHardfork::T4,
            TempoEvmKind::L1,
            0,
            BTreeMap::new(),
            effects,
            &keys,
        );
        assert_eq!(report.counts[ALLOWANCE].fired, 1);

        // Infinite allowance mutated on transferFrom.
        let effects = Effects {
            changes: vec![SlotChange {
                address: TOKEN,
                slot,
                before: U256::MAX,
                after: U256::MAX - U256::from(10),
            }],
            logs: Vec::new(),
            calls: None,
            ran: Ran::Tx(tx::tests::tx(21_000, 21_000)),
        }
        .call(BOB, TOKEN, &call, ret_true);
        let report = run_calls(
            TempoHardfork::T4,
            TempoEvmKind::L1,
            0,
            BTreeMap::new(),
            effects,
            &keys,
        );
        assert_eq!(report.counts[ALLOWANCE].fired, 1);
    }

    #[test_case(100, 99 => 1 ; "expired deadline")]
    #[test_case(100, 200 => 1 ; "invalid signer")]
    fn permit_violation_fires(timestamp: u64, deadline: u64) -> u64 {
        let handler = TIP20Token::from_address_unchecked(TOKEN);
        let keys = RefCell::default();
        let nonce_slot = slot_keys::record(&keys, || handler.permit_nonces[ALICE].slot());
        let keys = keys.into_inner();
        let permit = ITIP20::permitCall {
            owner: ALICE,
            spender: BOB,
            value: U256::from(1),
            deadline: U256::from(deadline),
            v: 27,
            r: B256::repeat_byte(1),
            s: B256::repeat_byte(2),
        };
        let effects = Effects {
            changes: vec![SlotChange {
                address: TOKEN,
                slot: nonce_slot,
                before: U256::ZERO,
                after: U256::ONE,
            }],
            logs: Vec::new(),
            calls: None,
            ran: Ran::Tx(tx::tests::tx(21_000, 21_000)),
        }
        .call(BOB, TOKEN, &permit, Outcome::Return(Bytes::new()));
        let report = run_calls(
            TempoHardfork::T4,
            TempoEvmKind::L1,
            timestamp,
            BTreeMap::new(),
            effects,
            &keys,
        );
        report.counts[PERMIT].fired
    }

    #[test]
    fn paused_transfer_and_protected_burn_fire() {
        let handler = TIP20Token::from_address_unchecked(TOKEN);
        let storage = BTreeMap::from([((TOKEN, handler.paused.slot()), U256::ONE)]);
        let xfer = ITIP20::transferCall {
            to: BOB,
            amount: U256::ONE,
        };
        let burn = ITIP20::burnBlockedCall {
            from: TIP_FEE_MANAGER_ADDRESS,
            amount: U256::ONE,
        };
        let effects = Effects {
            changes: Vec::new(),
            logs: Vec::new(),
            calls: None,
            ran: Ran::Tx(tx::tests::tx(21_000, 21_000)),
        }
        .call(
            ALICE,
            TOKEN,
            &xfer,
            Outcome::Return(Bytes::from(U256::ONE.to_be_bytes::<32>())),
        )
        .call(ALICE, TOKEN, &burn, Outcome::Return(Bytes::new()));
        let keys = tempo_precompiles::storage::slot_keys::SlotKeys::default();
        let report = run_calls(
            TempoHardfork::T4,
            TempoEvmKind::L1,
            0,
            storage,
            effects,
            &keys,
        );
        assert_eq!(report.counts[PAUSE].fired, 1);
        assert_eq!(report.counts[PROTECTED_BURN].fired, 1);
        assert_eq!(report.counts[CALL].fired, 2);
    }

    #[test_case(TempoEvmKind::L1 => 1 ; "L1 requires MintRecipient")]
    #[test_case(TempoEvmKind::Zone => 0 ; "Zone uses Recipient from T13")]
    fn mint_policy_uses_exact_role_per_evm_kind(kind: TempoEvmKind) -> u64 {
        use tempo_contracts::precompiles::ITIP403Registry;
        use tempo_precompiles::{
            storage::{PrecompileStorageProvider, StorageCtx, hashmap::HashMapStorageProvider},
            tip403_registry::{ALLOW_ALL_POLICY_ID, REJECT_ALL_POLICY_ID, TIP403Registry},
        };

        let mut provider = HashMapStorageProvider::new_with_spec(1, TempoHardfork::T13);
        let policy_id = StorageCtx::enter(&mut provider, || {
            let mut registry = TIP403Registry::new();
            registry.initialize()?;
            let policy_id = registry.create_compound_policy(
                ALICE,
                ITIP403Registry::createCompoundPolicyCall {
                    senderPolicyId: ALLOW_ALL_POLICY_ID,
                    recipientPolicyId: ALLOW_ALL_POLICY_ID,
                    mintRecipientPolicyId: REJECT_ALL_POLICY_ID,
                },
            )?;
            registry.set_token_transfer_policy(TOKEN, policy_id)?;
            Ok::<_, tempo_precompiles::error::TempoPrecompileError>(policy_id)
        })
        .unwrap();
        let registry = TIP403Registry::new();
        let slots = [
            registry.token_transfer_policies[TOKEN].is_set.slot(),
            registry.token_transfer_policies[TOKEN].policy_id.slot(),
            registry.policy_records[policy_id].base.policy_type.slot(),
            registry.policy_records[policy_id]
                .compound
                .recipient_policy_id
                .slot(),
            registry.policy_records[policy_id]
                .compound
                .mint_recipient_policy_id
                .slot(),
        ];
        let storage: BTreeMap<(Address, U256), U256> = slots
            .into_iter()
            .map(|slot| {
                let val = provider.sload(TIP403_REGISTRY_ADDRESS, slot).unwrap();
                ((TIP403_REGISTRY_ADDRESS, slot), val)
            })
            .collect();
        let mint = ITIP20::mintCall {
            to: BOB,
            amount: U256::from(10),
        };
        let effects = Effects {
            changes: Vec::new(),
            logs: Vec::new(),
            calls: None,
            ran: Ran::Tx(tx::tests::tx(21_000, 21_000)),
        }
        .call(ALICE, TOKEN, &mint, Outcome::Return(Bytes::new()));
        let keys = tempo_precompiles::storage::slot_keys::SlotKeys::default();
        let report = run_calls(TempoHardfork::T13, kind, 0, storage, effects, &keys);
        assert_eq!(report.counts[POLICY].armed, 1);
        report.counts[POLICY].fired
    }

    #[test_case(TempoHardfork::T4, TempoEvmKind::L1, STABLECOIN_DEX_ADDRESS, U256::from(100), U256::from(60) => 0 ; "pre-T5 DEX finite spend")]
    #[test_case(TempoHardfork::T5, TempoEvmKind::L1, STABLECOIN_DEX_ADDRESS, U256::from(100), U256::from(60) => 1 ; "T5 DEX no longer spends allowance")]
    #[test_case(TempoHardfork::T15, TempoEvmKind::Zone, ZONE_OUTBOX_ADDRESS, U256::from(100), U256::from(60) => 0 ; "zone outbox finite spend")]
    #[test_case(TempoHardfork::T4, TempoEvmKind::L1, STABLECOIN_DEX_ADDRESS, U256::MAX, U256::MAX - U256::ONE => 1 ; "infinite allowance mutated")]
    #[test_case(TempoHardfork::T4, TempoEvmKind::L1, STABLECOIN_DEX_ADDRESS, U256::from(100), U256::from(120) => 1 ; "allowance increased without approve")]
    fn in_process_spender_allowance_bounds(
        spec: TempoHardfork,
        kind: TempoEvmKind,
        spender: Address,
        before: U256,
        after: U256,
    ) -> u64 {
        let handler = TIP20Token::from_address_unchecked(TOKEN);
        let keys = RefCell::default();
        let slot = slot_keys::record(&keys, || handler.allowances[ALICE][spender].slot());
        let keys = keys.into_inner();
        let dummy = ITIP20::pauseCall {};
        let effects = Effects {
            changes: vec![SlotChange {
                address: TOKEN,
                slot,
                before,
                after,
            }],
            logs: Vec::new(),
            calls: None,
            ran: Ran::Tx(tx::tests::tx(21_000, 21_000)),
        }
        .call(ALICE, spender, &dummy, Outcome::Return(Bytes::new()));
        let report = run_calls(spec, kind, 0, BTreeMap::new(), effects, &keys);
        report.counts[ALLOWANCE].fired
    }

    fn encode_string_storage(
        address: Address,
        base_slot: U256,
        value: &str,
    ) -> BTreeMap<(Address, U256), U256> {
        let mut storage = BTreeMap::new();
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
        storage
    }

    #[test]
    fn permit_verifies_signer_for_long_token_name() {
        let handler = TIP20Token::from_address_unchecked(TOKEN);
        let keys = RefCell::default();
        let nonce_slot = slot_keys::record(&keys, || handler.permit_nonces[ALICE].slot());
        let keys = keys.into_inner();
        let long_name = "T".repeat(5000);
        let storage = encode_string_storage(TOKEN, handler.name.base_slot(), &long_name);
        let permit = ITIP20::permitCall {
            owner: ALICE,
            spender: BOB,
            value: U256::from(1),
            deadline: U256::from(200),
            v: 27,
            r: B256::repeat_byte(1),
            s: B256::repeat_byte(2),
        };
        let effects = Effects {
            changes: vec![SlotChange {
                address: TOKEN,
                slot: nonce_slot,
                before: U256::ZERO,
                after: U256::ONE,
            }],
            logs: Vec::new(),
            calls: None,
            ran: Ran::Tx(tx::tests::tx(21_000, 21_000)),
        }
        .call(BOB, TOKEN, &permit, Outcome::Return(Bytes::new()));
        let report = run_calls(
            TempoHardfork::T4,
            TempoEvmKind::L1,
            100,
            storage,
            effects,
            &keys,
        );
        assert_eq!(report.counts[PERMIT].armed, 1);
        assert_eq!(report.counts[PERMIT].fired, 1);
    }

    #[test]
    fn policy_ignores_unrelated_tip403_events() {
        use tempo_contracts::precompiles::ITIP403Registry::{
            PolicyCreated, PolicyType, WhitelistUpdated,
        };

        let handler = TIP20Token::from_address_unchecked(TOKEN);
        // Policy 0 (REJECT_ALL) is immutable so unrelated TIP-403 events must not skip the check.
        let storage = BTreeMap::from([((TOKEN, handler.transfer_policy_id.slot()), U256::ZERO)]);
        let xfer = ITIP20::transferCall {
            to: BOB,
            amount: U256::ONE,
        };
        let created_log = Log::new_unchecked(
            TIP403_REGISTRY_ADDRESS,
            PolicyCreated {
                policyId: 5,
                updater: ALICE,
                policyType: PolicyType::WHITELIST,
            }
            .encode_topics()
            .into_iter()
            .map(|t| t.0)
            .collect(),
            PolicyCreated {
                policyId: 5,
                updater: ALICE,
                policyType: PolicyType::WHITELIST,
            }
            .encode_data()
            .into(),
        );
        let wl_log = Log::new_unchecked(
            TIP403_REGISTRY_ADDRESS,
            WhitelistUpdated {
                policyId: 5,
                updater: ALICE,
                account: ALICE,
                allowed: true,
            }
            .encode_topics()
            .into_iter()
            .map(|t| t.0)
            .collect(),
            WhitelistUpdated {
                policyId: 5,
                updater: ALICE,
                account: ALICE,
                allowed: true,
            }
            .encode_data()
            .into(),
        );
        let mut effects = Effects {
            changes: Vec::new(),
            logs: Vec::new(),
            calls: None,
            ran: Ran::Tx(tx::tests::tx(21_000, 21_000)),
        }
        .call(
            ALICE,
            TOKEN,
            &xfer,
            Outcome::Return(Bytes::from(U256::ONE.to_be_bytes::<32>())),
        );
        effects.logs.push(created_log);
        effects.logs.push(wl_log);
        let keys = tempo_precompiles::storage::slot_keys::SlotKeys::default();
        let report = run_calls(
            TempoHardfork::T4,
            TempoEvmKind::L1,
            0,
            storage,
            effects,
            &keys,
        );
        assert_eq!(report.counts[POLICY].armed, 1);
        assert_eq!(report.counts[POLICY].fired, 1);
    }

    #[test_case("" => 1 ; "announced logoURI not persisted")]
    #[test_case("https://example.com/other.png" => 1 ; "persisted logoURI differs from calldata")]
    #[test_case("https://example.com/logo.png" => 0 ; "persisted logoURI matches calldata")]
    fn set_logo_uri_verifies_stored_value(stored_uri: &str) -> u64 {
        let handler = TIP20Token::from_address_unchecked(TOKEN);
        let storage = encode_string_storage(TOKEN, handler.logo_uri.base_slot(), stored_uri);
        let requested = "https://example.com/logo.png".to_string();
        let call = ITIP20::setLogoURICall {
            newLogoURI: requested.clone(),
        };
        let event = LogoURIUpdated {
            updater: ALICE,
            newLogoURI: requested,
        };
        let log = Log::new_unchecked(
            TOKEN,
            event.encode_topics().into_iter().map(|t| t.0).collect(),
            event.encode_data().into(),
        );
        let mut effects = Effects {
            changes: Vec::new(),
            logs: Vec::new(),
            calls: None,
            ran: Ran::Tx(tx::tests::tx(21_000, 21_000)),
        }
        .call(ALICE, TOKEN, &call, Outcome::Return(Bytes::new()));
        effects.logs.push(log);
        effects.calls.as_mut().unwrap()[0].logs = 0..1;
        let keys = tempo_precompiles::storage::slot_keys::SlotKeys::default();
        let report = run_calls(
            TempoHardfork::T15,
            TempoEvmKind::L1,
            0,
            storage,
            effects,
            &keys,
        );
        assert_eq!(report.counts[CALL].armed, 1);
        report.counts[CALL].fired
    }
}
