//! TIP-1022 virtual addresses: master registration, resolution, TIP-20 forwarding,
//! TIP-403 policy-on-master enforcement and virtual rejection, and reward-recipient rejection.

use std::{
    collections::{BTreeMap, BTreeSet},
    fmt,
};

use alloy_primitives::{Address, B256, FixedBytes, U256, keccak256};
use alloy_sol_types::{SolCall, SolEvent, SolValue};
use invariants_core::Frame;
use tempo_contracts::precompiles::{
    IReceivePolicyGuard::{ClaimReceiptV1, TransferBlocked},
    ITIP20::{self, Approval, Mint, Transfer, TransferWithMemo},
    ITIP403Registry::{self, ReceivePolicyUpdated},
    RECEIVE_POLICY_GUARD_ADDRESS, TIP403_REGISTRY_ADDRESS,
};
use tempo_precompiles::{
    address_registry, storage::Mapping, tip20::TIP20Token, tip403_registry::TIP403Registry,
};
use tempo_primitives::{MasterId, TempoAddressExt, UserTag, is_tip20_prefix};

use crate::{
    model::{Reader, Scope},
    storage::{Change, Changed, Diff},
    tip20,
};

pub use tempo_contracts::precompiles::{
    ADDRESS_REGISTRY_ADDRESS,
    IAddressRegistry::{self, MasterRegistered},
};

mod checks;
pub mod probe;

pub use checks::{
    ALLOWANCE, CHECKS, FORWARD_CALL, MASTER_IMMUTABLE, MASTER_ZONE_DEPOSIT, POLICY_REJECT,
    REGISTER, REWARD_REJECT, REWARD_STORAGE, VIEW, ZERO_BALANCE,
};
pub use probe::{
    BLOCKED_MASTER, DECODE, POLICY_ON_MASTER, POLICY_PROBE, Probes, RESOLVE, REWARD_NOOP_PROBE,
    REWARD_REJECT_PROBE,
};

/// Sample user tag used to build a virtual address for a registered master in view probes.
const SAMPLE_TAG: UserTag = FixedBytes::new([0x01, 0x02, 0x03, 0x04, 0x05, 0x06]);

/// Checks TIP-1022 virtual-address invariants on what the step wrote, called and logged,
/// and probes registry views, policy rejection and blocked-master transfers when relevant.
pub(crate) fn check<R: Reader>(reader: &mut R, scope: &Scope<'_>) {
    let Some(diff) = scope.diff else {
        return;
    };
    let flows = Flows::read(reader, diff);
    reader.run(CHECKS, &flows);

    let active = diff.touched(ADDRESS_REGISTRY_ADDRESS)
        || diff.calls_to(ADDRESS_REGISTRY_ADDRESS).next().is_some()
        || !flows.forward_calls.is_empty()
        || !flows.virtual_balances.is_empty()
        || !flows.policy_ops.is_empty();
    if !active {
        return;
    }

    let masters_slot = master_addresses();
    let mut masters: BTreeMap<MasterId, Address> = BTreeMap::new();
    let mut virtuals: BTreeMap<Address, Option<Address>> = BTreeMap::new();
    let mut non_virtuals: BTreeSet<Address> = BTreeSet::new();

    for w in &flows.registrations {
        if !w.change.after.is_zero() {
            masters.insert(w.master_id, w.change.after);
            virtuals.insert(
                Address::new_virtual(w.master_id, SAMPLE_TAG),
                Some(w.change.after),
            );
            non_virtuals.insert(w.change.after);
        }
    }
    for call in &flows.forward_calls {
        if let Some((mid, _)) = call.to.decode_virtual() {
            let stored = masters.get(&mid).copied().or(call.master);
            virtuals.insert(call.to, stored);
            if let Some(m) = stored.filter(|m| !m.is_zero()) {
                masters.insert(mid, m);
                non_virtuals.insert(m);
            }
        }
        if !call.caller.is_virtual() && !call.caller.is_zero() {
            non_virtuals.insert(call.caller);
        }
    }
    for b in &flows.virtual_balances {
        if let Some((mid, _)) = b.virtual_addr.decode_virtual() {
            virtuals.entry(b.virtual_addr).or_insert_with(|| {
                masters
                    .get(&mid)
                    .copied()
                    .or_else(|| reader.read(&masters_slot[mid]))
            });
        }
    }

    let masters: Vec<_> = masters.into_iter().collect();
    let virtuals: Vec<_> = virtuals.into_iter().collect();
    let non_virtuals: Vec<_> = non_virtuals.into_iter().collect();

    let mut tokens: Vec<Address> = diff
        .contracts()
        .filter(|&c| is_tip20_prefix(c))
        .chain(flows.forward_calls.iter().map(|c| c.token))
        .chain(scope.tokens.iter().copied())
        .collect();
    tokens.sort_unstable();
    tokens.dedup();

    // Policy authorization views are only exact when TIP-403 and the token's policy ID stood still.
    let tip403_quiet = !diff.touched(TIP403_REGISTRY_ADDRESS)
        && diff
            .logs
            .iter()
            .all(|l| l.address != TIP403_REGISTRY_ADDRESS);
    let mut forward_auth: Vec<_> = if tip403_quiet {
        flows
            .forward_calls
            .iter()
            .filter_map(|call| {
                let master = call.master.filter(|m| !m.is_zero())?;
                TIP20Token::from_address_unchecked(call.token)
                    .transfer_policy_id
                    .changed(diff)
                    .is_none()
                    .then_some(probe::ForwardAuthInput {
                        token: call.token,
                        master,
                        is_mint: call.is_mint,
                    })
            })
            .collect()
    } else {
        Vec::new()
    };
    forward_auth.sort_unstable();
    forward_auth.dedup();

    reader.probe::<Probes>(
        probe::At {
            masters: &masters,
            virtuals: &virtuals,
            non_virtuals: &non_virtuals,
            tokens: &tokens,
            holders: scope.holders,
            forward_auth: &forward_auth,
        },
        ADDRESS_REGISTRY_ADDRESS,
        VIEW,
    );
}

/// Storage mapping for `AddressRegistry.data[masterId].master_address` (packed at slot offset 0).
fn master_addresses() -> Mapping<MasterId, Address> {
    Mapping::new(address_registry::slots::DATA, ADDRESS_REGISTRY_ADDRESS)
}

/// Everything a step did that touches TIP-1022 virtual addresses, registry, policies or rewards.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Flows {
    pub(super) registrations: Vec<MasterWrite>,
    pub(super) master_events: Vec<MasterRegistered>,
    pub(super) register_calls: Option<Vec<RegisterCall>>,
    pub(super) virtual_balances: Vec<VirtualBalance>,
    pub(super) forward_calls: Vec<ForwardCall>,
    pub(super) allowances: Vec<AllowanceReplay>,
    pub(super) policy_ops: Vec<PolicyOp>,
    pub(super) reward_writes: Vec<RewardWrite>,
    pub(super) reward_calls: Vec<RewardCall>,
}

impl Flows {
    /// Builds [`Flows`] from `diff` and pre/post state read through `reader`.
    pub(crate) fn read<R: Reader>(reader: &mut R, diff: &Diff) -> Self {
        let masters = master_addresses();
        let registrations = masters
            .changed(diff)
            .into_iter()
            .filter_map(|(master_id, slot)| {
                Some(MasterWrite {
                    master_id,
                    change: slot.changed(diff)?,
                })
            })
            .collect();

        // Index MasterRegistered logs once with their log index for fast per-call lookup.
        let reg_logs: Vec<(usize, MasterRegistered)> = diff
            .logs
            .iter()
            .enumerate()
            .filter(|(_, log)| log.address == ADDRESS_REGISTRY_ADDRESS)
            .filter_map(|(i, log)| Some((i, MasterRegistered::decode_log_data(&log.data).ok()?)))
            .collect();
        let master_events = reg_logs.iter().map(|(_, e)| e.clone()).collect();

        let register_calls = diff.calls.as_ref().map(|_| {
            diff.calls_to(ADDRESS_REGISTRY_ADDRESS)
                .filter(|f| f.committed)
                .filter_map(|frame| {
                    let call: IAddressRegistry::registerVirtualMasterCall = frame.decode()?;
                    let derived = MasterId::from_slice(
                        &keccak256((frame.caller, call.salt).abi_encode_packed())[4..8],
                    );
                    let slot = &masters[derived];
                    let had_master_before = slot
                        .changed(diff)
                        .map(|c| !c.before.is_zero())
                        .or_else(|| reader.read(slot).map(|m| !m.is_zero()));
                    let events = reg_logs
                        .iter()
                        .filter(|(i, _)| frame.logs.contains(i))
                        .map(|(_, e)| e.clone())
                        .collect();
                    Some(RegisterCall {
                        caller: frame.caller,
                        salt: call.salt,
                        returned: frame
                            .outcome
                            .returns::<IAddressRegistry::registerVirtualMasterCall>(),
                        events,
                        had_master_before,
                    })
                })
                .collect()
        });

        let mut virtual_balances: BTreeMap<(Address, Address), Change<U256>> = BTreeMap::new();
        let mut reward_writes = Vec::new();
        for token_addr in diff.contracts().filter(|&c| is_tip20_prefix(c)) {
            let token = TIP20Token::from_address_unchecked(token_addr);
            for (holder, slot) in token.balances.changed(diff) {
                if holder.is_virtual()
                    && let Some(change) = slot.changed(diff)
                {
                    virtual_balances.insert((token_addr, holder), change);
                }
            }
            for (account, info) in token.user_reward_info.changed(diff) {
                if let Some(change) = info.reward_recipient.changed(diff) {
                    reward_writes.push(RewardWrite {
                        token: token_addr,
                        account,
                        after: change.after,
                    });
                }
            }
        }

        let mut forward_calls = Vec::new();
        let mut allowance_keys: BTreeSet<(Address, Address, Address)> = BTreeSet::new();
        let mut reward_calls = Vec::new();

        if let Some(frames) = &diff.calls {
            for frame in frames
                .iter()
                .filter(|f| f.committed && is_tip20_prefix(f.target) && f.enters(f.target))
            {
                if let Some(call) = decode_forward_call(reader, diff, &masters, &reg_logs, frame) {
                    if call.is_transfer_from {
                        allowance_keys.insert((call.token, call.from, call.caller));
                    }
                    virtual_balances
                        .entry((call.token, call.to))
                        .or_insert_with(|| {
                            let bal = reader
                                .read(
                                    &TIP20Token::from_address_unchecked(call.token).balances
                                        [call.to],
                                )
                                .unwrap_or(U256::ZERO);
                            Change {
                                before: bal,
                                after: bal,
                            }
                        });
                    forward_calls.push(call);
                } else if let Some(call) = frame.decode::<ITIP20::setRewardRecipientCall>() {
                    reward_calls.push(RewardCall {
                        token: frame.target,
                        caller: frame.caller,
                        recipient: call.recipient,
                        logs: diff.logs_of(frame).len(),
                    });
                }
            }
        }

        Self {
            registrations,
            master_events,
            register_calls,
            virtual_balances: virtual_balances
                .into_iter()
                .map(|((token, virtual_addr), change)| VirtualBalance {
                    token,
                    virtual_addr,
                    change,
                })
                .collect(),
            forward_calls,
            allowances: read_allowances(reader, diff, &allowance_keys),
            policy_ops: read_policy_ops(diff),
            reward_writes,
            reward_calls,
        }
    }
}

impl fmt::Display for Flows {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{} registrations, {} virtual forwards",
            self.registrations.len(),
            self.forward_calls.len()
        )
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct MasterWrite {
    pub(super) master_id: MasterId,
    pub(super) change: Change<Address>,
}

impl fmt::Display for MasterWrite {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "masterId {}", self.master_id)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct RegisterCall {
    pub(super) caller: Address,
    pub(super) salt: B256,
    pub(super) returned: Option<MasterId>,
    pub(super) events: Vec<MasterRegistered>,
    pub(super) had_master_before: Option<bool>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct VirtualBalance {
    pub(super) token: Address,
    pub(super) virtual_addr: Address,
    pub(super) change: Change<U256>,
}

impl fmt::Display for VirtualBalance {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} on {}", self.virtual_addr, self.token)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct ForwardCall {
    pub(super) token: Address,
    pub(super) caller: Address,
    pub(super) from: Address,
    pub(super) to: Address,
    pub(super) amount: U256,
    pub(super) memo: Option<B256>,
    pub(super) is_mint: bool,
    pub(super) is_transfer_from: bool,
    pub(super) expects_bool: bool,
    pub(super) master: Option<Address>,
    pub(super) returned_bool: Option<bool>,
    pub(super) token_events: Vec<TokenEvent>,
    pub(super) blocked: Vec<BlockedEvent>,
}

impl fmt::Display for ForwardCall {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} -> {} on {}", self.caller, self.to, self.token)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum TokenEvent {
    Transfer {
        from: Address,
        to: Address,
        amount: U256,
    },
    TransferWithMemo {
        from: Address,
        to: Address,
        amount: U256,
        memo: B256,
    },
    Mint {
        to: Address,
        amount: U256,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct BlockedEvent {
    pub(super) token: Address,
    pub(super) receiver: Address,
    pub(super) amount: U256,
    pub(super) originator: Address,
    pub(super) recipient: Address,
    pub(super) memo: B256,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct AllowanceReplay {
    pub(super) token: Address,
    pub(super) owner: Address,
    pub(super) spender: Address,
    pub(super) before: Option<U256>,
    pub(super) after: Option<U256>,
    pub(super) ops: Vec<AllowanceOp>,
}

impl fmt::Display for AllowanceReplay {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "allowance({}, {}) on {}",
            self.owner, self.spender, self.token
        )
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum AllowanceOp {
    Approval(U256),
    Spend(U256),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct PolicyOp {
    pub(super) op: &'static str,
    pub(super) addr: Address,
}

impl fmt::Display for PolicyOp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}({})", self.op, self.addr)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct RewardWrite {
    pub(super) token: Address,
    pub(super) account: Address,
    pub(super) after: Address,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct RewardCall {
    pub(super) token: Address,
    pub(super) caller: Address,
    pub(super) recipient: Address,
    pub(super) logs: usize,
}

impl fmt::Display for RewardCall {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{} setRewardRecipient({}) on {}",
            self.caller, self.recipient, self.token
        )
    }
}

/// Decodes a committed TIP-20 frame targeting a virtual recipient, if any.
fn decode_forward_call<R: Reader>(
    reader: &mut R,
    diff: &Diff,
    masters: &Mapping<MasterId, Address>,
    reg_logs: &[(usize, MasterRegistered)],
    frame: &Frame,
) -> Option<ForwardCall> {
    let mut call = match <[u8; 4]>::try_from(frame.input.get(..4)?).ok()? {
        ITIP20::transferCall::SELECTOR => {
            let c: ITIP20::transferCall = frame.decode()?;
            ForwardCall::new(frame, frame.caller, c.to, c.amount, None)
                .with_bool(frame.outcome.returns::<ITIP20::transferCall>())
        }
        ITIP20::transferWithMemoCall::SELECTOR => {
            let c: ITIP20::transferWithMemoCall = frame.decode()?;
            ForwardCall::new(frame, frame.caller, c.to, c.amount, Some(c.memo))
        }
        ITIP20::transferFromCall::SELECTOR => {
            let c: ITIP20::transferFromCall = frame.decode()?;
            let mut fc = ForwardCall::new(frame, c.from, c.to, c.amount, None)
                .with_bool(frame.outcome.returns::<ITIP20::transferFromCall>());
            fc.is_transfer_from = true;
            fc
        }
        ITIP20::transferFromWithMemoCall::SELECTOR => {
            let c: ITIP20::transferFromWithMemoCall = frame.decode()?;
            let mut fc = ForwardCall::new(frame, c.from, c.to, c.amount, Some(c.memo))
                .with_bool(frame.outcome.returns::<ITIP20::transferFromWithMemoCall>());
            fc.is_transfer_from = true;
            fc
        }
        ITIP20::mintCall::SELECTOR => {
            let c: ITIP20::mintCall = frame.decode()?;
            let mut fc = ForwardCall::new(frame, Address::ZERO, c.to, c.amount, None);
            fc.is_mint = true;
            fc
        }
        ITIP20::mintWithMemoCall::SELECTOR => {
            let c: ITIP20::mintWithMemoCall = frame.decode()?;
            let mut fc = ForwardCall::new(frame, Address::ZERO, c.to, c.amount, Some(c.memo));
            fc.is_mint = true;
            fc
        }
        _ => return None,
    };

    let (master_id, _) = call.to.decode_virtual()?;

    // Resolve master at call entry: prior MasterRegistered in this step, else pre-step storage.
    call.master = reg_logs
        .iter()
        .take_while(|(i, _)| *i < frame.logs.start)
        .filter(|(_, e)| e.masterId == master_id)
        .last()
        .map(|(_, e)| e.masterAddress)
        .or_else(|| {
            let slot = &masters[master_id];
            slot.changed(diff)
                .map(|c| c.before)
                .or_else(|| reader.read(slot))
        });

    for log in diff.logs_of(frame) {
        if log.address == frame.target {
            if let Some(Transfer { from, to, amount }) = tip20::transfer(&log.data) {
                call.token_events
                    .push(TokenEvent::Transfer { from, to, amount });
            } else if let Ok(TransferWithMemo {
                from,
                to,
                amount,
                memo,
            }) = TransferWithMemo::decode_log_data(&log.data)
            {
                call.token_events.push(TokenEvent::TransferWithMemo {
                    from,
                    to,
                    amount,
                    memo,
                });
            } else if let Ok(Mint { to, amount }) = Mint::decode_log_data(&log.data) {
                call.token_events.push(TokenEvent::Mint { to, amount });
            }
        } else if log.address == RECEIVE_POLICY_GUARD_ADDRESS
            && let Ok(ev) = TransferBlocked::decode_log_data(&log.data)
            && let Ok(receipt) = ClaimReceiptV1::abi_decode(&ev.receipt)
        {
            call.blocked.push(BlockedEvent {
                token: ev.token,
                receiver: ev.receiver,
                amount: ev.amount,
                originator: receipt.originator,
                recipient: receipt.recipient,
                memo: receipt.memo,
            });
        }
    }

    Some(call)
}

impl ForwardCall {
    fn new(frame: &Frame, from: Address, to: Address, amount: U256, memo: Option<B256>) -> Self {
        Self {
            token: frame.target,
            caller: frame.caller,
            from,
            to,
            amount,
            memo,
            is_mint: false,
            is_transfer_from: false,
            expects_bool: false,
            master: None,
            returned_bool: None,
            token_events: Vec::new(),
            blocked: Vec::new(),
        }
    }

    fn with_bool(mut self, returned: Option<bool>) -> Self {
        self.expects_bool = true;
        self.returned_bool = returned;
        self
    }
}

/// Builds allowance replays for every `(token, owner, spender)` with a virtual `transferFrom*`.
fn read_allowances<R: Reader>(
    reader: &mut R,
    diff: &Diff,
    keys: &BTreeSet<(Address, Address, Address)>,
) -> Vec<AllowanceReplay> {
    if keys.is_empty() {
        return Vec::new();
    }
    let mut ops_by_key: BTreeMap<_, Vec<_>> = BTreeMap::new();

    for (i, log) in diff.logs.iter().enumerate() {
        if let Ok(Approval {
            owner,
            spender,
            amount,
        }) = Approval::decode_log_data(&log.data)
            && keys.contains(&(log.address, owner, spender))
        {
            ops_by_key
                .entry((log.address, owner, spender))
                .or_default()
                .push((i, 0, AllowanceOp::Approval(amount)));
        }
    }
    if let Some(frames) = &diff.calls {
        for frame in frames
            .iter()
            .filter(|f| f.committed && is_tip20_prefix(f.target) && f.enters(f.target))
        {
            let decoded = match frame
                .input
                .get(..4)
                .and_then(|s| <[u8; 4]>::try_from(s).ok())
            {
                Some(ITIP20::transferFromCall::SELECTOR) => frame
                    .decode::<ITIP20::transferFromCall>()
                    .map(|c| (c.from, c.amount)),
                Some(ITIP20::transferFromWithMemoCall::SELECTOR) => frame
                    .decode::<ITIP20::transferFromWithMemoCall>()
                    .map(|c| (c.from, c.amount)),
                _ => None,
            };
            if let Some((owner, amount)) = decoded
                && keys.contains(&(frame.target, owner, frame.caller))
            {
                ops_by_key
                    .entry((frame.target, owner, frame.caller))
                    .or_default()
                    .push((frame.logs.start, 1, AllowanceOp::Spend(amount)));
            }
        }
    }

    keys.iter()
        .map(|&(token, owner, spender)| {
            let slot = &TIP20Token::from_address_unchecked(token).allowances[owner][spender];
            let (before, after) = match slot.changed(diff) {
                Some(c) => (Some(c.before), Some(c.after)),
                None => {
                    let cur = reader.read(slot);
                    (cur, cur)
                }
            };
            let mut timed = ops_by_key
                .remove(&(token, owner, spender))
                .unwrap_or_default();
            timed.sort_by_key(|&(pos, order, _)| (pos, order));
            AllowanceReplay {
                token,
                owner,
                spender,
                before,
                after,
                ops: timed.into_iter().map(|(_, _, op)| op).collect(),
            }
        })
        .collect()
}

/// Reads TIP-403 policy storage writes, receive-policy events and committed configuration calls.
fn read_policy_ops(diff: &Diff) -> Vec<PolicyOp> {
    let mut ops = Vec::new();
    for (_, members) in TIP403Registry::new().policy_set.changed(diff) {
        for (addr, slot) in members.changed(diff) {
            if slot.changed(diff).is_some() {
                ops.push(PolicyOp {
                    op: "policy_set",
                    addr,
                });
            }
        }
    }
    for ev in diff.events::<ReceivePolicyUpdated>(TIP403_REGISTRY_ADDRESS) {
        let addr = if ev.account.is_virtual() {
            ev.account
        } else {
            ev.recoveryAuthority
        };
        ops.push(PolicyOp {
            op: "ReceivePolicyUpdated",
            addr,
        });
    }
    for frame in diff
        .calls_to(TIP403_REGISTRY_ADDRESS)
        .filter(|f| f.committed)
    {
        let op = match frame
            .input
            .get(..4)
            .and_then(|s| <[u8; 4]>::try_from(s).ok())
        {
            Some(ITIP403Registry::createPolicyWithAccountsCall::SELECTOR) => frame
                .decode::<ITIP403Registry::createPolicyWithAccountsCall>()
                .map(|c| {
                    let addr = c
                        .accounts
                        .into_iter()
                        .find(Address::is_virtual)
                        .unwrap_or(Address::ZERO);
                    ("createPolicyWithAccounts", addr)
                }),
            Some(ITIP403Registry::modifyPolicyWhitelistCall::SELECTOR) => frame
                .decode::<ITIP403Registry::modifyPolicyWhitelistCall>()
                .map(|c| ("modifyPolicyWhitelist", c.account)),
            Some(ITIP403Registry::modifyPolicyBlacklistCall::SELECTOR) => frame
                .decode::<ITIP403Registry::modifyPolicyBlacklistCall>()
                .map(|c| ("modifyPolicyBlacklist", c.account)),
            Some(ITIP403Registry::setReceivePolicyCall::SELECTOR) => frame
                .decode::<ITIP403Registry::setReceivePolicyCall>()
                .map(|c| {
                    let addr = if frame.caller.is_virtual() {
                        frame.caller
                    } else {
                        c.recoveryAuthority
                    };
                    ("setReceivePolicy", addr)
                }),
            _ => None,
        };
        if let Some((op, addr)) = op {
            ops.push(PolicyOp { op, addr });
        }
    }
    ops
}

#[cfg(test)]
mod tests {
    use super::*;

    use alloy_primitives::{address, b256, fixed_bytes};
    use invariants_core::Report;
    use tempo_contracts::zones::ZoneDepositAddress;
    use test_case::test_case;

    use crate::TempoHardfork;

    const TOKEN: Address = address!("0x20C0000000000000000000000000000000000001");
    const MASTER: Address = address!("0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266");
    const SENDER: Address = address!("0x000000000000000000000000000000000000a11c");
    const SPENDER: Address = address!("0x000000000000000000000000000000000000b0b0");
    const VALID_SALT: B256 =
        b256!("00000000000000000000000000000000000000000000000000000000abf52baf");

    fn master_id() -> MasterId {
        MasterId::from_slice(&keccak256((MASTER, VALID_SALT).abi_encode_packed())[4..8])
    }

    fn vaddr() -> Address {
        Address::new_virtual(master_id(), fixed_bytes!("010203040506"))
    }

    fn run_checks<C>(
        checks: &[crate::Check<C>],
        ctx: &C,
        id: &str,
        spec: TempoHardfork,
    ) -> (u64, u64) {
        let mut report = Report::default();
        report.run(checks, ctx, Some(&spec));
        let counts = report.counts.get(id).copied().unwrap_or_default();
        (counts.armed, counts.fired)
    }

    #[test_case(Address::ZERO, MASTER => (1, 0) ; "fresh")]
    #[test_case(SENDER, MASTER => (1, 1) ; "overwrite")]
    #[test_case(Address::ZERO, vaddr() => (1, 1) ; "virtual master")]
    #[test_case(Address::ZERO, TOKEN => (1, 1) ; "tip20 master")]
    fn master_immutable_check(before: Address, after: Address) -> (u64, u64) {
        let flows = Flows {
            registrations: vec![MasterWrite {
                master_id: master_id(),
                change: Change { before, after },
            }],
            ..Default::default()
        };
        run_checks(CHECKS, &flows, MASTER_IMMUTABLE, TempoHardfork::T3)
    }

    #[test]
    fn master_zone_deposit_check_applies_from_t15() {
        let deposit = ZoneDepositAddress {
            zone_id: 1,
            version: 0,
            ciphertext: fixed_bytes!("010203040506"),
        }
        .encode();
        let flows = Flows {
            registrations: vec![MasterWrite {
                master_id: master_id(),
                change: Change {
                    before: Address::ZERO,
                    after: deposit,
                },
            }],
            ..Default::default()
        };
        assert_eq!(
            run_checks(CHECKS, &flows, MASTER_ZONE_DEPOSIT, TempoHardfork::T14),
            (0, 0)
        );
        assert_eq!(
            run_checks(CHECKS, &flows, MASTER_ZONE_DEPOSIT, TempoHardfork::T15),
            (1, 1)
        );
    }

    #[test_case(VALID_SALT, Some(master_id()), false, true => (1, 0) ; "valid")]
    #[test_case(B256::ZERO, Some(master_id()), false, true => (1, 1) ; "bad pow")]
    #[test_case(VALID_SALT, Some(MasterId::ZERO), false, true => (1, 1) ; "wrong return")]
    #[test_case(VALID_SALT, Some(master_id()), true, true => (1, 1) ; "collision")]
    #[test_case(VALID_SALT, Some(master_id()), false, false => (1, 1) ; "missing event")]
    fn register_check(
        salt: B256,
        returned: Option<MasterId>,
        had_master_before: bool,
        with_event: bool,
    ) -> (u64, u64) {
        let mid = master_id();
        let events: Vec<_> = with_event
            .then_some(MasterRegistered {
                masterId: mid,
                masterAddress: MASTER,
            })
            .into_iter()
            .collect();
        let flows = Flows {
            registrations: vec![MasterWrite {
                master_id: mid,
                change: Change {
                    before: Address::ZERO,
                    after: MASTER,
                },
            }],
            master_events: events.clone(),
            register_calls: Some(vec![RegisterCall {
                caller: MASTER,
                salt,
                returned,
                events,
                had_master_before: Some(had_master_before),
            }]),
            ..Default::default()
        };
        run_checks(CHECKS, &flows, REGISTER, TempoHardfork::T3)
    }

    #[test]
    fn negative_forward_policy_allowance_and_reward_checks() {
        let v = vaddr();
        let amt = U256::from(50);
        let bad_unreg = ForwardCall {
            token: TOKEN,
            caller: SENDER,
            from: SENDER,
            to: v,
            amount: amt,
            memo: None,
            is_mint: false,
            is_transfer_from: false,
            expects_bool: true,
            master: Some(Address::ZERO),
            returned_bool: Some(true),
            token_events: Vec::new(),
            blocked: Vec::new(),
        };
        let mut missing_hop = bad_unreg.clone();
        missing_hop.master = Some(MASTER);
        missing_hop.token_events = vec![TokenEvent::Transfer {
            from: SENDER,
            to: v,
            amount: amt,
        }];
        let flows = Flows {
            virtual_balances: vec![VirtualBalance {
                token: TOKEN,
                virtual_addr: v,
                change: Change {
                    before: U256::ZERO,
                    after: amt,
                },
            }],
            forward_calls: vec![bad_unreg, missing_hop],
            allowances: vec![
                AllowanceReplay {
                    token: TOKEN,
                    owner: SENDER,
                    spender: SPENDER,
                    before: Some(U256::from(100)),
                    after: Some(U256::from(100)),
                    ops: vec![AllowanceOp::Spend(amt)],
                },
                AllowanceReplay {
                    token: TOKEN,
                    owner: SENDER,
                    spender: SPENDER,
                    before: Some(U256::MAX),
                    after: Some(U256::MAX - amt),
                    ops: vec![AllowanceOp::Spend(amt)],
                },
            ],
            policy_ops: vec![
                PolicyOp {
                    op: "policy_set",
                    addr: SENDER,
                },
                PolicyOp {
                    op: "policy_set",
                    addr: v,
                },
            ],
            reward_calls: vec![RewardCall {
                token: TOKEN,
                caller: SENDER,
                recipient: v,
                logs: 0,
            }],
            ..Default::default()
        };
        assert_eq!(
            run_checks(CHECKS, &flows, ZERO_BALANCE, TempoHardfork::T3),
            (1, 1)
        );
        assert_eq!(
            run_checks(CHECKS, &flows, FORWARD_CALL, TempoHardfork::T3),
            (2, 2)
        );
        assert_eq!(
            run_checks(CHECKS, &flows, ALLOWANCE, TempoHardfork::T3),
            (2, 2)
        );
        assert_eq!(
            run_checks(CHECKS, &flows, POLICY_REJECT, TempoHardfork::T3),
            (2, 1)
        );
        assert_eq!(
            run_checks(CHECKS, &flows, REWARD_REJECT, TempoHardfork::T3),
            (1, 1)
        );
        assert_eq!(
            run_checks(CHECKS, &flows, REWARD_REJECT, TempoHardfork::T7),
            (0, 0)
        );
        assert_eq!(
            run_checks(CHECKS, &flows, REWARD_STORAGE, TempoHardfork::T7),
            (1, 0)
        );

        let probes = Probes {
            forward_auth: vec![
                probe::ForwardAuthCheck {
                    token: TOKEN,
                    master: MASTER,
                    authorized: Some(true),
                },
                probe::ForwardAuthCheck {
                    token: TOKEN,
                    master: SENDER,
                    authorized: Some(false),
                },
            ],
            ..Default::default()
        };
        assert_eq!(
            run_checks(probe::CHECKS, &probes, POLICY_ON_MASTER, TempoHardfork::T3),
            (2, 1)
        );
    }
}
