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
    ITIP403Registry, RECEIVE_POLICY_GUARD_ADDRESS, TIP403_REGISTRY_ADDRESS,
};
use tempo_precompiles::{
    address_registry::AddressRegistry, tip20::TIP20Token, tip403_registry::TIP403Registry,
};
use tempo_primitives::{MasterId, TempoAddressExt, UserTag, is_tip20_prefix};

use crate::{
    Batch,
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
    ALLOWANCE, CHECKS, FORWARD_CALL, MASTER_IMMUTABLE, POLICY_ON_MASTER, POLICY_REJECT, REGISTER,
    REWARD_REJECT, REWARD_STORAGE, VIEW, ZERO_BALANCE,
};
pub use probe::{
    BLOCKED_MASTER, DECODE, POLICY_PROBE, Probes, RESOLVE, REWARD_NOOP_PROBE, REWARD_REJECT_PROBE,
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

    let registry_activity = diff.touched(ADDRESS_REGISTRY_ADDRESS)
        || diff.calls_to(ADDRESS_REGISTRY_ADDRESS).next().is_some();
    let va_activity = !flows.forward_calls.is_empty() || !flows.virtual_balances.is_empty();
    let policy_activity = !flows.policy_ops.is_empty();
    if !registry_activity && !va_activity && !policy_activity {
        return;
    }

    let mut masters: BTreeMap<MasterId, Address> = BTreeMap::new();
    let mut virtuals: BTreeMap<Address, Option<Address>> = BTreeMap::new();
    let mut non_virtuals: BTreeSet<Address> = BTreeSet::new();

    for write in &flows.registrations {
        if !write.change.after.is_zero() {
            masters.insert(write.master_id, write.change.after);
            virtuals.insert(
                Address::new_virtual(write.master_id, SAMPLE_TAG),
                Some(write.change.after),
            );
            non_virtuals.insert(write.change.after);
        }
    }
    for call in &flows.forward_calls {
        let virtual_addr = call.to();
        if let Some((master_id, _)) = virtual_addr.decode_virtual() {
            let stored = reader.read(&AddressRegistry::new().data[master_id].master_address);
            virtuals.insert(virtual_addr, stored);
            if let Some(master) = stored.filter(|m| !m.is_zero()) {
                masters.insert(master_id, master);
                non_virtuals.insert(master);
            }
        }
        if !call.caller.is_virtual() && !call.caller.is_zero() {
            non_virtuals.insert(call.caller);
        }
    }
    for bal in &flows.virtual_balances {
        if let Some((master_id, _)) = bal.virtual_addr.decode_virtual() {
            virtuals.entry(bal.virtual_addr).or_insert_with(|| {
                reader.read(&AddressRegistry::new().data[master_id].master_address)
            });
        }
    }

    let masters_vec: Vec<(MasterId, Address)> = masters.into_iter().collect();
    let virtuals_vec: Vec<(Address, Option<Address>)> = virtuals.into_iter().collect();
    let non_virtuals_vec: Vec<Address> = non_virtuals.into_iter().collect();

    let mut touched_tokens: Vec<Address> = diff
        .contracts()
        .filter(|&c| is_tip20_prefix(c))
        .chain(flows.forward_calls.iter().map(|c| c.token))
        .chain(scope.tokens.iter().copied())
        .collect();
    touched_tokens.sort_unstable();
    touched_tokens.dedup();

    let at = probe::At {
        masters: &masters_vec,
        virtuals: &virtuals_vec,
        non_virtuals: &non_virtuals_vec,
        tokens: &touched_tokens,
        holders: scope.holders,
        probe_policy: registry_activity || va_activity || policy_activity,
    };
    reader.probe::<Probes>(at, ADDRESS_REGISTRY_ADDRESS, VIEW);
}

/// Everything a step did that touches TIP-1022 virtual addresses, registry, policies or rewards.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Flows {
    /// Registry master-address slot changes.
    pub registrations: Vec<MasterWrite>,
    /// `MasterRegistered` events emitted by the address registry.
    pub master_events: Vec<MasterRegistered>,
    /// Committed `registerVirtualMaster` calls when calls were traced.
    pub register_calls: Option<Vec<RegisterCall>>,
    /// Virtual-address TIP-20 balance changes (and unchanged entries targeted by forward calls).
    pub virtual_balances: Vec<VirtualBalance>,
    /// Committed TIP-20 transfers and mints targeting a virtual address.
    pub forward_calls: Vec<ForwardCall>,
    /// Allowance replays for `(token, owner, spender)` pairs with a virtual `transferFrom*`.
    pub allowances: Vec<AllowanceReplay>,
    /// TIP-403 policy storage writes and committed configuration calls.
    pub policy_ops: Vec<PolicyOp>,
    /// TIP-20 reward-recipient storage writes.
    pub reward_writes: Vec<RewardWrite>,
    /// Committed `setRewardRecipient` calls on TIP-20 tokens.
    pub reward_calls: Vec<RewardCall>,
}

impl Flows {
    /// Builds [`Flows`] from `diff` and pre/post state read through `reader`.
    pub(crate) fn read<R: Reader>(reader: &mut R, diff: &Diff) -> Self {
        let registry = AddressRegistry::new();
        let registrations: Vec<MasterWrite> = registry
            .data
            .changed(diff)
            .into_iter()
            .filter_map(|(master_id, entry)| {
                let change = entry.master_address.changed(diff)?;
                Some(MasterWrite { master_id, change })
            })
            .collect();
        let master_events = diff.events::<MasterRegistered>(ADDRESS_REGISTRY_ADDRESS);

        let register_calls = diff.calls.as_ref().map(|_| {
            diff.calls_to(ADDRESS_REGISTRY_ADDRESS)
                .filter(|frame| frame.committed)
                .filter_map(|frame| {
                    let call: IAddressRegistry::registerVirtualMasterCall = frame.decode()?;
                    let hash = keccak256((frame.caller, call.salt).abi_encode_packed());
                    let derived = MasterId::from_slice(&hash[4..8]);
                    let had_master_before = registry.data[derived]
                        .master_address
                        .changed(diff)
                        .map(|c| !c.before.is_zero())
                        .or_else(|| {
                            reader
                                .read(&registry.data[derived].master_address)
                                .map(|m| !m.is_zero())
                        });
                    let events = diff
                        .logs_of(frame)
                        .iter()
                        .filter(|log| log.address == ADDRESS_REGISTRY_ADDRESS)
                        .filter_map(|log| MasterRegistered::decode_log_data(&log.data).ok())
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

        let mut virtual_balances_map: BTreeMap<(Address, Address), Change<U256>> = BTreeMap::new();
        let mut reward_writes = Vec::new();
        for token_addr in diff.contracts().filter(|&c| is_tip20_prefix(c)) {
            let token = TIP20Token::from_address_unchecked(token_addr);
            for (holder, slot) in token.balances.changed(diff) {
                if holder.is_virtual()
                    && let Some(change) = slot.changed(diff)
                {
                    virtual_balances_map.insert((token_addr, holder), change);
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
        let mut virtual_allowance_keys: BTreeSet<(Address, Address, Address)> = BTreeSet::new();
        let mut reward_calls = Vec::new();

        if let Some(frames) = &diff.calls {
            for frame in frames
                .iter()
                .filter(|f| f.committed && is_tip20_prefix(f.target) && f.enters(f.target))
            {
                if let Some(call) = decode_forward_call(reader, diff, &registry, frame) {
                    if let ForwardKind::TransferFrom { from, .. }
                    | ForwardKind::TransferFromWithMemo { from, .. } = call.kind
                    {
                        virtual_allowance_keys.insert((call.token, from, call.caller));
                    }
                    let token_handler = TIP20Token::from_address_unchecked(call.token);
                    let v = call.to();
                    virtual_balances_map
                        .entry((call.token, v))
                        .or_insert_with(|| {
                            let bal = reader
                                .read(&token_handler.balances[v])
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

        // Check master authorization via views when TIP-403 and the token's policy ID did not move.
        if !forward_calls.is_empty() && !diff.touched(TIP403_REGISTRY_ADDRESS) {
            populate_master_authorization(reader, diff, &mut forward_calls);
        }

        let allowances = read_allowances(reader, diff, &virtual_allowance_keys);
        let policy_ops = read_policy_ops(diff);
        let virtual_balances = virtual_balances_map
            .into_iter()
            .map(|((token, virtual_addr), change)| VirtualBalance {
                token,
                virtual_addr,
                change,
            })
            .collect();

        Self {
            registrations,
            master_events,
            register_calls,
            virtual_balances,
            forward_calls,
            allowances,
            policy_ops,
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

/// A write to `AddressRegistry.data[master_id].master_address`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MasterWrite {
    /// Master ID slot written.
    pub master_id: MasterId,
    /// Master address before and after the step.
    pub change: Change<Address>,
}

impl fmt::Display for MasterWrite {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "masterId {}", self.master_id)
    }
}

/// A committed `registerVirtualMaster(salt)` call into the address registry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegisterCall {
    /// `msg.sender` of the registration.
    pub caller: Address,
    /// Salt passed to `registerVirtualMaster`.
    pub salt: B256,
    /// Returned `masterId`, `None` when return data did not decode.
    pub returned: Option<MasterId>,
    /// `MasterRegistered` events emitted by the call.
    pub events: Vec<MasterRegistered>,
    /// Whether the derived `masterId` already had a nonzero master before the step.
    pub had_master_before: Option<bool>,
}

/// A virtual address's TIP-20 balance before and after a step.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VirtualBalance {
    /// TIP-20 token address.
    pub token: Address,
    /// Virtual address.
    pub virtual_addr: Address,
    /// Stored balance before and after the step.
    pub change: Change<U256>,
}

impl fmt::Display for VirtualBalance {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} on {}", self.virtual_addr, self.token)
    }
}

/// A committed TIP-20 transfer or mint targeting a virtual address.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ForwardCall {
    /// TIP-20 token address.
    pub token: Address,
    /// Frame caller (`msg.sender`).
    pub caller: Address,
    /// Decoded call variant and arguments.
    pub kind: ForwardKind,
    /// Master registered for the virtual alias at call entry (`Address::ZERO` if unregistered).
    pub master: Option<Address>,
    /// Decoded boolean return value for `transfer`, `transferFrom` and `transferFromWithMemo`.
    pub returned_bool: Option<bool>,
    /// Relevant TIP-20 events (`Transfer`, `TransferWithMemo`, `Mint`) emitted in the frame.
    pub token_events: Vec<TokenEvent>,
    /// `TransferBlocked` events emitted by the receive policy guard in the frame.
    pub blocked: Vec<BlockedEvent>,
    /// Whether the resolved master is authorized under the token's TIP-403 policy.
    pub master_authorized: Option<bool>,
}

impl fmt::Display for ForwardCall {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let name = match self.kind {
            ForwardKind::Transfer { .. } => "transfer",
            ForwardKind::TransferWithMemo { .. } => "transferWithMemo",
            ForwardKind::TransferFrom { .. } => "transferFrom",
            ForwardKind::TransferFromWithMemo { .. } => "transferFromWithMemo",
            ForwardKind::Mint { .. } => "mint",
            ForwardKind::MintWithMemo { .. } => "mintWithMemo",
        };
        write!(f, "{} called {name} on {}", self.caller, self.token)
    }
}

/// Variant of a committed TIP-20 call to a virtual recipient.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ForwardKind {
    Transfer {
        to: Address,
        amount: U256,
    },
    TransferWithMemo {
        to: Address,
        amount: U256,
        memo: B256,
    },
    TransferFrom {
        from: Address,
        to: Address,
        amount: U256,
    },
    TransferFromWithMemo {
        from: Address,
        to: Address,
        amount: U256,
        memo: B256,
    },
    Mint {
        to: Address,
        amount: U256,
    },
    MintWithMemo {
        to: Address,
        amount: U256,
        memo: B256,
    },
}

/// Relevant TIP-20 events used to judge virtual forwarding attribution and ordering.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TokenEvent {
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

/// Decoded TIP-1028 `TransferBlocked` event and its receipt fields.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BlockedEvent {
    /// Token guarded.
    pub token: Address,
    /// Resolved master recorded on the event.
    pub receiver: Address,
    /// Blocked amount.
    pub amount: U256,
    /// Originator recorded in the receipt.
    pub originator: Address,
    /// Addressed recipient (virtual alias) recorded in the receipt.
    pub recipient: Address,
    /// Memo recorded in the receipt.
    pub memo: B256,
}

/// Allowance replay for one `(token, owner, spender)` pair with a virtual `transferFrom*`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AllowanceReplay {
    /// TIP-20 token address.
    pub token: Address,
    /// Token owner.
    pub owner: Address,
    /// Approved spender.
    pub spender: Address,
    /// Allowance before the step.
    pub before: Option<U256>,
    /// Allowance after the step.
    pub after: Option<U256>,
    /// `Approval` events and `transferFrom*` spends in execution order.
    pub ops: Vec<AllowanceOp>,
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

/// One step in an allowance replay.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AllowanceOp {
    Approval(U256),
    Spend(U256),
}

/// A TIP-403 policy write or committed configuration call.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PolicyOp {
    SetWrite {
        policy_id: u64,
        account: Address,
    },
    ReceivePolicyWrite {
        account: Address,
        recovery: Address,
    },
    CreateWithAccounts {
        accounts: Vec<Address>,
    },
    ModifyPolicy {
        function: &'static str,
        account: Address,
    },
    SetReceivePolicy {
        caller: Address,
        recovery: Address,
    },
}

impl fmt::Display for PolicyOp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::SetWrite { policy_id, account } => {
                write!(f, "policy {policy_id} member {account}")
            }
            Self::ReceivePolicyWrite { account, .. } => write!(f, "receive policy for {account}"),
            Self::CreateWithAccounts { .. } => f.write_str("createPolicyWithAccounts"),
            Self::ModifyPolicy { function, account } => write!(f, "{function}({account})"),
            Self::SetReceivePolicy { caller, .. } => write!(f, "setReceivePolicy by {caller}"),
        }
    }
}

/// A write to `TIP20Token.user_reward_info[account].reward_recipient`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RewardWrite {
    /// TIP-20 token address.
    pub token: Address,
    /// Account whose reward recipient changed.
    pub account: Address,
    /// New stored reward recipient.
    pub after: Address,
}

/// A committed `setRewardRecipient` call into a TIP-20 token.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RewardCall {
    /// TIP-20 token address.
    pub token: Address,
    /// Caller who invoked `setRewardRecipient`.
    pub caller: Address,
    /// Requested reward recipient.
    pub recipient: Address,
    /// Number of logs emitted by the frame.
    pub logs: usize,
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
    registry: &AddressRegistry,
    frame: &Frame,
) -> Option<ForwardCall> {
    let selector: [u8; 4] = frame.input.get(..4)?.try_into().ok()?;
    let (kind, returned_bool) = match selector {
        ITIP20::transferCall::SELECTOR => {
            let c: ITIP20::transferCall = frame.decode()?;
            (
                ForwardKind::Transfer {
                    to: c.to,
                    amount: c.amount,
                },
                frame.outcome.returns::<ITIP20::transferCall>(),
            )
        }
        ITIP20::transferWithMemoCall::SELECTOR => {
            let c: ITIP20::transferWithMemoCall = frame.decode()?;
            (
                ForwardKind::TransferWithMemo {
                    to: c.to,
                    amount: c.amount,
                    memo: c.memo,
                },
                None,
            )
        }
        ITIP20::transferFromCall::SELECTOR => {
            let c: ITIP20::transferFromCall = frame.decode()?;
            (
                ForwardKind::TransferFrom {
                    from: c.from,
                    to: c.to,
                    amount: c.amount,
                },
                frame.outcome.returns::<ITIP20::transferFromCall>(),
            )
        }
        ITIP20::transferFromWithMemoCall::SELECTOR => {
            let c: ITIP20::transferFromWithMemoCall = frame.decode()?;
            (
                ForwardKind::TransferFromWithMemo {
                    from: c.from,
                    to: c.to,
                    amount: c.amount,
                    memo: c.memo,
                },
                frame.outcome.returns::<ITIP20::transferFromWithMemoCall>(),
            )
        }
        ITIP20::mintCall::SELECTOR => {
            let c: ITIP20::mintCall = frame.decode()?;
            (
                ForwardKind::Mint {
                    to: c.to,
                    amount: c.amount,
                },
                None,
            )
        }
        ITIP20::mintWithMemoCall::SELECTOR => {
            let c: ITIP20::mintWithMemoCall = frame.decode()?;
            (
                ForwardKind::MintWithMemo {
                    to: c.to,
                    amount: c.amount,
                    memo: c.memo,
                },
                None,
            )
        }
        _ => return None,
    };

    let virtual_addr = match kind {
        ForwardKind::Transfer { to, .. }
        | ForwardKind::TransferWithMemo { to, .. }
        | ForwardKind::TransferFrom { to, .. }
        | ForwardKind::TransferFromWithMemo { to, .. }
        | ForwardKind::Mint { to, .. }
        | ForwardKind::MintWithMemo { to, .. } => to,
    };
    let (master_id, _) = virtual_addr.decode_virtual()?;

    // Resolve master as of call entry: prior MasterRegistered in the step, else pre-step storage.
    let prior_logs = diff.logs.get(..frame.logs.start).unwrap_or_default();
    let master = prior_logs
        .iter()
        .filter(|log| log.address == ADDRESS_REGISTRY_ADDRESS)
        .filter_map(|log| MasterRegistered::decode_log_data(&log.data).ok())
        .filter(|e| e.masterId == master_id)
        .last()
        .map(|e| e.masterAddress)
        .or_else(|| {
            let slot = &registry.data[master_id].master_address;
            slot.changed(diff)
                .map(|c| c.before)
                .or_else(|| reader.read(slot))
        });

    let mut token_events = Vec::new();
    let mut blocked = Vec::new();
    for log in diff.logs_of(frame) {
        if log.address == frame.target {
            if let Some(Transfer { from, to, amount }) = tip20::transfer(&log.data) {
                token_events.push(TokenEvent::Transfer { from, to, amount });
            } else if let Ok(TransferWithMemo {
                from,
                to,
                amount,
                memo,
            }) = TransferWithMemo::decode_log_data(&log.data)
            {
                token_events.push(TokenEvent::TransferWithMemo {
                    from,
                    to,
                    amount,
                    memo,
                });
            } else if let Ok(Mint { to, amount }) = Mint::decode_log_data(&log.data) {
                token_events.push(TokenEvent::Mint { to, amount });
            }
        } else if log.address == RECEIVE_POLICY_GUARD_ADDRESS
            && let Ok(ev) = TransferBlocked::decode_log_data(&log.data)
            && let Ok(receipt) = ClaimReceiptV1::abi_decode(&ev.receipt)
        {
            blocked.push(BlockedEvent {
                token: ev.token,
                receiver: ev.receiver,
                amount: ev.amount,
                originator: receipt.originator,
                recipient: receipt.recipient,
                memo: receipt.memo,
            });
        }
    }

    Some(ForwardCall {
        token: frame.target,
        caller: frame.caller,
        kind,
        master,
        returned_bool,
        token_events,
        blocked,
        master_authorized: None,
    })
}

/// Populates `master_authorized` on each forward call whose token policy did not change in the step.
fn populate_master_authorization<R: Reader>(
    reader: &mut R,
    diff: &Diff,
    calls: &mut [ForwardCall],
) {
    let tokens: BTreeSet<Address> = calls
        .iter()
        .filter(|c| {
            c.master.is_some_and(|m| !m.is_zero())
                && TIP20Token::from_address_unchecked(c.token)
                    .transfer_policy_id
                    .changed(diff)
                    .is_none()
        })
        .map(|c| c.token)
        .collect();
    if tokens.is_empty() {
        return;
    }

    let mut batch = Batch::default();
    // Skip on zones where the address registry is not active.
    let reg_active = batch.push(
        None,
        ADDRESS_REGISTRY_ADDRESS,
        &IAddressRegistry::isVirtualAddressCall {
            addr: Address::ZERO,
        },
    );
    let policy_handles: Vec<_> = tokens
        .iter()
        .map(|&token| {
            (
                token,
                batch.push(None, token, &ITIP20::transferPolicyIdCall {}),
            )
        })
        .collect();
    let Ok(answers) = batch.run(reader.after()) else {
        return;
    };
    if answers.outcome(&reg_active).is_none() {
        return;
    }
    let policies: BTreeMap<Address, u64> = policy_handles
        .into_iter()
        .filter_map(|(token, h)| {
            Some((
                token,
                answers
                    .outcome(&h)?
                    .returns::<ITIP20::transferPolicyIdCall>()?,
            ))
        })
        .collect();

    let mut auth_batch = Batch::default();
    enum AuthHandle {
        Recipient(invariants_core::Handle<ITIP403Registry::isAuthorizedRecipientCall>),
        Mint(invariants_core::Handle<ITIP403Registry::isAuthorizedMintRecipientCall>),
    }
    let handles: Vec<_> = calls
        .iter()
        .enumerate()
        .filter_map(|(idx, call)| {
            let master = call.master.filter(|m| !m.is_zero())?;
            let &policy_id = policies.get(&call.token)?;
            let handle = if call.is_mint() {
                AuthHandle::Mint(auth_batch.push(
                    None,
                    TIP403_REGISTRY_ADDRESS,
                    &ITIP403Registry::isAuthorizedMintRecipientCall {
                        policyId: policy_id,
                        user: master,
                    },
                ))
            } else {
                AuthHandle::Recipient(auth_batch.push(
                    None,
                    TIP403_REGISTRY_ADDRESS,
                    &ITIP403Registry::isAuthorizedRecipientCall {
                        policyId: policy_id,
                        user: master,
                    },
                ))
            };
            Some((idx, handle))
        })
        .collect();
    if handles.is_empty() {
        return;
    }
    let Ok(auth_answers) = auth_batch.run(reader.after()) else {
        return;
    };
    for (idx, handle) in handles {
        calls[idx].master_authorized = match handle {
            AuthHandle::Recipient(h) => auth_answers
                .outcome(&h)
                .and_then(|o| o.returns::<ITIP403Registry::isAuthorizedRecipientCall>()),
            AuthHandle::Mint(h) => auth_answers
                .outcome(&h)
                .and_then(|o| o.returns::<ITIP403Registry::isAuthorizedMintRecipientCall>()),
        };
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
            let mut timed: Vec<(usize, u8, AllowanceOp)> = Vec::new();
            for (i, log) in diff.logs.iter().enumerate() {
                if log.address == token
                    && let Ok(Approval {
                        owner: o,
                        spender: s,
                        amount,
                    }) = Approval::decode_log_data(&log.data)
                    && (o, s) == (owner, spender)
                {
                    timed.push((i, 0, AllowanceOp::Approval(amount)));
                }
            }
            for frame in diff
                .calls_to(token)
                .filter(|f| f.committed && f.caller == spender)
            {
                let amount = frame
                    .decode::<ITIP20::transferFromCall>()
                    .filter(|c| c.from == owner)
                    .map(|c| c.amount)
                    .or_else(|| {
                        frame
                            .decode::<ITIP20::transferFromWithMemoCall>()
                            .filter(|c| c.from == owner)
                            .map(|c| c.amount)
                    });
                if let Some(amount) = amount {
                    timed.push((frame.logs.start, 1, AllowanceOp::Spend(amount)));
                }
            }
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

/// Reads TIP-403 policy storage writes and committed configuration calls.
fn read_policy_ops(diff: &Diff) -> Vec<PolicyOp> {
    let mut ops = Vec::new();
    let registry = TIP403Registry::new();
    for (policy_id, members) in registry.policy_set.changed(diff) {
        for (account, slot) in members.changed(diff) {
            if slot.changed(diff).is_some() {
                ops.push(PolicyOp::SetWrite { policy_id, account });
            }
        }
    }
    for (account, rp) in registry.receive_policies.changed(diff) {
        let recovery = rp
            .recovery_address
            .changed(diff)
            .map_or(Address::ZERO, |c| c.after);
        ops.push(PolicyOp::ReceivePolicyWrite { account, recovery });
    }
    for frame in diff
        .calls_to(TIP403_REGISTRY_ADDRESS)
        .filter(|f| f.committed)
    {
        let Some(selector): Option<[u8; 4]> = frame.input.get(..4).and_then(|s| s.try_into().ok())
        else {
            continue;
        };
        match selector {
            ITIP403Registry::createPolicyWithAccountsCall::SELECTOR => {
                if let Some(c) = frame.decode::<ITIP403Registry::createPolicyWithAccountsCall>() {
                    ops.push(PolicyOp::CreateWithAccounts {
                        accounts: c.accounts,
                    });
                }
            }
            ITIP403Registry::modifyPolicyWhitelistCall::SELECTOR => {
                if let Some(c) = frame.decode::<ITIP403Registry::modifyPolicyWhitelistCall>() {
                    ops.push(PolicyOp::ModifyPolicy {
                        function: "modifyPolicyWhitelist",
                        account: c.account,
                    });
                }
            }
            ITIP403Registry::modifyPolicyBlacklistCall::SELECTOR => {
                if let Some(c) = frame.decode::<ITIP403Registry::modifyPolicyBlacklistCall>() {
                    ops.push(PolicyOp::ModifyPolicy {
                        function: "modifyPolicyBlacklist",
                        account: c.account,
                    });
                }
            }
            ITIP403Registry::setReceivePolicyCall::SELECTOR => {
                if let Some(c) = frame.decode::<ITIP403Registry::setReceivePolicyCall>() {
                    ops.push(PolicyOp::SetReceivePolicy {
                        caller: frame.caller,
                        recovery: c.recoveryAuthority,
                    });
                }
            }
            _ => {}
        }
    }
    ops
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::{cell::RefCell, convert::Infallible};

    use alloy_primitives::{Log, address, b256, fixed_bytes};
    use invariants_core::{Call, CallKind, Effects, FnViews, Outcome, Report, SlotChange};
    use tempo_precompiles::storage::slot_keys;
    use test_case::test_case;

    use crate::{Ran, TempoHardfork, configurable_account::LeafChange, storage::Diff};

    type NoViews = FnViews<fn(&[Call]) -> Result<Vec<Option<Outcome>>, Infallible>>;

    const TOKEN: Address = address!("0x20C0000000000000000000000000000000000001");
    const MASTER: Address = address!("0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266");
    const SENDER: Address = address!("0x000000000000000000000000000000000000a11c");
    const SPENDER: Address = address!("0x000000000000000000000000000000000000b0b0");
    const VALID_SALT: B256 =
        b256!("00000000000000000000000000000000000000000000000000000000abf52baf");
    const TAG: UserTag = fixed_bytes!("010203040506");

    fn master_id() -> MasterId {
        let hash = keccak256((MASTER, VALID_SALT).abi_encode_packed());
        MasterId::from_slice(&hash[4..8])
    }

    fn vaddr() -> Address {
        Address::new_virtual(master_id(), TAG)
    }

    struct StubReader {
        views: NoViews,
        storage: BTreeMap<(Address, U256), U256>,
    }

    impl StubReader {
        fn new() -> Self {
            Self {
                views: FnViews {
                    call: |calls| Ok(vec![None; calls.len()]),
                    partial: true,
                },
                storage: BTreeMap::new(),
            }
        }
    }

    impl Reader for StubReader {
        type Views = NoViews;

        fn after(&mut self) -> &mut Self::Views {
            &mut self.views
        }

        fn check<M>(&mut self, _: M::At<'_>, _: Address, _: &'static str)
        where
            M: crate::Observe
                + crate::Checked<TempoHardfork>
                + crate::StepChecked<Ran, TempoHardfork>,
        {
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

        fn run<C>(&mut self, _: &[crate::Check<C>], _: &C) {}

        fn probe<M>(&mut self, _: M::At<'_>, _: Address, _: &'static str)
        where
            M: invariants_core::Probe + crate::Checked<TempoHardfork>,
        {
        }
    }

    fn judge(flows: &Flows, id: &str, spec: TempoHardfork) -> (u64, u64) {
        let mut report = Report::default();
        report.run(CHECKS, flows, Some(&spec));
        let counts = report.counts.get(id).copied().unwrap_or_default();
        (counts.armed, counts.fired)
    }

    #[test_case(Address::ZERO, MASTER => (1, 0) ; "fresh registration")]
    #[test_case(SENDER, MASTER => (1, 1) ; "overwrite master")]
    #[test_case(Address::ZERO, vaddr() => (1, 1) ; "virtual as master")]
    #[test_case(Address::ZERO, TOKEN => (1, 1) ; "tip20 as master")]
    fn master_immutable_check(before: Address, after: Address) -> (u64, u64) {
        let flows = Flows {
            registrations: vec![MasterWrite {
                master_id: master_id(),
                change: Change { before, after },
            }],
            ..Default::default()
        };
        judge(&flows, MASTER_IMMUTABLE, TempoHardfork::T3)
    }

    #[test_case(MASTER, VALID_SALT, Some(master_id()), false, true => (1, 0) ; "valid register")]
    #[test_case(MASTER, B256::ZERO, Some(master_id()), false, true => (1, 1) ; "bad pow")]
    #[test_case(MASTER, VALID_SALT, Some(MasterId::ZERO), false, true => (1, 1) ; "wrong return")]
    #[test_case(MASTER, VALID_SALT, Some(master_id()), true, true => (1, 1) ; "collision")]
    #[test_case(MASTER, VALID_SALT, Some(master_id()), false, false => (1, 1) ; "missing event")]
    fn register_check(
        caller: Address,
        salt: B256,
        returned: Option<MasterId>,
        had_master_before: bool,
        with_event: bool,
    ) -> (u64, u64) {
        let mid = master_id();
        let events = if with_event {
            vec![MasterRegistered {
                masterId: mid,
                masterAddress: caller,
            }]
        } else {
            Vec::new()
        };
        let flows = Flows {
            registrations: vec![MasterWrite {
                master_id: mid,
                change: Change {
                    before: Address::ZERO,
                    after: caller,
                },
            }],
            register_calls: Some(vec![RegisterCall {
                caller,
                salt,
                returned,
                events,
                had_master_before: Some(had_master_before),
            }]),
            ..Default::default()
        };
        judge(&flows, REGISTER, TempoHardfork::T3)
    }

    #[test_case(0, 0 => (1, 0) ; "stays zero")]
    #[test_case(0, 5 => (1, 1) ; "gained balance")]
    #[test_case(5, 3 => (1, 0) ; "decreased pre-existing")]
    fn zero_balance_check(before: u64, after: u64) -> (u64, u64) {
        let flows = Flows {
            virtual_balances: vec![VirtualBalance {
                token: TOKEN,
                virtual_addr: vaddr(),
                change: Change {
                    before: U256::from(before),
                    after: U256::from(after),
                },
            }],
            ..Default::default()
        };
        judge(&flows, ZERO_BALANCE, TempoHardfork::T3)
    }

    #[test]
    fn forward_call_checks_two_hop_memo_mint_and_unregistered() {
        let v = vaddr();
        let amt = U256::from(50);
        let memo = b256!("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa");

        let valid = vec![
            ForwardCall {
                token: TOKEN,
                caller: SENDER,
                kind: ForwardKind::Transfer { to: v, amount: amt },
                master: Some(MASTER),
                returned_bool: Some(true),
                token_events: vec![
                    TokenEvent::Transfer {
                        from: SENDER,
                        to: v,
                        amount: amt,
                    },
                    TokenEvent::Transfer {
                        from: v,
                        to: MASTER,
                        amount: amt,
                    },
                ],
                blocked: Vec::new(),
                master_authorized: Some(true),
            },
            ForwardCall {
                token: TOKEN,
                caller: MASTER,
                kind: ForwardKind::Transfer { to: v, amount: amt },
                master: Some(MASTER),
                returned_bool: Some(true),
                token_events: vec![
                    TokenEvent::Transfer {
                        from: MASTER,
                        to: v,
                        amount: amt,
                    },
                    TokenEvent::Transfer {
                        from: v,
                        to: MASTER,
                        amount: amt,
                    },
                ],
                blocked: Vec::new(),
                master_authorized: Some(true),
            },
            ForwardCall {
                token: TOKEN,
                caller: SENDER,
                kind: ForwardKind::TransferWithMemo {
                    to: v,
                    amount: amt,
                    memo,
                },
                master: Some(MASTER),
                returned_bool: None,
                token_events: vec![
                    TokenEvent::Transfer {
                        from: SENDER,
                        to: v,
                        amount: amt,
                    },
                    TokenEvent::TransferWithMemo {
                        from: SENDER,
                        to: v,
                        amount: amt,
                        memo,
                    },
                    TokenEvent::Transfer {
                        from: v,
                        to: MASTER,
                        amount: amt,
                    },
                ],
                blocked: Vec::new(),
                master_authorized: Some(true),
            },
            ForwardCall {
                token: TOKEN,
                caller: SENDER,
                kind: ForwardKind::MintWithMemo {
                    to: v,
                    amount: amt,
                    memo,
                },
                master: Some(MASTER),
                returned_bool: None,
                token_events: vec![
                    TokenEvent::Transfer {
                        from: Address::ZERO,
                        to: v,
                        amount: amt,
                    },
                    TokenEvent::TransferWithMemo {
                        from: Address::ZERO,
                        to: v,
                        amount: amt,
                        memo,
                    },
                    TokenEvent::Mint { to: v, amount: amt },
                    TokenEvent::Transfer {
                        from: v,
                        to: MASTER,
                        amount: amt,
                    },
                ],
                blocked: Vec::new(),
                master_authorized: Some(true),
            },
        ];
        let flows = Flows {
            forward_calls: valid,
            ..Default::default()
        };
        assert_eq!(judge(&flows, FORWARD_CALL, TempoHardfork::T3), (4, 0));
        assert_eq!(judge(&flows, POLICY_ON_MASTER, TempoHardfork::T3), (4, 0));

        let mut unreg = flows.forward_calls[0].clone();
        unreg.master = Some(Address::ZERO);
        let mut missing_hop = flows.forward_calls[0].clone();
        missing_hop.token_events.pop();
        let mut policy_blocked = flows.forward_calls[0].clone();
        policy_blocked.master_authorized = Some(false);
        let broken = Flows {
            forward_calls: vec![unreg, missing_hop, policy_blocked],
            ..Default::default()
        };
        assert_eq!(judge(&broken, FORWARD_CALL, TempoHardfork::T3), (3, 2));
        assert_eq!(judge(&broken, POLICY_ON_MASTER, TempoHardfork::T3), (3, 1));
    }

    #[test_case(U256::from(100), U256::from(70), 30 => (1, 0) ; "finite decremented")]
    #[test_case(U256::MAX, U256::MAX, 30 => (1, 0) ; "infinite preserved")]
    #[test_case(U256::from(100), U256::from(100), 30 => (1, 1) ; "finite not decremented")]
    #[test_case(U256::MAX, U256::MAX - U256::from(30), 30 => (1, 1) ; "infinite decremented")]
    fn allowance_replay_check(before: U256, after: U256, spend: u64) -> (u64, u64) {
        let flows = Flows {
            allowances: vec![AllowanceReplay {
                token: TOKEN,
                owner: SENDER,
                spender: SPENDER,
                before: Some(before),
                after: Some(after),
                ops: vec![AllowanceOp::Spend(U256::from(spend))],
            }],
            ..Default::default()
        };
        judge(&flows, ALLOWANCE, TempoHardfork::T3)
    }

    #[test]
    fn policy_and_reward_rejection_checks() {
        let v = vaddr();
        let flows = Flows {
            policy_ops: vec![
                PolicyOp::SetWrite {
                    policy_id: 2,
                    account: SENDER,
                },
                PolicyOp::SetWrite {
                    policy_id: 2,
                    account: v,
                },
                PolicyOp::ModifyPolicy {
                    function: "modifyPolicyBlacklist",
                    account: v,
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
        assert_eq!(judge(&flows, POLICY_REJECT, TempoHardfork::T3), (3, 2));
        assert_eq!(judge(&flows, REWARD_REJECT, TempoHardfork::T3), (1, 1));
        assert_eq!(judge(&flows, REWARD_REJECT, TempoHardfork::T7), (0, 0));
        assert_eq!(judge(&flows, REWARD_STORAGE, TempoHardfork::T7), (1, 0));
    }

    #[test]
    fn flows_read_traces_same_step_registration_and_forward() {
        let registry = AddressRegistry::new();
        let token = TIP20Token::from_address_unchecked(TOKEN);
        let mid = master_id();
        let v = vaddr();
        let amt = U256::from(25);
        let keys = RefCell::default();
        let (reg_slot, allowance_slot) = slot_keys::record(&keys, || {
            (
                registry.data[mid].master_address.slot(),
                token.allowances[SENDER][SPENDER].slot(),
            )
        });
        let reg_event = MasterRegistered {
            masterId: mid,
            masterAddress: MASTER,
        };
        let t1 = Transfer {
            from: SENDER,
            to: v,
            amount: amt,
        };
        let t2 = Transfer {
            from: v,
            to: MASTER,
            amount: amt,
        };
        let effects = Effects {
            changes: vec![
                SlotChange {
                    address: ADDRESS_REGISTRY_ADDRESS,
                    slot: reg_slot,
                    before: U256::ZERO,
                    after: U256::from_be_bytes(MASTER.into_word().0),
                },
                SlotChange {
                    address: TOKEN,
                    slot: allowance_slot,
                    before: U256::from(100),
                    after: U256::from(75),
                },
            ],
            logs: vec![
                Log {
                    address: ADDRESS_REGISTRY_ADDRESS,
                    data: reg_event.encode_log_data(),
                },
                Log {
                    address: TOKEN,
                    data: t1.encode_log_data(),
                },
                Log {
                    address: TOKEN,
                    data: t2.encode_log_data(),
                },
            ],
            calls: Some(vec![
                Frame {
                    parent: None,
                    kind: CallKind::Call,
                    caller: MASTER,
                    target: ADDRESS_REGISTRY_ADDRESS,
                    input: IAddressRegistry::registerVirtualMasterCall { salt: VALID_SALT }
                        .abi_encode()
                        .into(),
                    value: U256::ZERO,
                    outcome: Outcome::Return(
                        IAddressRegistry::registerVirtualMasterCall::abi_encode_returns(&mid)
                            .into(),
                    ),
                    committed: true,
                    logs: 0..1,
                },
                Frame {
                    parent: None,
                    kind: CallKind::Call,
                    caller: SPENDER,
                    target: TOKEN,
                    input: ITIP20::transferFromCall {
                        from: SENDER,
                        to: v,
                        amount: amt,
                    }
                    .abi_encode()
                    .into(),
                    value: U256::ZERO,
                    outcome: Outcome::Return(
                        ITIP20::transferFromCall::abi_encode_returns(&true).into(),
                    ),
                    committed: true,
                    logs: 1..3,
                },
            ]),
            ran: Ran::PreBlock,
        };
        let diff = Diff::new(effects, &keys.into_inner(), |_| true);
        let mut reader = StubReader::new();
        let flows = Flows::read(&mut reader, &diff);
        assert_eq!(judge(&flows, MASTER_IMMUTABLE, TempoHardfork::T3), (1, 0));
        assert_eq!(judge(&flows, REGISTER, TempoHardfork::T3), (1, 0));
        assert_eq!(judge(&flows, FORWARD_CALL, TempoHardfork::T3), (1, 0));
        assert_eq!(judge(&flows, ALLOWANCE, TempoHardfork::T3), (1, 0));
        assert_eq!(judge(&flows, ZERO_BALANCE, TempoHardfork::T3), (1, 0));
    }
}
