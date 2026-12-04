//! The TIP-1022 virtual address step invariants.

use std::collections::{BTreeMap, BTreeSet};

use alloy_primitives::{Address, B256, U256, keccak256};
use alloy_sol_types::SolValue;
use invariants_core::{check, ensure, ensure_eq};
use tempo_contracts::precompiles::{
    IAddressRegistry::MasterRegistered, RECEIVE_POLICY_GUARD_ADDRESS,
};
use tempo_primitives::{MasterId, TempoAddressExt};

use super::{AllowanceOp, Flows, ForwardCall, ForwardKind, PolicyOp, TokenEvent};
use crate::{Check, Checked, TempoHardfork, Verdict};

/// The address registry's views answer. Counted by runners that probe it, not judged here.
pub const VIEW: &str = "TEMPO-VA-VIEW";
pub const MASTER_IMMUTABLE: &str = "TEMPO-VA-MASTER-IMMUTABLE";
pub const REGISTER: &str = "TEMPO-VA-REGISTER";
pub const ZERO_BALANCE: &str = "TEMPO-VA-ZERO-BALANCE";
pub const FORWARD_CALL: &str = "TEMPO-VA-FORWARD-CALL";
pub const ALLOWANCE: &str = "TEMPO-VA-ALLOWANCE";
pub const POLICY_ON_MASTER: &str = "TEMPO-VA-POLICY-ON-MASTER";
pub const POLICY_REJECT: &str = "TEMPO-VA-POLICY-REJECT";
pub const REWARD_STORAGE: &str = "TEMPO-VA-REWARD-STORAGE";
pub const REWARD_REJECT: &str = "TEMPO-VA-REWARD-REJECT";

/// Step checks over the address registry, TIP-20 virtual forwarding, TIP-403 policies and rewards.
pub const CHECKS: &[Check<Flows>] = &[
    check! {
        id: MASTER_IMMUTABLE,
        doc: "A registered virtual-address master ID is never overwritten or cleared, and only a valid master address is stored.",
        tip: "TIP-1022",
        covers: ["TEMPO-VA2"],
        since: TempoHardfork::T3,
        over: |flows: &Flows| &flows.registrations,
        judge: |_, write| {
            if !write.change.before.is_zero() {
                return Some(Verdict::Broken(format!(
                    "masterId {} changed from {} to {}",
                    write.master_id, write.change.before, write.change.after
                )));
            }
            ensure!(
                write.change.after.is_valid_master(TempoHardfork::T3),
                "masterId {} stored invalid master {}",
                write.master_id,
                write.change.after
            )
        },
    },
    check! {
        id: REGISTER,
        doc: "Each committed `registerVirtualMaster` passes 32-bit PoW for a valid master, returns and stores the derived `masterId` without collision, emits `MasterRegistered`, and nothing else writes the registry.",
        tip: "TIP-1022",
        covers: ["TEMPO-VA1", "TEMPO-VA2"],
        since: TempoHardfork::T3,
        judge: |f: &Flows| judge_register(f),
    },
    check! {
        id: ZERO_BALANCE,
        doc: "A virtual address never gains a TIP-20 balance.",
        tip: "TIP-1022",
        covers: ["TEMPO-VA10"],
        since: TempoHardfork::T3,
        over: |flows: &Flows| &flows.virtual_balances,
        judge: |_, b| {
            ensure!(
                b.change.after <= b.change.before,
                "virtual balance {} -> {}",
                b.change.before,
                b.change.after
            )
        },
    },
    check! {
        id: FORWARD_CALL,
        doc: "Each committed TIP-20 transfer or mint to a virtual address resolves to a registered master, returns true when boolean, and emits the two-hop, memo and mint events (or diverts to the receive policy guard for the master).",
        tip: "TIP-1022",
        covers: [
            "TEMPO-VA6",
            "TEMPO-VA7",
            "TEMPO-VA8",
            "TEMPO-VA9",
            "TEMPO-VA11",
            "TEMPO-VA12",
            "TEMPO-VA13",
        ],
        since: TempoHardfork::T3,
        over: |flows: &Flows| &flows.forward_calls,
        judge: |_, call| judge_forward_call(call),
    },
    check! {
        id: ALLOWANCE,
        doc: "Each `transferFrom` and `transferFromWithMemo` to a virtual address decrements finite allowance by its amount and leaves infinite allowance unchanged.",
        tip: "TIP-1022",
        covers: ["TEMPO-VA8"],
        since: TempoHardfork::T3,
        over: |flows: &Flows| &flows.allowances,
        judge: |_, a| {
            let (mut current, after) = (a.before?, a.after?);
            for &op in &a.ops {
                match op {
                    AllowanceOp::Approval(value) => current = value,
                    AllowanceOp::Spend(amount) => {
                        if current < amount {
                            return Some(Verdict::Broken(format!(
                                "spent {amount} from allowance {current}"
                            )));
                        }
                        if current != U256::MAX {
                            current -= amount;
                        }
                    }
                }
            }
            ensure_eq!(
                current,
                after,
                "replayed allowance {current} disagrees with stored {after}"
            )
        },
    },
    check! {
        id: POLICY_ON_MASTER,
        doc: "A committed TIP-20 transfer or mint to a virtual address is authorized under the token's transfer policy for the resolved master.",
        tip: "TIP-1022",
        covers: ["TEMPO-VA14"],
        since: TempoHardfork::T3,
        over: |flows: &Flows| &flows.forward_calls,
        judge: |_, call| {
            let authorized = call.master_authorized?;
            ensure!(
                authorized,
                "resolved master {} forbidden by policy on {}",
                call.master.unwrap_or(Address::ZERO),
                call.token
            )
        },
    },
    check! {
        id: POLICY_REJECT,
        doc: "TIP-403 policy operations reject virtual addresses and never store one as a policy member or receive-policy account.",
        tip: "TIP-1022",
        covers: ["TEMPO-VA15"],
        since: TempoHardfork::T3,
        over: |flows: &Flows| &flows.policy_ops,
        judge: |_, op| match op {
            PolicyOp::SetWrite { policy_id, account } => ensure!(
                !account.is_virtual(),
                "policy {policy_id} stored virtual member {account}"
            ),
            PolicyOp::ReceivePolicyWrite { account, recovery } => {
                if account.is_virtual() {
                    return Some(Verdict::Broken(format!(
                        "receive policy stored for virtual account {account}"
                    )));
                }
                ensure!(
                    !recovery.is_virtual(),
                    "receive policy for {account} stored virtual recovery authority {recovery}"
                )
            }
            PolicyOp::CreateWithAccounts { accounts } => ensure!(
                !accounts.iter().any(Address::is_virtual),
                "createPolicyWithAccounts committed with virtual account"
            ),
            PolicyOp::ModifyPolicy { function, account } => ensure!(
                !account.is_virtual(),
                "{function} committed with virtual account {account}"
            ),
            PolicyOp::SetReceivePolicy { caller, recovery } => {
                if caller.is_virtual() {
                    return Some(Verdict::Broken(format!(
                        "setReceivePolicy committed from virtual caller {caller}"
                    )));
                }
                ensure!(
                    !recovery.is_virtual(),
                    "setReceivePolicy committed with virtual recovery authority {recovery}"
                )
            }
        },
    },
    check! {
        id: REWARD_STORAGE,
        doc: "A virtual address is never stored as a TIP-20 reward recipient, and a committed `setRewardRecipient` to a virtual alias emits no logs.",
        tip: "TIP-1022",
        covers: ["TEMPO-VA16"],
        since: TempoHardfork::T3,
        judge: |f: &Flows| {
            if f.reward_writes.is_empty() && f.reward_calls.is_empty() {
                return None;
            }
            for write in &f.reward_writes {
                if write.after.is_virtual() {
                    return Some(Verdict::Broken(format!(
                        "{} stored virtual reward recipient {} for {}",
                        write.token, write.after, write.account
                    )));
                }
            }
            for call in &f.reward_calls {
                if call.recipient.is_virtual() && call.logs != 0 {
                    return Some(Verdict::Broken(format!(
                        "{} setRewardRecipient({}) emitted {} logs",
                        call.token, call.recipient, call.logs
                    )));
                }
            }
            Some(Verdict::Holds)
        },
    },
    check! {
        id: REWARD_REJECT,
        doc: "Before T7, `setRewardRecipient` rejects virtual addresses.",
        tip: "TIP-1022",
        covers: ["TEMPO-VA16"],
        since: TempoHardfork::T3,
        until: TempoHardfork::T7,
        over: |flows: &Flows| &flows.reward_calls,
        judge: |_, call| {
            ensure!(
                !call.recipient.is_virtual(),
                "setRewardRecipient committed with virtual recipient {}",
                call.recipient
            )
        },
    },
];

impl Checked<TempoHardfork> for Flows {
    const CHECKS: &'static [Check<Self>] = CHECKS;
}

/// Checks committed `registerVirtualMaster` calls against PoW, uniqueness, events and writes.
fn judge_register(f: &Flows) -> Option<Verdict> {
    let calls = f.register_calls.as_deref();
    if calls.is_none_or(<[_]>::is_empty) && f.registrations.is_empty() && f.master_events.is_empty()
    {
        return None;
    }

    if let Some(calls) = calls {
        let mut expected_writes: BTreeMap<MasterId, Address> = BTreeMap::new();
        let mut seen_ids: BTreeSet<MasterId> = BTreeSet::new();
        for call in calls {
            if !call.caller.is_valid_master(TempoHardfork::T3) {
                return Some(Verdict::Broken(format!(
                    "registerVirtualMaster committed from invalid master {}",
                    call.caller
                )));
            }
            let hash = keccak256((call.caller, call.salt).abi_encode_packed());
            if hash[0..4] != [0u8; 4] {
                return Some(Verdict::Broken(format!(
                    "registerVirtualMaster committed with bad PoW hash {hash} for {}",
                    call.caller
                )));
            }
            let derived = MasterId::from_slice(&hash[4..8]);
            if call.returned != Some(derived) {
                return Some(Verdict::Broken(format!(
                    "registerVirtualMaster returned {:?}, expected {derived}",
                    call.returned
                )));
            }
            if call.had_master_before == Some(true) || !seen_ids.insert(derived) {
                return Some(Verdict::Broken(format!(
                    "registerVirtualMaster collided on existing masterId {derived}"
                )));
            }
            let expected_event = MasterRegistered {
                masterId: derived,
                masterAddress: call.caller,
            };
            if call.events.as_slice() != [expected_event] {
                return Some(Verdict::Broken(format!(
                    "registerVirtualMaster events mismatch for {derived}: {:?}",
                    call.events
                )));
            }
            expected_writes.insert(derived, call.caller);
        }
        let actual_writes: BTreeMap<MasterId, Address> = f
            .registrations
            .iter()
            .map(|w| (w.master_id, w.change.after))
            .collect();
        ensure_eq!(
            actual_writes,
            expected_writes,
            "registry writes disagree with committed registerVirtualMaster calls"
        )
    } else {
        // Without call traces, every registry write must match a MasterRegistered event.
        let events: BTreeMap<MasterId, Address> = f
            .master_events
            .iter()
            .map(|e| (e.masterId, e.masterAddress))
            .collect();
        for write in &f.registrations {
            if events.get(&write.master_id).copied() != Some(write.change.after) {
                return Some(Verdict::Broken(format!(
                    "registry write for {} has no matching MasterRegistered event",
                    write.master_id
                )));
            }
        }
        Some(Verdict::Holds)
    }
}

/// Checks a committed TIP-20 transfer or mint call targeting a virtual address.
fn judge_forward_call(call: &ForwardCall) -> Option<Verdict> {
    let master = call.master?;
    if master.is_zero() {
        return Some(Verdict::Broken(format!(
            "unregistered virtual address {}",
            call.to()
        )));
    }
    if call.expects_bool() && call.returned_bool != Some(true) {
        return Some(Verdict::Broken(format!(
            "call returned {:?}, expected true",
            call.returned_bool
        )));
    }

    let virtual_addr = call.to();
    let amount = call.amount();

    // TIP-1028 (T6+): a receive policy on the master may divert inbound funds to the guard.
    if !call.blocked.is_empty() {
        if call.blocked.len() != 1 {
            return Some(Verdict::Broken(format!(
                "expected 1 TransferBlocked event, got {}",
                call.blocked.len()
            )));
        }
        let blocked = &call.blocked[0];
        if (blocked.token, blocked.receiver, blocked.amount) != (call.token, master, amount)
            || (blocked.recipient, blocked.originator) != (virtual_addr, call.originator())
            || call.memo().is_some_and(|memo| blocked.memo != memo)
        {
            return Some(Verdict::Broken(format!(
                "TransferBlocked mismatch: {blocked:?}"
            )));
        }
        let expected = match call.kind {
            ForwardKind::Transfer { .. }
            | ForwardKind::TransferWithMemo { .. }
            | ForwardKind::TransferFrom { .. }
            | ForwardKind::TransferFromWithMemo { .. } => vec![TokenEvent::Transfer {
                from: call.from(),
                to: RECEIVE_POLICY_GUARD_ADDRESS,
                amount,
            }],
            ForwardKind::Mint { .. } | ForwardKind::MintWithMemo { .. } => vec![
                TokenEvent::Transfer {
                    from: Address::ZERO,
                    to: RECEIVE_POLICY_GUARD_ADDRESS,
                    amount,
                },
                TokenEvent::Mint {
                    to: RECEIVE_POLICY_GUARD_ADDRESS,
                    amount,
                },
            ],
        };
        return ensure_eq!(
            call.token_events,
            expected,
            "guarded virtual call events mismatch"
        );
    }

    let expected = expected_events(call, virtual_addr, master, amount);
    ensure_eq!(
        call.token_events,
        expected,
        "virtual forwarding events mismatch for master {master}"
    )
}

/// The exact token events a non-guarded virtual transfer or mint must emit.
fn expected_events(
    call: &ForwardCall,
    virtual_addr: Address,
    master: Address,
    amount: U256,
) -> Vec<TokenEvent> {
    let from = call.from();
    let hop = TokenEvent::Transfer {
        from: virtual_addr,
        to: master,
        amount,
    };
    let mut events = vec![TokenEvent::Transfer {
        from,
        to: virtual_addr,
        amount,
    }];
    if let Some(memo) = call.memo() {
        events.push(TokenEvent::TransferWithMemo {
            from,
            to: virtual_addr,
            amount,
            memo,
        });
    }
    if matches!(
        call.kind,
        ForwardKind::Mint { .. } | ForwardKind::MintWithMemo { .. }
    ) {
        events.push(TokenEvent::Mint {
            to: virtual_addr,
            amount,
        });
    }
    events.push(hop);
    events
}

impl ForwardCall {
    /// Logical sender of the token move (`Address::ZERO` for mints).
    pub(super) fn from(&self) -> Address {
        match self.kind {
            ForwardKind::Transfer { .. } | ForwardKind::TransferWithMemo { .. } => self.caller,
            ForwardKind::TransferFrom { from, .. }
            | ForwardKind::TransferFromWithMemo { from, .. } => from,
            ForwardKind::Mint { .. } | ForwardKind::MintWithMemo { .. } => Address::ZERO,
        }
    }

    /// Originator passed to TIP-1028 receive policy checks (caller for mints, `from` for transfers).
    pub(super) fn originator(&self) -> Address {
        match self.kind {
            ForwardKind::TransferFrom { from, .. }
            | ForwardKind::TransferFromWithMemo { from, .. } => from,
            ForwardKind::Transfer { .. }
            | ForwardKind::TransferWithMemo { .. }
            | ForwardKind::Mint { .. }
            | ForwardKind::MintWithMemo { .. } => self.caller,
        }
    }

    /// Virtual recipient address.
    pub(super) fn to(&self) -> Address {
        match self.kind {
            ForwardKind::Transfer { to, .. }
            | ForwardKind::TransferWithMemo { to, .. }
            | ForwardKind::TransferFrom { to, .. }
            | ForwardKind::TransferFromWithMemo { to, .. }
            | ForwardKind::Mint { to, .. }
            | ForwardKind::MintWithMemo { to, .. } => to,
        }
    }

    /// Transfer or mint amount.
    pub(super) fn amount(&self) -> U256 {
        match self.kind {
            ForwardKind::Transfer { amount, .. }
            | ForwardKind::TransferWithMemo { amount, .. }
            | ForwardKind::TransferFrom { amount, .. }
            | ForwardKind::TransferFromWithMemo { amount, .. }
            | ForwardKind::Mint { amount, .. }
            | ForwardKind::MintWithMemo { amount, .. } => amount,
        }
    }

    /// Memo attached to memo variants, `None` otherwise.
    pub(super) fn memo(&self) -> Option<B256> {
        match self.kind {
            ForwardKind::TransferWithMemo { memo, .. }
            | ForwardKind::TransferFromWithMemo { memo, .. }
            | ForwardKind::MintWithMemo { memo, .. } => Some(memo),
            ForwardKind::Transfer { .. }
            | ForwardKind::TransferFrom { .. }
            | ForwardKind::Mint { .. } => None,
        }
    }

    /// Whether the ABI signature returns `bool`.
    pub(super) fn expects_bool(&self) -> bool {
        matches!(
            self.kind,
            ForwardKind::Transfer { .. }
                | ForwardKind::TransferFrom { .. }
                | ForwardKind::TransferFromWithMemo { .. }
        )
    }

    /// Whether this call is a mint rather than a transfer.
    pub(super) fn is_mint(&self) -> bool {
        matches!(
            self.kind,
            ForwardKind::Mint { .. } | ForwardKind::MintWithMemo { .. }
        )
    }
}
