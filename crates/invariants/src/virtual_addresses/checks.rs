//! The TIP-1022 virtual address step invariants.

use std::collections::{BTreeMap, BTreeSet};

use alloy_primitives::{Address, U256, keccak256};
use alloy_sol_types::SolValue;
use invariants_core::{check, ensure, ensure_eq};
use tempo_contracts::{
    precompiles::{IAddressRegistry::MasterRegistered, RECEIVE_POLICY_GUARD_ADDRESS},
    zones::ZoneDepositAddress,
};
use tempo_primitives::{MasterId, TempoAddressExt};

use super::{AllowanceOp, Flows, ForwardCall, TokenEvent};
use crate::{Check, Checked, TempoHardfork, Verdict};

/// The address registry's views answer. Counted by runners that probe it, not judged here.
pub const VIEW: &str = "TEMPO-VA-VIEW";
/// A registered virtual-address master ID is never overwritten or cleared.
pub const MASTER_IMMUTABLE: &str = "TEMPO-VA-MASTER-IMMUTABLE";
/// From T15, a reserved zone deposit address is never registered as a master.
pub const MASTER_ZONE_DEPOSIT: &str = "TEMPO-VA-MASTER-ZONE-DEPOSIT";
/// Registry writes match committed, PoW-valid, non-colliding registrations.
pub const REGISTER: &str = "TEMPO-VA-REGISTER";
/// A virtual address never gains a TIP-20 balance.
pub const ZERO_BALANCE: &str = "TEMPO-VA-ZERO-BALANCE";
/// Committed TIP-20 transfers and mints to virtual addresses resolve and emit expected events.
pub const FORWARD_CALL: &str = "TEMPO-VA-FORWARD-CALL";
/// Virtual `transferFrom*` calls update finite allowance and preserve infinite allowance.
pub const ALLOWANCE: &str = "TEMPO-VA-ALLOWANCE";
/// TIP-403 policy operations reject virtual addresses.
pub const POLICY_REJECT: &str = "TEMPO-VA-POLICY-REJECT";
/// Virtual addresses are never stored as TIP-20 reward recipients.
pub const REWARD_STORAGE: &str = "TEMPO-VA-REWARD-STORAGE";
/// Before T7, `setRewardRecipient` rejects virtual addresses.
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
        id: MASTER_ZONE_DEPOSIT,
        doc: "From T15, a reserved zone deposit address is never registered as a virtual-address master.",
        tip: "TIP-1022",
        covers: ["TEMPO-VA2"],
        since: TempoHardfork::T15,
        over: |flows: &Flows| &flows.registrations,
        judge: |_, write| ensure!(
            !ZoneDepositAddress::is_reserved(&write.change.after),
            "masterId {} stored reserved zone deposit address {}",
            write.master_id,
            write.change.after
        ),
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
        judge: |_, b| ensure!(
            b.change.after <= b.change.before,
            "virtual balance {} -> {}",
            b.change.before,
            b.change.after
        ),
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
        id: POLICY_REJECT,
        doc: "TIP-403 policy operations reject virtual addresses and never store one as a policy member or receive-policy account.",
        tip: "TIP-1022",
        covers: ["TEMPO-VA15"],
        since: TempoHardfork::T3,
        over: |flows: &Flows| &flows.policy_ops,
        judge: |_, op| ensure!(
            !op.addr.is_virtual(),
            "{} accepted virtual address {}",
            op.op,
            op.addr
        ),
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
            for w in &f.reward_writes {
                if w.after.is_virtual() {
                    return Some(Verdict::Broken(format!(
                        "{} stored virtual reward recipient {} for {}",
                        w.token, w.after, w.account
                    )));
                }
            }
            for c in &f.reward_calls {
                if c.recipient.is_virtual() && c.logs != 0 {
                    return Some(Verdict::Broken(format!(
                        "{} setRewardRecipient({}) emitted {} logs",
                        c.token, c.recipient, c.logs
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
        judge: |_, call| ensure!(
            !call.recipient.is_virtual(),
            "setRewardRecipient committed with virtual recipient {}",
            call.recipient
        ),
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

    let Some(calls) = calls else {
        // Without call traces, every registry write must match a MasterRegistered event.
        let events: BTreeMap<MasterId, Address> = f
            .master_events
            .iter()
            .map(|e| (e.masterId, e.masterAddress))
            .collect();
        for w in &f.registrations {
            if events.get(&w.master_id).copied() != Some(w.change.after) {
                return Some(Verdict::Broken(format!(
                    "registry write for {} has no matching MasterRegistered event",
                    w.master_id
                )));
            }
        }
        return Some(Verdict::Holds);
    };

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
    if f.master_events.len() != calls.len() {
        return Some(Verdict::Broken(format!(
            "expected {} MasterRegistered events, got {}",
            calls.len(),
            f.master_events.len()
        )));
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
}

/// Checks a committed TIP-20 transfer or mint call targeting a virtual address.
fn judge_forward_call(call: &ForwardCall) -> Option<Verdict> {
    let master = call.master?;
    if master.is_zero() {
        return Some(Verdict::Broken(format!(
            "unregistered virtual address {}",
            call.to
        )));
    }
    if call.expects_bool && call.returned_bool != Some(true) {
        return Some(Verdict::Broken(format!(
            "call returned {:?}, expected true",
            call.returned_bool
        )));
    }

    // TIP-1028 (T6+): a receive policy on the master may divert inbound funds to the guard.
    if !call.blocked.is_empty() {
        let [blocked] = call.blocked.as_slice() else {
            return Some(Verdict::Broken(format!(
                "expected 1 TransferBlocked event, got {}",
                call.blocked.len()
            )));
        };
        let originator = if call.is_mint { call.caller } else { call.from };
        if (blocked.token, blocked.receiver, blocked.amount) != (call.token, master, call.amount)
            || (blocked.recipient, blocked.originator) != (call.to, originator)
            || call.memo.is_some_and(|memo| blocked.memo != memo)
        {
            return Some(Verdict::Broken(format!(
                "TransferBlocked mismatch: {blocked:?}"
            )));
        }
        let mut expected = vec![TokenEvent::Transfer {
            from: call.from,
            to: RECEIVE_POLICY_GUARD_ADDRESS,
            amount: call.amount,
        }];
        if call.is_mint {
            expected.push(TokenEvent::Mint {
                to: RECEIVE_POLICY_GUARD_ADDRESS,
                amount: call.amount,
            });
        }
        return ensure_eq!(
            call.token_events,
            expected,
            "guarded virtual call events mismatch"
        );
    }

    let mut expected = Vec::with_capacity(4);
    expected.push(TokenEvent::Transfer {
        from: call.from,
        to: call.to,
        amount: call.amount,
    });
    if let Some(memo) = call.memo {
        expected.push(TokenEvent::TransferWithMemo {
            from: call.from,
            to: call.to,
            amount: call.amount,
            memo,
        });
    }
    if call.is_mint {
        expected.push(TokenEvent::Mint {
            to: call.to,
            amount: call.amount,
        });
    }
    expected.push(TokenEvent::Transfer {
        from: call.to,
        to: master,
        amount: call.amount,
    });
    ensure_eq!(
        call.token_events,
        expected,
        "virtual forwarding events mismatch for master {master}"
    )
}
