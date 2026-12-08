//! Zone protocol rules a zone transaction is judged against (TIP-1160, TIP-1094 and the zone
//! spec): which TIP-20 transfers a zone admits, who may mint and burn, who may change the
//! ZoneIdentity registry (TIP-1180), and what a withdrawal request commits.
//!
//! A producer reads [`Executed`] from one step: the TIP-20 movements and zone system events its
//! logs show, beside the ZoneIdentity state and portal settings it ran against.

use std::{collections::BTreeMap, fmt};

use alloy_primitives::{Address, B256, U256};
use tempo_contracts::zones::{
    IZoneIdentity::IZoneIdentityEvents, IZoneOutbox::WithdrawalRequested,
};

mod checks;

pub use checks::CHECKS;

/// What one zone step did to TIP-20 balances, the ZoneIdentity registry and the withdrawal queue.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Executed {
    /// Whether a user transaction ran, not a system transaction or a block's own changes.
    pub user: bool,
    /// The `ZoneInbox` predeploy, the zone's sole mint authority.
    pub inbox: Address,
    /// The `ZoneOutbox` predeploy, the zone's sole burn authority.
    pub outbox: Address,
    /// Whether the zone admits transfers: from T15, the portal's ZoneIdentity enforcement at the
    /// zone's anchor; `None` when unread.
    pub enforced: Option<bool>,
    /// Every TIP-20 `Transfer` the step committed, in order, without the fee settlement, which
    /// the zone executor pays outside the transaction.
    pub transfers: Vec<Movement>,
    /// The `(recipient, token, amount)` of each `RefundClaimed` the inbox emitted.
    pub refunds: Vec<(Address, Address, u128)>,
    /// Each `WithdrawalRequested` the outbox emitted, in order.
    pub withdrawals: Vec<Withdrawal>,
    /// The outbox's next withdrawal index before and after the step; `None` when unread.
    pub withdrawal_index: Option<(u64, u64)>,
    /// The outbox's per-block withdrawal cap around a step that queued user withdrawals; `None`
    /// when unread or for any other step.
    pub withdrawal_cap: Option<WithdrawalCap>,
    /// What an `advanceTempo` step did with the deposit-queue entries it imported; `None` for
    /// any other step, or when calls were not traced.
    pub settlement: Option<Settlement>,
    /// What the step did to the ZoneIdentity registry.
    pub identity: Identity,
    /// The predeploys T15 removes, each with whether it holds code after the step; empty before
    /// T15, and unread ones are left out.
    pub removed: BTreeMap<Address, bool>,
}

/// One TIP-20 `Transfer`: a mint from the zero address, a burn to it, or a transfer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Movement {
    pub token: Address,
    pub from: Address,
    pub to: Address,
    pub amount: U256,
    /// The ZoneIdentity route from `from` to `to` for `token` before the step; `None` when
    /// unread, when the step changed the registry, or for a movement no edge governs.
    pub route: Option<Route>,
}

impl fmt::Display for Movement {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} {} -> {}", self.token, self.from, self.to)
    }
}

/// The ZoneIdentity route a transfer takes: each side's org and the edge between them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Route {
    /// The sender's org, 0 for an address in none.
    pub from_org: u64,
    /// The recipient's org, 0 for an address in none.
    pub to_org: u64,
    /// The sending org's half of the edge for the token.
    pub from_ok: bool,
    /// The receiving org's half of the edge for the token.
    pub to_ok: bool,
}

/// A withdrawal the outbox queued.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Withdrawal {
    pub requested: WithdrawalRequested,
    /// The zone address a bounce-back pays, stored under the request's fallback nonce after the
    /// step; `None` when unread.
    pub fallback: Option<Address>,
    /// The sender's org the request commits, which its `WithdrawalSenderOrg` event names; 0
    /// without one.
    pub sender_org: u64,
    /// Whether the request asked to reveal the sender's org; `None` when calls were not traced.
    pub reveal: Option<bool>,
    /// What ZoneIdentity allowed the sender before the step; `None` when unread or when the step
    /// changed the registry.
    pub identity: Option<WithdrawalIdentity>,
}

/// What the ZoneIdentity registry allowed a withdrawal's sender before the step.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WithdrawalIdentity {
    /// The sender's org, 0 for an address in none.
    pub org: u64,
    /// Whether the sender may withdraw the token to the Tempo recipient.
    pub withdraw_ok: bool,
    /// Whether the sender may pay the fallback recipient the token in the zone; `None` when the
    /// fallback recipient is the sender or unread.
    pub fallback_ok: Option<bool>,
}

impl fmt::Display for Withdrawal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "withdrawal {}", self.requested.withdrawalIndex)
    }
}

/// What a step did to the ZoneIdentity registry, beside who could change it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Identity {
    /// Each committed call into the registry that returned, with its caller and the events it
    /// emitted; `None` when calls were not traced.
    pub calls: Option<Vec<IdentityCall>>,
    /// Every event the registry emitted.
    pub events: Vec<IZoneIdentityEvents>,
    /// How many registry slots the step changed.
    pub writes: usize,
    /// The registrar in effect before the step, zero once `AccessPolicy` abdication took
    /// effect; `None` when unread.
    pub registrar: Option<Address>,
    /// The highest org ID before and after the step; `None` when unread.
    pub org_count: Option<(u64, u64)>,
    /// The admin of each org the events name, before and after the step; unread ones are left
    /// out.
    pub admins: BTreeMap<u64, (Address, Address)>,
    /// The org of each account a membership event names, before and after the step; unread ones
    /// are left out.
    pub members: BTreeMap<Address, (u64, u64)>,
}

impl fmt::Display for Identity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("the ZoneIdentity registry")
    }
}

/// The outbox's per-block withdrawal cap around one step.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WithdrawalCap {
    /// `maxWithdrawalsPerBlock` before and after the step; 0 means no cap.
    pub max: (u32, u32),
    /// The requests counted against the cap before and after the step, each with the zone block
    /// it counts for.
    pub counted: ((u64, u32), (u64, u32)),
    /// The zone block the step ran in.
    pub block: u64,
}

impl fmt::Display for WithdrawalCap {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "withdrawal cap {} in block {}", self.max.1, self.block)
    }
}

/// What one `advanceTempo` did with the deposit-queue entries it imported, in queue order.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Settlement {
    /// Each imported entry, in queue order.
    pub entries: Vec<QueueEntry>,
    /// The inbox settlement events that name no imported entry.
    pub unmatched: Vec<String>,
}

/// The kind of a deposit-queue entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EntryKind {
    /// An encrypted user deposit.
    Deposit,
    /// A TIP-1094 transfer to a zone deposit address, with whether the sequencer rejected it.
    Virtual { rejected: bool },
    /// A withdrawal Tempo bounced back to the zone.
    BounceBack,
}

/// One deposit-queue entry an `advanceTempo` imported, with the settlement events naming it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QueueEntry {
    pub kind: EntryKind,
    /// The entry's hash-chain head, which its settlement events name.
    pub hash: B256,
    pub token: Address,
    pub amount: u128,
    /// The Tempo account a refund of the entry pays; `None` for a bounce-back, which has none.
    pub refund_to: Option<Address>,
    /// The inbox events naming the entry, in order.
    pub settled: Vec<Settled>,
}

impl fmt::Display for Settlement {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "settlement of {} queue entries", self.entries.len())
    }
}

impl fmt::Display for QueueEntry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:?} queue entry {}", self.kind, self.hash)
    }
}

/// How the inbox settled a deposit-queue entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Settled {
    /// Minted `amount` of `token` to `to`: `DepositProcessed`, `VirtualDepositProcessed` or
    /// `WithdrawalBounceBackProcessed`.
    Credited {
        token: Address,
        to: Address,
        amount: u128,
    },
    /// Refunded on Tempo instead: `DepositFailed`, or `VirtualDepositFailed` naming the resolved
    /// recipient `to`, with whether the registry or the token refuses that recipient the
    /// deposit, as the step found them (`None` when unread or unsure).
    Refused {
        to: Option<Address>,
        refusable: Option<bool>,
    },
    /// Parked for `to` to claim later: `WithdrawalBounceBackPending`.
    Parked { to: Address },
}

/// A call into the ZoneIdentity registry that returned.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IdentityCall {
    /// `msg.sender` of the call.
    pub caller: Address,
    /// The events the call emitted.
    pub events: Vec<IZoneIdentityEvents>,
}

impl fmt::Display for IdentityCall {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "a ZoneIdentity call from {}", self.caller)
    }
}
