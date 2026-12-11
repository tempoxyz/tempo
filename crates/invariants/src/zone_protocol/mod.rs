//! Zone protocol rules a zone transaction is judged against (TIP-1160, TIP-1094 and the zone
//! spec): which TIP-20 transfers a zone admits, who may mint and burn, who may change the
//! ZoneIdentity registry (TIP-1180), and what a withdrawal request commits.
//!
//! A producer reads [`Executed`] from one step: the TIP-20 movements and zone system events its
//! logs show, beside the ZoneIdentity state and portal settings it ran against.

use std::{collections::BTreeMap, fmt};

use alloy_primitives::{Address, B256, U256};
use tempo_contracts::zones::{
    IZoneAddressRegistry::MasterRegistered,
    IZoneIdentity::{IZoneIdentityCalls, IZoneIdentityEvents},
    IZoneOutbox::WithdrawalRequested,
};

use crate::TempoHardfork;

mod checks;

pub use checks::{CHECKS, admitted};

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
    /// Each transfer-family call (`transfer`, `transferFrom` and their memo forms) a user
    /// transaction made on a zone TIP-20 from outside the inbox and outbox; `None` when calls
    /// were not traced or for any other step.
    pub transfer_calls: Option<Vec<TransferCall>>,
    /// Each `paused()` a zone TIP-20 answered in the step, beside Tempo's flag at the anchor.
    pub paused: Vec<PausedRead>,
    /// The slots the step wrote that the zone mirrors from Tempo: a TIP-20's `paused` flag or
    /// any of the TIP-403 registry's.
    pub mirrored_writes: Vec<MirroredWrite>,
    /// The inbox's deposit-address keys around the step; `None` when unread.
    pub address_keys: Option<AddressKeys>,
    /// Each account-scoped getter a user transaction called, with whether its caller may read
    /// the accounts it names; `None` when calls were not traced or for any other step.
    pub reads: Option<Vec<ScopedRead>>,
    /// The forged `advanceTempo` calls a producer simulated, without committing them, before
    /// the block the step opens imported its own; empty for any other step.
    pub forged: Vec<Forged>,
    /// What a checkpoint-only block's `advanceTempoHeaders` moved; `None` for any other step, or
    /// when calls were not traced or the cursors were unread.
    pub checkpoint: Option<Checkpoint>,
    /// At the first T15 step of a zone that ran blocks before T15, the code of each predeploy
    /// the input left as genesis has it, beside the code a zone started at T15 holds there; empty
    /// for any other step.
    pub boundary: Vec<BoundaryCode>,
    /// The outbox's sequencer-set parameters around a user step, beside the portal's at the
    /// anchor; `None` for any other step, or when calls were not traced.
    pub outbox_config: Option<OutboxConfig>,
    /// What the step did to the TIP-1094 zone address registry; `None` when it changed none of
    /// its slots and emitted no event, or when its next master ID is unread.
    pub registry: Option<MasterRegistry>,
}

/// What one step did to the zone address registry's master bindings.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MasterRegistry {
    /// The next master ID to assign, before and after the step.
    pub next: (u64, u64),
    /// Each `MasterRegistered` the registry emitted, in order.
    pub registered: Vec<Registered>,
    /// Each registry slot the step changed that no registration it announced accounts for: not
    /// the next master ID, nor the recipient, creator or request record of a master an event
    /// names.
    pub unexplained: Vec<U256>,
}

impl fmt::Display for MasterRegistry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("the zone address registry")
    }
}

/// A `MasterRegistered` event, beside what the registry holds for it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Registered {
    pub event: MasterRegistered,
    /// The recipient and creator stored under the event's master ID after the step; `None` when
    /// unread.
    pub stored: Option<(Address, Address)>,
    /// The record of the event's request hash, its master ID plus one or zero when unrecorded,
    /// before and after the step; `None` when unread.
    pub record: Option<(u64, u64)>,
}

/// The outbox's `tempoGasRate` and `maxWithdrawalsPerBlock` around a user step, the portal's
/// limits at the anchor, and the setter calls into the outbox the step committed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OutboxConfig {
    /// `tempoGasRate` before and after the step.
    pub gas_rate: (u128, u128),
    /// `maxWithdrawalsPerBlock` before and after the step.
    pub max_per_block: (u32, u32),
    /// The portal's `maxTempoGasRate` at the anchor; `None` when unread.
    pub max_gas_rate: Option<u128>,
    /// The portal's pause expiry at the anchor; `None` when unread.
    pub pause_expiry: Option<u64>,
    /// The zone block's timestamp.
    pub timestamp: u64,
    /// Each `setTempoGasRate` and `setMaxWithdrawalsPerBlock` into the outbox that returned and
    /// persisted, in order.
    pub setters: Vec<OutboxSetter>,
}

impl fmt::Display for OutboxConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "outbox gas rate {} -> {}, withdrawal cap {} -> {}",
            self.gas_rate.0, self.gas_rate.1, self.max_per_block.0, self.max_per_block.1
        )
    }
}

/// A committed outbox setter call.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OutboxSetter {
    pub caller: Address,
    /// Whether the caller holds the portal's sequencer role at the anchor; `None` when unread.
    pub sequencer: Option<bool>,
    /// What it set.
    pub set: OutboxSetting,
}

/// The parameter an [`OutboxSetter`] set, to its value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OutboxSetting {
    GasRate(u128),
    MaxPerBlock(u32),
}

impl fmt::Display for OutboxSetter {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.set {
            OutboxSetting::GasRate(rate) => {
                write!(f, "{} setTempoGasRate({rate})", self.caller)
            }
            OutboxSetting::MaxPerBlock(max) => {
                write!(f, "{} setMaxWithdrawalsPerBlock({max})", self.caller)
            }
        }
    }
}

/// The code at a predeploy after a zone crossed into T15, and at a zone started at T15.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BoundaryCode {
    pub address: Address,
    /// The code hash the crossing zone holds.
    pub crossed: B256,
    /// The code hash a zone started at T15 holds after its first block.
    pub started: B256,
}

impl fmt::Display for BoundaryCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "the code at {}", self.address)
    }
}

/// The inbox's cursors around an `advanceTempoHeaders` that returned, each before and after.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Checkpoint {
    /// The Tempo headers the call imported.
    pub headers: u64,
    /// The Tempo block number the zone is anchored to.
    pub anchor: (u64, u64),
    /// The processed deposit number and queue hash.
    pub deposits: ((u64, B256), (u64, B256)),
    /// The processed token-enablement count and hash.
    pub tokens: ((u64, B256), (u64, B256)),
}

impl fmt::Display for Checkpoint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "an advanceTempoHeaders over {} headers", self.headers)
    }
}

/// A forged `advanceTempo`: the call a block opens with, changed as a dishonest sequencer would.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Forged {
    /// What the forger changed.
    pub fault: &'static str,
    /// Whether the change is to decryptions' proofs alone, which the inbox answers by refunding
    /// the deposits it cannot decrypt rather than by rejecting the call.
    pub refunds: bool,
    pub end: CallEnd,
    /// The credits the call made that rest on a decryption: one per `DepositProcessed` it
    /// emitted, or each TIP-20 mint no `VirtualDepositProcessed` or bounce-back credit announces,
    /// if more.
    pub credited: usize,
}

impl fmt::Display for Forged {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "an advanceTempo with {}", self.fault)
    }
}

/// How a call ended, as far as a zone's access rules tell.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CallEnd {
    /// It returned.
    Returned,
    /// It reverted with the zone's `Unauthorized()`.
    Unauthorized,
    /// It reverted with any other error, or halted.
    Failed,
}

/// A transfer-family call on a zone TIP-20.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TransferCall {
    pub token: Address,
    /// `msg.sender` of the call.
    pub caller: Address,
    pub end: CallEnd,
}

impl fmt::Display for TransferCall {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "a transfer call on {} from {}", self.token, self.caller)
    }
}

/// A zone TIP-20's answer to `paused()`, beside Tempo's flag for the token at the anchor.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PausedRead {
    pub token: Address,
    /// What the zone answered.
    pub zone: bool,
    /// Tempo's `paused` flag at the anchor; `None` when unread.
    pub tempo: Option<bool>,
}

impl fmt::Display for PausedRead {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "paused() of {}", self.token)
    }
}

/// The inbox's TIP-1094 deposit-address keys around one step.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AddressKeys {
    /// The key of each version the step wrote or an event named, before and after the step,
    /// zero when uninitialized, beside the version before each newly initialized one; unread
    /// ones are left out.
    pub keys: BTreeMap<u8, (B256, B256)>,
    /// The versions `VirtualAddressKeyInitialized` events named, in order.
    pub initialized: Vec<u8>,
}

impl fmt::Display for AddressKeys {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("the inbox's deposit-address keys")
    }
}

/// A call to a getter that reads accounts a zone keeps private, such as `balanceOf`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScopedRead {
    /// The contract called.
    pub target: Address,
    /// `msg.sender` of the call.
    pub caller: Address,
    /// The accounts the getter reads.
    pub accounts: Vec<Address>,
    pub end: CallEnd,
    /// Whether ZoneIdentity lets the caller read any of the accounts, as it stood before the
    /// step, or from T15 the caller is zero and the target the inbox or outbox: always false
    /// before T15; `None` when unread or when the step changed the registry.
    pub delegated: Option<bool>,
}

impl fmt::Display for ScopedRead {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "a read of {:?} on {} by {}",
            self.accounts, self.target, self.caller
        )
    }
}

/// One TIP-20 `Transfer`: a mint from the zero address, a burn to it, or a transfer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Movement {
    pub token: Address,
    pub from: Address,
    pub to: Address,
    pub amount: U256,
    /// The ZoneIdentity route from `from` to `to` for `token` before the step; `None` when
    /// unread, when the step changed the registry, or for a mint, a burn, or a movement in a
    /// system transaction.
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
    /// The sending and receiving halves of each `(from org, to org, token)` edge an
    /// `EdgeUpdated` event names, before the step; unread ones are left out.
    pub edges: BTreeMap<(u64, u64, Address), (bool, bool)>,
    /// Each registry call a user transaction made that reverted with one of the registry's
    /// access errors, while the step left the registry unchanged; empty when calls were not
    /// traced or the registrar is unread.
    pub refused: Vec<RefusedIdentityCall>,
    /// Each transfer-family call a user transaction made that reverted with `OrgPolicyForbids`
    /// while the zone enforced ZoneIdentity and the step left the registry unchanged.
    pub refused_transfers: Vec<RefusedTransfer>,
}

/// A registry call refused with `Unauthorized`, `UnknownOrg`, `InvalidAddress` or
/// `AlreadyMember`, beside the registry as the step found it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RefusedIdentityCall {
    /// `msg.sender` of the call.
    pub caller: Address,
    pub call: IZoneIdentityCalls,
    /// The registrar in effect, zero once `AccessPolicy` abdication took effect.
    pub registrar: Address,
    /// The highest org ID.
    pub org_count: u64,
    /// The admin of each org the call names, zero for none.
    pub admins: BTreeMap<u64, Address>,
    /// The org of each account the call names, 0 for none.
    pub members: BTreeMap<Address, u64>,
    /// The accounts the call names that no org may hold: zero, virtual or a zone precompile.
    pub reserved: Vec<Address>,
}

impl fmt::Display for RefusedIdentityCall {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:?} from {}", self.call, self.caller)
    }
}

/// A transfer-family call refused with `OrgPolicyForbids`, beside the route the registry gave it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RefusedTransfer {
    pub token: Address,
    /// The owner whose funds would move.
    pub from: Address,
    pub to: Address,
    pub route: Route,
}

impl fmt::Display for RefusedTransfer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "a transfer of {} from {} to {}",
            self.token, self.from, self.to
        )
    }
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
    /// The first inbox settlement event naming an entry before one an earlier event settled.
    pub misordered: Option<String>,
    /// The queue positions around the import; `None` when unread.
    pub positions: Option<QueuePositions>,
    /// The inbox's held bounce-back balance, as the raw storage word, before and after the step
    /// for each token and recipient a parked bounce-back names; unread ones are left out.
    pub parked: BTreeMap<(Address, Address), (U256, U256)>,
    /// The hardforks the call ran across; `None` when its header does not decode.
    pub forks: Option<Forks>,
}

/// The hardforks around one `advanceTempo`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Forks {
    /// Tempo's at the header the call imported.
    pub tempo: TempoHardfork,
    /// The zone block's.
    pub zone: TempoHardfork,
}

/// The TIP-1171 deposit-queue positions one `advanceTempo` ran against.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct QueuePositions {
    /// The inbox's processed deposit number `P` before and after the step.
    pub processed: (u64, u64),
    /// The portal's settled deposit number `S` at the anchor the step advanced to.
    pub settled: u64,
    /// The portal's deposit count `N` at that anchor.
    pub count: u64,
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
    /// The zone account the entry pays: for a bounce-back the fallback recipient its withdrawal
    /// stored, for an encrypted deposit the recipient its ciphertext authenticates, for a virtual
    /// deposit the registry's recipient its address resolves to; `None` when unread or
    /// unresolved.
    pub to: Option<Address>,
    /// Whether the entry is a deposit the harness read resolves to no recipient, so the inbox may
    /// not credit it: an encrypted deposit whose ciphertext does not open with the sequencer key
    /// it names, or whose decryption does not carry that key's shared secret with a valid proof,
    /// which the inbox refunds; a virtual deposit whose address does not
    /// decode for the zone, whose key is unset or whose master ID is unregistered, which it
    /// refunds silently.
    pub unresolved: bool,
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

/// The event family a credit was announced with, which must match its queue entry's kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CreditEvent {
    /// `DepositProcessed`.
    Deposit,
    /// `VirtualDepositProcessed`.
    Virtual,
    /// `WithdrawalBounceBackProcessed`, at either signature.
    BounceBack,
}

impl CreditEvent {
    /// Whether this event credits an entry of `kind`.
    pub fn credits(self, kind: EntryKind) -> bool {
        matches!(
            (self, kind),
            (Self::Deposit, EntryKind::Deposit)
                | (Self::Virtual, EntryKind::Virtual { .. })
                | (Self::BounceBack, EntryKind::BounceBack)
        )
    }
}

/// How the inbox settled a deposit-queue entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Settled {
    /// Minted `amount` of `token` to `to`: `DepositProcessed`, `VirtualDepositProcessed` or
    /// `WithdrawalBounceBackProcessed`, as `event` tells, with whether ZoneIdentity or the
    /// token refuses an encrypted or virtual deposit's recipient the deposit, as the step found
    /// them (`None` for bounce-backs, or when unread or unsure).
    Credited {
        token: Address,
        to: Address,
        amount: u128,
        event: CreditEvent,
        refusable: Option<bool>,
    },
    /// Refunded on Tempo instead: `DepositFailed`, or `VirtualDepositFailed` naming the resolved
    /// recipient `to`, with whether the registry or the token refuses the deposit's recipient
    /// (for `DepositFailed`, the one its ciphertext names) the deposit, as the step found them
    /// (`None` when unread or unsure, or when the sequencer did not decrypt it as its key does).
    Refused {
        to: Option<Address>,
        refusable: Option<bool>,
        /// The token, originator and amount a `VirtualDepositFailed` names; `None` for a
        /// `DepositFailed`, which names none.
        named: Option<(Address, Address, u128)>,
    },
    /// Parked for `to` to claim later: `WithdrawalBounceBackPending`, naming the `amount` of
    /// `token` it holds.
    Parked {
        token: Address,
        to: Address,
        amount: u128,
    },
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

/// A write to state the zone mirrors from Tempo.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MirroredWrite {
    /// The written account.
    pub address: Address,
    /// The written slot.
    pub slot: U256,
}

impl fmt::Display for MirroredWrite {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "slot {:#x} of {}", self.slot, self.address)
    }
}
