//! The zone protocol checks (TIP-1160, TIP-1094, TIP-1180): what each zone step did to TIP-20
//! balances, the ZoneIdentity registry and the withdrawal queue, beside the ZoneIdentity state and
//! portal settings it ran against.

use std::{
    collections::{BTreeMap, BTreeSet},
    convert::Infallible,
    io,
};

use alloy_consensus::BlockHeader as _;
use alloy_primitives::{Address, B256, KECCAK256_EMPTY, Log, U256, keccak256};
use alloy_rlp::decode_exact;
use alloy_sol_types::{
    SolError as _, SolEvent as _, SolEventInterface as _, SolInterface as _, SolValue as _,
};
use evm2::{
    DatabaseError,
    evm::{AccountInfo, Database as _},
};
use invariants_core::{Effects, Frame, Outcome, Report};
use tempo_chainspec::TempoHardforks as _;
use tempo_contracts::{
    MULTICALL3_ADDRESS, PERMIT2_ADDRESS,
    precompiles::{
        IAccountKeychain, INonce, ISignatureVerifier, IStorageCredits, ITIP20,
        TIP403_REGISTRY_ADDRESS, ZonePortalCapability,
    },
    zones::{
        DecryptionData, Deposit, DepositType,
        IZoneAddressRegistry::MasterRegistered,
        IZoneIdentity::{
            IZoneIdentityCalls, IZoneIdentityEvents as Event, MemberAdded, MemberRemoved,
        },
        IZoneInbox,
        IZoneInbox::{
            DepositFailed, DepositProcessed, RefundClaimed, TokenEnabled,
            VirtualAddressKeyInitialized, VirtualDepositFailed, VirtualDepositProcessed,
            WithdrawalBounceBackPending,
        },
        IZoneOutbox::{
            self, WithdrawalRequested, WithdrawalSenderOrg, requestWithdrawal_0Call,
            requestWithdrawal_1Call,
        },
        LegacyWithdrawalBounceBackProcessed, Unauthorized, VirtualDeposit,
        WithdrawalBounceBackDeposit, WithdrawalBounceBackProcessed, ZONE_ADDRESS_REGISTRY_ADDRESS,
        ZONE_IDENTITY_ADDRESS, ZoneDepositAddress, ZoneIdentityError,
        ZonePortal::Role,
    },
};
use tempo_evm::TempoStateAccess;
use tempo_fuzz_engine::{CallState, StepState, invariant_infos};
use tempo_fuzz_types::InvariantInfo;
use tempo_invariants::{
    Ran,
    zone_protocol::{
        self, AddressKeys, BoundaryCode, CallEnd, Checkpoint, CreditEvent, EntryKind, Executed,
        Forged, Forks, Identity, IdentityCall, MasterRegistry, MirroredWrite, Movement,
        OutboxConfig, OutboxSetter, OutboxSetting, PausedRead, QueueEntry, QueuePositions,
        RefusedIdentityCall, RefusedTransfer, Registered, Route, ScopedRead, Settled, Settlement,
        TransferCall, Withdrawal, WithdrawalCap, WithdrawalIdentity,
    },
};
use tempo_precompiles::{
    ACCOUNT_KEYCHAIN_ADDRESS, NONCE_PRECOMPILE_ADDRESS, RECEIVE_POLICY_GUARD_ADDRESS,
    SIGNATURE_VERIFIER_ADDRESS, STORAGE_CREDITS_ADDRESS,
    dispatch::abi_decoder_config_for_spec,
    error::TempoPrecompileError,
    storage::{Handler, LayoutCtx, Slot, Storable, StorageActions, StorageOps},
    tip20::{ISSUER_ROLE, TIP20Token, is_tip20_prefix, tip20_slots},
    tip403_registry::{AuthRole, TIP403Registry},
    zone_factory::ZonePortalStorage,
};
use tempo_primitives::{TempoAddressExt as _, TempoHeader};
use zone_evm::ZoneEvmConfig;
use zone_precompiles::{
    L1StorageReader as _, ZoneOutbox,
    address_registry::{self, ZoneAddressRegistry},
    chaum_pedersen, ecies, ff1,
    inbox::ZoneInbox,
    tempo_state::{TEMPO_BLOCK_NUMBER_SLOT, slots::TEMPO_BLOCK_NUMBER_OFFSET},
    zone_identity::{TransferKind, ZoneIdentity},
};
use zone_primitives::constants::{TEMPO_STATE_ADDRESS, ZONE_INBOX_ADDRESS, ZONE_OUTBOX_ADDRESS};

use crate::{
    engine::{GENESIS, L1, SEQUENCER_ENCRYPTION_KEY},
    memo::Memo,
};

/// [`honest_decryption`]'s verdict by the deposit's ephemeral key and the decryption it carries.
static HONEST: Memo<(B256, u8, B256, u8, B256, B256), bool> = Memo::new(1 << 16);

/// The recipient an encrypted deposit's ciphertext opens to with [`SEQUENCER_ENCRYPTION_KEY`], by a
/// hash of the deposit and the portal it was made to.
static RECIPIENTS: Memo<B256, Option<Address>> = Memo::new(1 << 16);

/// The addresses whose code the T15 boundary removes, adds or keeps: the zone genesis
/// allocation's and the predeploys T15 deploys.
fn predeploys() -> BTreeSet<Address> {
    GENESIS
        .alloc
        .keys()
        .copied()
        .chain([
            PERMIT2_ADDRESS,
            MULTICALL3_ADDRESS,
            tempo_contracts::zones::ZONE_ADDRESS_REGISTRY_ADDRESS,
            ZONE_IDENTITY_ADDRESS,
        ])
        .collect()
}

/// The code hash at each predeploy after `state`'s step, where the state can say.
pub(crate) fn predeploy_codes(state: &StepState<'_, ZoneEvmConfig<L1>>) -> BTreeMap<Address, B256> {
    predeploys()
        .into_iter()
        .filter_map(|address| {
            let info = state.account(address)?;
            Some((address, info.map_or(KECCAK256_EMPTY, |info| info.code_hash)))
        })
        .collect()
}

/// The zone protocol checks, for the harness's catalog.
pub(crate) fn catalog() -> impl Iterator<Item = InvariantInfo> {
    invariant_infos(zone_protocol::CHECKS)
}

/// The registry's answer at call entry, before a revert can undo earlier calls in the batch.
#[derive(Debug, Clone, Copy)]
pub(crate) enum Permission {
    Read(bool),
    Transfer {
        from: Address,
        to: Address,
        route: Route,
    },
}

/// Snapshot the policy independently of the call's eventual outcome.
pub(crate) fn permission(frame: &Frame, state: &mut CallState<'_, '_>) -> Option<Permission> {
    if !frame.enters(frame.target) {
        return None;
    }
    let spec = state.spec();
    if spec.is_t15() && is_tip20_prefix(frame.target) {
        use ITIP20::ITIP20Calls as C;
        let config = abi_decoder_config_for_spec(spec);
        let ends = match C::abi_decode_with_config(&frame.input, config).ok()? {
            C::transfer(c) => Some((frame.caller, c.to)),
            C::transferWithMemo(c) => Some((frame.caller, c.to)),
            C::transferFrom(c) => Some((c.from, c.to)),
            C::transferFromWithMemo(c) => Some((c.from, c.to)),
            _ => None,
        };
        if let Some((from, to)) = ends {
            let route =
                state.with_read_only_storage_ctx(spec, StorageActions::disabled(), || {
                    route(frame.target, from, to)
                })?;
            return Some(Permission::Transfer { from, to, route });
        }
    }
    let accounts = scoped_accounts(frame.target, &frame.input, spec)?;
    if accounts.contains(&frame.caller) {
        return Some(Permission::Read(true));
    }
    if !spec.is_t15() {
        return Some(Permission::Read(false));
    }
    // From T15 the inbox's refunds and the outbox's pending withdrawals also answer the zero
    // caller, which an input may name as a transaction's sender.
    if frame.caller.is_zero() && [ZONE_INBOX_ADDRESS, ZONE_OUTBOX_ADDRESS].contains(&frame.target) {
        return Some(Permission::Read(true));
    }
    state
        .with_read_only_storage_ctx(spec, StorageActions::disabled(), || {
            ZoneIdentity::new().can_read_any(frame.caller, &accounts)
        })
        .ok()
        .map(Permission::Read)
}

/// Read the two memberships and both halves of the token edge from the active snapshot.
fn route(token: Address, from: Address, to: Address) -> Option<Route> {
    let identity = ZoneIdentity::new();
    let from_org = identity.members[from].read().ok()?;
    let to_org = identity.members[to].read().ok()?;
    let edge = identity.orgs[from_org].edges[to_org][token].read().ok()?;
    Some(Route {
        from_org,
        to_org,
        from_ok: edge.from_ok,
        to_ok: edge.to_ok,
    })
}

/// Judges the step `state` ends against the zone protocol checks. A pre-state checked on its own
/// ran nothing, so it breaks none of them.
pub(crate) fn check(
    state: &StepState<'_, ZoneEvmConfig<L1>>,
    forged: Vec<Forged>,
    permissions: &BTreeMap<usize, Permission>,
    started: Option<&BTreeMap<Address, B256>>,
    report: &mut Report,
) {
    if state.start() {
        return;
    }
    let reads = Reads { state, permissions };
    let mut executed = reads.executed();
    executed.forged = forged;
    executed.boundary = started.map_or_else(Vec::new, |started| reads.boundary(started));
    report.run(zone_protocol::CHECKS, &executed, Some(&state.env().spec));
}

/// Reads of the zone's state around one step, and of Tempo's at its anchor.
struct Reads<'a, 's> {
    state: &'a StepState<'s, ZoneEvmConfig<L1>>,
    permissions: &'a BTreeMap<usize, Permission>,
}

impl Reads<'_, '_> {
    fn effects(&self) -> &Effects<Ran> {
        self.state.effects()
    }

    /// What the step did, beside what it ran against.
    fn executed(&self) -> Executed {
        let effects = self.effects();
        let spec = self.state.env().spec;
        let user = effects.ran.tx().is_some_and(|tx| !tx.system);
        // Every Tempo read in a transaction is at the anchor it started with.
        let anchor = self.before(&anchor_slot());
        let portal = ZonePortalStorage::new(self.state.evm_config().portal_address());
        let enforced = if spec.is_t15() {
            anchor.and_then(|anchor| self.l1(&portal.identity_enforced, anchor))
        } else {
            Some(false)
        };

        // The fee settlement is the transaction's last log, paid to the block's beneficiary after
        // execution, so outside every call frame. A zone that charges no fee emits none, and a
        // transfer the transaction itself made to the beneficiary stays.
        let beneficiary = self.state.env().block.beneficiary;
        let mut logs = effects.logs.as_slice();
        let after_execution = |index: usize| {
            effects
                .calls
                .as_ref()
                .is_none_or(|calls| !calls.iter().any(|frame| frame.logs.contains(&index)))
        };
        if let Some((last, rest)) = logs.split_last()
            && user
            && after_execution(rest.len())
            && is_tip20_prefix(last.address)
            && ITIP20::Transfer::decode_log_data(&last.data).is_ok_and(|t| t.to == beneficiary)
        {
            logs = rest;
        }
        // The registry's own changes would change the route a transfer before them took.
        let identity_changed = effects.touched(ZONE_IDENTITY_ADDRESS);
        let transfers = logs
            .iter()
            .filter(|log| is_tip20_prefix(log.address))
            .filter_map(|log| {
                let transfer = ITIP20::Transfer::decode_log_data(&log.data).ok()?;
                let mut movement = Movement {
                    token: log.address,
                    from: transfer.from,
                    to: transfer.to,
                    amount: transfer.amount,
                    route: None,
                };
                let ends = [movement.from, movement.to];
                // A transfer into the inbox or outbox needs an edge like any other; what they pay
                // out moves internally.
                let governed = ends.iter().all(|end| !end.is_zero())
                    && movement.from != ZONE_INBOX_ADDRESS
                    && movement.from != ZONE_OUTBOX_ADDRESS;
                if user && governed && !movement.amount.is_zero() && !identity_changed {
                    movement.route = PreStep(self).with_read_only_storage_ctx(
                        spec,
                        StorageActions::disabled(),
                        || route(movement.token, movement.from, movement.to),
                    );
                }
                Some(movement)
            })
            .collect();
        let refunds = effects
            .events::<RefundClaimed>(ZONE_INBOX_ADDRESS)
            .into_iter()
            .map(|refund| (refund.recipient, refund.token, refund.amount))
            .collect();

        let outbox = ZoneOutbox::new();
        let sender_orgs: BTreeMap<u64, u64> = effects
            .events::<WithdrawalSenderOrg>(ZONE_OUTBOX_ADDRESS)
            .into_iter()
            .map(|event| (event.withdrawalIndex, event.senderOrg))
            .collect();
        let reveals = self.reveals();
        let withdrawals: Vec<Withdrawal> = effects
            .events::<WithdrawalRequested>(ZONE_OUTBOX_ADDRESS)
            .into_iter()
            .map(|requested| {
                let index = requested.withdrawalIndex;
                let fallback = self.after(&outbox.fallback_recipients[requested.fallbackNonce]);
                Withdrawal {
                    sender_org: sender_orgs.get(&index).copied().unwrap_or_default(),
                    reveal: reveals
                        .as_ref()
                        .and_then(|reveals| reveals.get(&index).copied()),
                    identity: (user && !identity_changed)
                        .then(|| self.withdrawal_identity(&requested, fallback))
                        .flatten(),
                    fallback,
                    requested,
                }
            })
            .collect();
        let index = &outbox.next_withdrawal_index;
        let withdrawal_index = self.before(index).zip(self.after(index));
        let withdrawal_cap = (user && !withdrawals.is_empty())
            .then(|| self.withdrawal_cap(&outbox))
            .flatten();
        let outbox_config = user
            .then(|| anchor.and_then(|anchor| self.outbox_config(&outbox, anchor, &portal)))
            .flatten();

        let removed = if spec.is_t15() {
            [PERMIT2_ADDRESS, MULTICALL3_ADDRESS]
                .into_iter()
                .filter_map(|address| {
                    let account = self.state.account(address)?;
                    let coded = account.is_some_and(|info| info.code_hash != KECCAK256_EMPTY);
                    Some((address, coded))
                })
                .collect()
        } else {
            BTreeMap::new()
        };

        let mut identity = self.identity(anchor, &portal);
        if user && spec.is_t15() {
            if !identity_changed && let Some(registrar) = identity.registrar {
                identity.refused = self.refused_identity(registrar);
            }
            if enforced == Some(true) {
                identity.refused_transfers = self.refused_transfers();
            }
        }

        Executed {
            user,
            inbox: ZONE_INBOX_ADDRESS,
            outbox: ZONE_OUTBOX_ADDRESS,
            enforced,
            transfers,
            refunds,
            withdrawal_cap,
            settlement: if user { None } else { self.settlement(&portal) },
            withdrawals,
            withdrawal_index,
            identity,
            removed,
            transfer_calls: user.then(|| self.transfer_calls()).flatten(),
            paused: if user {
                self.paused(anchor)
            } else {
                Vec::new()
            },
            mirrored_writes: self.mirrored_writes(),
            address_keys: self.address_keys(),
            reads: user.then(|| self.reads()).flatten(),
            forged: Vec::new(),
            checkpoint: if user { None } else { self.checkpoint() },
            boundary: Vec::new(),
            outbox_config,
            registry: self.registry(),
        }
    }

    /// Each predeploy's code after the step beside `started`'s, those of a zone started at T15,
    /// for a step that crossed into T15. A predeploy the input gave other code than genesis has
    /// no zone started at T15 to match, so it is left out, as is one the pre-state cannot say.
    fn boundary(&self, started: &BTreeMap<Address, B256>) -> Vec<BoundaryCode> {
        let code = |info: Option<AccountInfo>| info.map_or(KECCAK256_EMPTY, |info| info.code_hash);
        started
            .iter()
            .filter_map(|(&address, &started)| {
                let genesis = GENESIS
                    .alloc
                    .get(&address)
                    .and_then(|account| account.code.as_ref())
                    .filter(|code| !code.is_empty())
                    .map_or(KECCAK256_EMPTY, keccak256);
                (code(self.state.account_before(address)?) == genesis).then_some(())?;
                Some(BoundaryCode {
                    address,
                    crossed: code(self.state.account(address)?),
                    started,
                })
            })
            .collect()
    }

    /// The inbox's cursors around the step's `advanceTempoHeaders`, when one returned.
    fn checkpoint(&self) -> Option<Checkpoint> {
        let call = self
            .effects()
            .calls_of::<IZoneInbox::advanceTempoHeadersCall>(ZONE_INBOX_ADDRESS)
            .find(|(frame, _)| frame.committed && matches!(frame.outcome, Outcome::Return(_)))
            .map(|(_, call)| call)?;
        let inbox = ZoneInbox::new();
        let around = |number: &Slot<u64>, hash: &Slot<B256>| {
            Some((
                (self.before(number)?, self.before(hash)?),
                (self.after(number)?, self.after(hash)?),
            ))
        };
        let anchor = anchor_slot();
        Some(Checkpoint {
            headers: call.headers.len() as u64,
            anchor: (self.before(&anchor)?, self.after(&anchor)?),
            deposits: around(
                &inbox.processed_deposit_number,
                &inbox.processed_deposit_queue_hash,
            )?,
            tokens: around(
                &inbox.processed_enabled_token_count,
                &inbox.processed_token_enablement_hash,
            )?,
        })
    }

    /// Each transfer-family call on a zone TIP-20 from outside the inbox and outbox, decoded as
    /// the zone's rules decode it; `None` when calls were not traced.
    fn transfer_calls(&self) -> Option<Vec<TransferCall>> {
        let calls = self.effects().calls.as_ref()?;
        let config = abi_decoder_config_for_spec(self.state.env().spec);
        let transfers = calls
            .iter()
            .filter(|frame| {
                is_tip20_prefix(frame.target)
                    && frame.enters(frame.target)
                    && frame.caller != ZONE_INBOX_ADDRESS
                    && frame.caller != ZONE_OUTBOX_ADDRESS
            })
            .filter_map(|frame| {
                use ITIP20::ITIP20Calls as C;
                let call = C::abi_decode_with_config(&frame.input, config).ok()?;
                let end = match call {
                    C::transfer(_) | C::transferFrom(_) | C::transferFromWithMemo(_) => {
                        call_end(frame)?
                    }
                    // It returns nothing, so an empty return is its success.
                    C::transferWithMemo(_) if matches!(frame.outcome, Outcome::Return(_)) => {
                        CallEnd::Returned
                    }
                    C::transferWithMemo(_) => call_end(frame)?,
                    _ => return None,
                };
                Some(TransferCall {
                    token: frame.target,
                    caller: frame.caller,
                    end,
                })
            })
            .collect();
        Some(transfers)
    }

    /// Each `paused()` a zone TIP-20 answered, beside Tempo's flag at `anchor`.
    fn paused(&self, anchor: Option<u64>) -> Vec<PausedRead> {
        let l1 = self.state.evm_config().l1_reader();
        self.effects()
            .calls
            .iter()
            .flatten()
            .filter(|frame| is_tip20_prefix(frame.target) && frame.enters(frame.target))
            .filter(|frame| frame.decode::<ITIP20::pausedCall>().is_some())
            .filter_map(|frame| {
                let zone = frame.outcome.returns::<ITIP20::pausedCall>()?;
                let tempo = anchor.and_then(|anchor| {
                    let key = B256::from(tip20_slots::PAUSED);
                    let word: U256 = l1.read_l1_storage(frame.target, key, anchor).ok()?.into();
                    Some(!word.is_zero())
                });
                Some(PausedRead {
                    token: frame.target,
                    zone,
                    tempo,
                })
            })
            .collect()
    }

    /// The step's net writes to state the zone mirrors from Tempo.
    fn mirrored_writes(&self) -> Vec<MirroredWrite> {
        self.effects()
            .changes
            .iter()
            .filter(|change| change.before != change.after)
            .filter(|change| {
                change.address == TIP403_REGISTRY_ADDRESS
                    || (is_tip20_prefix(change.address) && change.slot == tip20_slots::PAUSED)
            })
            .map(|change| MirroredWrite {
                address: change.address,
                slot: change.slot,
            })
            .collect()
    }

    /// The inbox's deposit-address keys the step wrote or announced, and the version under each;
    /// `None` when it did neither.
    fn address_keys(&self) -> Option<AddressKeys> {
        let effects = self.effects();
        let initialized: Vec<u8> = effects
            .events::<VirtualAddressKeyInitialized>(ZONE_INBOX_ADDRESS)
            .into_iter()
            .map(|event| event.version)
            .collect();
        let written: BTreeSet<U256> = effects
            .changes_at(ZONE_INBOX_ADDRESS)
            .filter(|change| change.before != change.after)
            .map(|change| change.slot)
            .collect();
        let inbox = ZoneInbox::new();
        let mut versions: BTreeSet<u8> = (0..=u8::MAX)
            .filter(|&version| written.contains(&inbox.address_keys[version].slot()))
            .chain(initialized.iter().copied())
            .collect();
        if versions.is_empty() {
            return None;
        }
        let under: Vec<u8> = versions.iter().filter(|&&v| v > 1).map(|v| v - 1).collect();
        versions.extend(under);
        let keys = versions
            .into_iter()
            .filter_map(|version| {
                let slot = &inbox.address_keys[version];
                Some((version, self.before(slot).zip(self.after(slot))?))
            })
            .collect();
        Some(AddressKeys { keys, initialized })
    }

    /// Each account-scoped getter a zone precompile answered, with whether ZoneIdentity lets its
    /// caller read the accounts at call entry, even if the call or an ancestor later reverted;
    /// `None` when calls were not traced.
    fn reads(&self) -> Option<Vec<ScopedRead>> {
        let calls = self.effects().calls.as_ref()?;
        let spec = self.state.env().spec;
        let reads = calls
            .iter()
            .enumerate()
            .filter(|(_, frame)| frame.enters(frame.target))
            .filter_map(|(index, frame)| {
                let accounts = scoped_accounts(frame.target, &frame.input, spec)?;
                let end = call_end(frame)?;
                let caller = frame.caller;
                let delegated = match self.permissions.get(&index) {
                    Some(Permission::Read(allowed)) => Some(*allowed),
                    _ => None,
                };
                Some(ScopedRead {
                    target: frame.target,
                    caller,
                    accounts,
                    end,
                    delegated,
                })
            })
            .collect();
        Some(reads)
    }

    /// Each registry call that reverted with an access error, beside the registry as the step
    /// found it; the caller makes sure the step left the registry unchanged.
    fn refused_identity(&self, registrar: Address) -> Vec<RefusedIdentityCall> {
        let spec = self.state.env().spec;
        let identity = ZoneIdentity::new();
        let Some(org_count) = self.before(&identity.org_count) else {
            return Vec::new();
        };
        self.effects()
            .calls_to(ZONE_IDENTITY_ADDRESS)
            .filter(|frame| matches!(frame.kind, invariants_core::CallKind::Call))
            .filter_map(|frame| {
                let Outcome::Revert(data) = &frame.outcome else {
                    return None;
                };
                use ZoneIdentityError as E;
                match ZoneIdentityError::abi_decode(data).ok()? {
                    E::Unauthorized(_)
                    | E::UnknownOrg(_)
                    | E::InvalidAddress(_)
                    | E::AlreadyMember(_) => {}
                    E::OrgPolicyForbids(_) => return None,
                }
                let call = IZoneIdentityCalls::abi_decode(&frame.input).ok()?;
                let (orgs, accounts): (Vec<u64>, Vec<Address>) = match &call {
                    IZoneIdentityCalls::setOrgAdmin(c) => (vec![c.orgId], vec![]),
                    IZoneIdentityCalls::addMembers(c) => (vec![c.orgId], c.accounts.clone()),
                    IZoneIdentityCalls::removeMember(c) => (vec![], vec![c.account]),
                    IZoneIdentityCalls::setEdge(c) => (vec![c.fromOrg, c.toOrg], vec![]),
                    IZoneIdentityCalls::setL1Target(c) => (vec![c.orgId], vec![]),
                    IZoneIdentityCalls::setL1Policy(c) => (vec![c.orgId], vec![]),
                    IZoneIdentityCalls::setReader(c) => (vec![c.orgId], vec![]),
                    IZoneIdentityCalls::createOrg(_) => (vec![], vec![]),
                    _ => return None,
                };
                let mut members = BTreeMap::new();
                for account in &accounts {
                    members.insert(*account, self.before(&identity.members[*account])?);
                }
                // A removed member's org is named through its membership.
                let orgs = orgs.into_iter().chain(members.values().copied());
                let mut admins = BTreeMap::new();
                for org in orgs {
                    admins.insert(org, self.before(&identity.orgs[org].admin)?);
                }
                let reserved = accounts
                    .iter()
                    .copied()
                    .filter(|account| {
                        account.is_zero()
                            || account.is_virtual()
                            || zone_precompiles::is_zone_precompile(*account, spec)
                    })
                    .collect();
                Some(RefusedIdentityCall {
                    caller: frame.caller,
                    call,
                    registrar,
                    org_count,
                    admins,
                    members,
                    reserved,
                })
            })
            .collect()
    }

    /// Match a refusal to the route observed when that exact call began.
    fn refused_transfers(&self) -> Vec<RefusedTransfer> {
        let Some(calls) = &self.effects().calls else {
            return Vec::new();
        };
        self.permissions
            .iter()
            .filter_map(|(&index, permission)| {
                let &Permission::Transfer { from, to, route } = permission else {
                    return None;
                };
                let frame = calls.get(index)?;
                let Outcome::Revert(data) = &frame.outcome else {
                    return None;
                };
                let ZoneIdentityError::OrgPolicyForbids(_) =
                    ZoneIdentityError::abi_decode(data).ok()?
                else {
                    return None;
                };
                Some(RefusedTransfer {
                    token: frame.target,
                    from,
                    to,
                    route,
                })
            })
            .collect()
    }

    /// Whether each withdrawal request the step committed, by index, asked to reveal its sender's
    /// org; `None` when calls were not traced.
    fn reveals(&self) -> Option<BTreeMap<u64, bool>> {
        let effects = self.effects();
        effects.calls.as_ref()?;
        let mut reveals = BTreeMap::new();
        let frames = effects
            .calls_to(ZONE_OUTBOX_ADDRESS)
            .filter(|frame| frame.committed && matches!(frame.outcome, Outcome::Return(_)));
        for frame in frames {
            let reveal = match frame.decode::<requestWithdrawal_1Call>() {
                Some(call) => call.revealOrg,
                None if frame.decode::<requestWithdrawal_0Call>().is_some() => false,
                None => continue,
            };
            let requested = effects
                .logs_of(frame)
                .iter()
                .filter(|log| log.address == ZONE_OUTBOX_ADDRESS)
                .filter_map(|log| WithdrawalRequested::decode_log_data(&log.data).ok());
            for requested in requested {
                reveals.insert(requested.withdrawalIndex, reveal);
            }
        }
        Some(reveals)
    }

    /// What ZoneIdentity allowed `requested`'s sender, with `fallback` as its fallback
    /// recipient, as the registry stood before the step: its own rules, run read-only on the
    /// pre-step state.
    fn withdrawal_identity(
        &self,
        requested: &WithdrawalRequested,
        fallback: Option<Address>,
    ) -> Option<WithdrawalIdentity> {
        let WithdrawalRequested {
            sender, token, to, ..
        } = *requested;
        let spec = self.state.env().spec;
        PreStep(self)
            .with_read_only_storage_ctx(spec, StorageActions::disabled(), || {
                let identity = ZoneIdentity::new();
                let fallback_ok = match fallback {
                    Some(fallback) if fallback != sender => {
                        Some(identity.allows(token, sender, fallback, TransferKind::InZone)?)
                    }
                    _ => None,
                };
                Ok::<_, TempoPrecompileError>(WithdrawalIdentity {
                    org: identity.member_org(sender)?,
                    withdraw_ok: identity.allows(token, sender, to, TransferKind::Withdrawal)?,
                    fallback_ok,
                })
            })
            .ok()
    }

    /// What the step did to the ZoneIdentity registry, beside its registrar at `anchor`.
    fn identity(&self, anchor: Option<u64>, portal: &ZonePortalStorage) -> Identity {
        let effects = self.effects();
        let events: Vec<Event> = effects
            .logs_from(ZONE_IDENTITY_ADDRESS)
            .filter_map(decode_identity)
            .collect();
        let writes = effects.changes_at(ZONE_IDENTITY_ADDRESS).count();
        if events.is_empty() && writes == 0 && effects.calls_to(ZONE_IDENTITY_ADDRESS).count() == 0
        {
            return Identity::default();
        }
        let calls = effects.calls.as_ref().map(|_| {
            effects
                .calls_to(ZONE_IDENTITY_ADDRESS)
                .filter(|frame| frame.committed && matches!(frame.outcome, Outcome::Return(_)))
                .map(|frame| IdentityCall {
                    caller: frame.caller,
                    events: effects
                        .logs_of(frame)
                        .iter()
                        .filter(|log| log.address == ZONE_IDENTITY_ADDRESS)
                        .filter_map(decode_identity)
                        .collect(),
                })
                .collect()
        });
        let registrar = anchor.and_then(|anchor| {
            // Abdicating `AccessPolicy` ends the registrar's powers once it takes effect.
            let abdicated_at = self.l1(
                portal.abdication_effective_at(ZonePortalCapability::AccessPolicy),
                anchor,
            )?;
            if abdicated_at != 0 && self.state.env().block.timestamp >= U256::from(abdicated_at) {
                return Some(Address::ZERO);
            }
            self.l1(&portal.identity_registrar, anchor)
        });

        let identity = ZoneIdentity::new();
        let count = &identity.org_count;
        let org_count = self.before(count).zip(self.after(count));
        let mut admins = BTreeMap::new();
        let mut members = BTreeMap::new();
        let mut edges = BTreeMap::new();
        for event in &events {
            if let Event::EdgeUpdated(e) = event {
                let edge = &identity.orgs[e.fromOrg].edges[e.toOrg][e.token];
                if let Some(halves) = self.before(&edge.from_ok).zip(self.before(&edge.to_ok)) {
                    edges.insert((e.fromOrg, e.toOrg, e.token), halves);
                }
            }
            let (orgs, account) = match event {
                Event::OrgCreated(e) => ([Some(e.orgId), None], None),
                Event::OrgAdminUpdated(e) => ([Some(e.orgId), None], None),
                Event::MemberAdded(MemberAdded { account, orgId })
                | Event::MemberRemoved(MemberRemoved { account, orgId }) => {
                    ([Some(*orgId), None], Some(*account))
                }
                Event::EdgeUpdated(e) => ([Some(e.fromOrg), Some(e.toOrg)], None),
                Event::L1TargetUpdated(e) => ([Some(e.orgId), None], None),
                Event::L1PolicyUpdated(e) => ([Some(e.orgId), None], None),
                Event::ReaderUpdated(e) => ([Some(e.orgId), None], None),
            };
            for org in orgs.into_iter().flatten() {
                let admin = &identity.orgs[org].admin;
                if let Some(read) = self.before(admin).zip(self.after(admin)) {
                    admins.insert(org, read);
                }
            }
            let member = account.map(|account| (account, &identity.members[account]));
            if let Some((account, slot)) = member
                && let Some(org) = self.before(slot).zip(self.after(slot))
            {
                members.insert(account, org);
            }
        }
        Identity {
            calls,
            events,
            writes,
            registrar,
            org_count,
            admins,
            members,
            edges,
            refused: Vec::new(),
            refused_transfers: Vec::new(),
        }
    }

    /// The outbox's per-block withdrawal cap and count around the step.
    fn withdrawal_cap(&self, outbox: &ZoneOutbox) -> Option<WithdrawalCap> {
        let max = &outbox.max_withdrawals_per_block;
        let block = &outbox.current_block_number;
        let counted = &outbox.withdrawals_this_block;
        Some(WithdrawalCap {
            max: (self.before(max)?, self.after(max)?),
            counted: (
                (self.before(block)?, self.before(counted)?),
                (self.after(block)?, self.after(counted)?),
            ),
            block: self.state.env().block.number.try_into().ok()?,
        })
    }

    /// The outbox's Tempo gas rate and withdrawal cap around the step, the portal's maximum gas
    /// rate and pause at `anchor`, and every committed setter call; `None` when calls were not
    /// traced.
    fn outbox_config(
        &self,
        outbox: &ZoneOutbox,
        anchor: u64,
        portal: &ZonePortalStorage,
    ) -> Option<OutboxConfig> {
        let calls = self.effects().calls.as_ref()?;
        let setters = calls
            .iter()
            .filter(|frame| {
                frame.enters(ZONE_OUTBOX_ADDRESS)
                    && frame.committed
                    && matches!(frame.outcome, Outcome::Return(_))
            })
            .filter_map(|frame| {
                let set = if let Some(call) = frame.decode::<IZoneOutbox::setTempoGasRateCall>() {
                    OutboxSetting::GasRate(call._tempoGasRate)
                } else {
                    let call = frame.decode::<IZoneOutbox::setMaxWithdrawalsPerBlockCall>()?;
                    OutboxSetting::MaxPerBlock(call._maxWithdrawalsPerBlock)
                };
                Some(OutboxSetter {
                    caller: frame.caller,
                    sequencer: self
                        .l1(&portal.role[frame.caller], anchor)
                        .map(|role| role == u8::from(Role::Sequencer)),
                    set,
                })
            })
            .collect();
        let rate = &outbox.tempo_gas_rate;
        let max = &outbox.max_withdrawals_per_block;
        Some(OutboxConfig {
            gas_rate: (self.before(rate)?, self.after(rate)?),
            max_per_block: (self.before(max)?, self.after(max)?),
            max_gas_rate: self.l1(&portal.max_tempo_gas_rate, anchor),
            pause_expiry: self.l1(&portal.pause_expiry, anchor),
            timestamp: self.state.env().block.timestamp.try_into().ok()?,
            setters,
        })
    }

    /// What the step's `advanceTempo` did with each deposit-queue entry it imported, matched to
    /// the inbox events naming it; `None` for any other step or when calls were not traced.
    fn settlement(&self, portal: &ZonePortalStorage) -> Option<Settlement> {
        let effects = self.effects();
        let call = effects
            .calls_of::<IZoneInbox::advanceTempoCall>(ZONE_INBOX_ADDRESS)
            .find(|(frame, _)| frame.committed && matches!(frame.outcome, Outcome::Return(_)))
            .map(|(_, call)| call)?;
        let spec = self.state.env().spec;
        let mut tail = self.before(&ZoneInbox::new().processed_deposit_queue_hash)?;
        let mut entries = Vec::with_capacity(call.deposits.len());
        // Deposits are judged against the anchor `advanceTempo` advanced to.
        let anchor = self.after(&anchor_slot());
        // Each queued encrypted deposit takes the next decryption, in queue order.
        let mut decryptions = call.decryptions.iter();
        // The queue hash, token, Tempo originator and amount of each entry ZoneIdentity and the
        // token admit to its recipient: virtual deposits, and encrypted ones the call decrypts as
        // the sequencer's key does.
        let mut admissible: Vec<(B256, Address, Address, u128)> = Vec::new();
        for queued in &call.deposits {
            let data = &queued.depositData;
            // The zone account an entry pays, and whether an encrypted or virtual deposit resolves
            // to none.
            let mut to = None;
            let mut unresolved = false;
            let mut originator = None;
            let (entry, encoded) = match queued.depositType {
                DepositType::Deposit => {
                    let deposit = Deposit::abi_decode(data).ok()?;
                    let decryption = decryptions.next();
                    match anchor.and_then(|anchor| self.deposit_recipient(portal, &deposit, anchor))
                    {
                        Some(Some(recipient)) => {
                            to = Some(recipient);
                            // Admission is judged on the shared secret the key derives and a valid
                            // proof of it: anything else must be refunded, never credited.
                            if decryption.is_some_and(|d| honest_decryption(&deposit, d)) {
                                originator = Some(deposit.sender);
                            } else {
                                unresolved = true;
                            }
                        }
                        Some(None) => unresolved = true,
                        None => {}
                    }
                    let entry = (EntryKind::Deposit, deposit.token, deposit.amount);
                    let refund = Some(deposit.tempoRefundRecipient);
                    (
                        (entry, refund),
                        (DepositType::Deposit, deposit, tail).abi_encode_params(),
                    )
                }
                DepositType::ZoneVirtual => {
                    let deposit = VirtualDeposit::abi_decode(data).ok()?;
                    let kind = EntryKind::Virtual {
                        rejected: queued.rejected,
                    };
                    match self.virtual_recipient(deposit.destination) {
                        Some(Some(recipient)) => to = Some(recipient),
                        Some(None) => unresolved = true,
                        None => {}
                    }
                    let entry = (kind, deposit.token, deposit.amount);
                    let refund = Some(deposit.originator);
                    originator = refund;
                    (
                        (entry, refund),
                        (DepositType::ZoneVirtual, deposit, tail).abi_encode_params(),
                    )
                }
                DepositType::WithdrawalBounceBack => {
                    let deposit = WithdrawalBounceBackDeposit::abi_decode(data).ok()?;
                    let fallback = &ZoneOutbox::new().fallback_recipients[deposit.fallback_nonce()];
                    to = self
                        .before(fallback)
                        .filter(|recipient| !recipient.is_zero());
                    let entry = (EntryKind::BounceBack, deposit.token, deposit.amount);
                    let encoded = (DepositType::WithdrawalBounceBack, deposit, tail);
                    ((entry, None), encoded.abi_encode_params())
                }
                _ => return None,
            };
            tail = keccak256(encoded);
            let ((kind, token, amount), refund_to) = entry;
            if let Some(originator) = originator {
                admissible.push((tail, token, originator, amount));
            }
            entries.push(QueueEntry {
                kind,
                hash: tail,
                token,
                amount,
                refund_to,
                to,
                unresolved,
                settled: Vec::new(),
            });
        }

        let processed = &ZoneInbox::new().processed_deposit_number;
        let positions = match anchor {
            Some(anchor) if !self.state.evm_config().portal_address().is_zero() => (|| {
                Some(QueuePositions {
                    processed: (self.before(processed)?, self.after(processed)?),
                    settled: self.l1(&portal.last_processed_deposit_number, anchor)?,
                    count: self.l1(&portal.deposit_count, anchor)?,
                })
            })(),
            _ => None,
        };
        let enforced = match spec.is_t15() {
            true => anchor.and_then(|anchor| self.l1(&portal.identity_enforced, anchor)),
            false => Some(false),
        };
        let enabled: Vec<Address> = effects
            .events::<TokenEnabled>(ZONE_INBOX_ADDRESS)
            .into_iter()
            .map(|enabled| enabled.token)
            .collect();
        // What the step minted of `token` before its log `index`: the earlier entries' credits a
        // later entry's supply cap counts.
        let minted = |token: Address, index: usize| -> U256 {
            effects.logs[..index]
                .iter()
                .filter(|log| log.address == token)
                .filter_map(|log| ITIP20::Transfer::decode_log_data(&log.data).ok())
                .filter(|transfer| transfer.from.is_zero())
                .map(|transfer| transfer.amount)
                .sum()
        };

        // Whether ZoneIdentity or the token refuses the admissible queued deposit `hash` to `to`,
        // with the supply the earlier entries minted, judged on the deposit the queue holds, not
        // on what the event names. A token the same step enabled is judged as its enablement
        // initialized it, before any deposit.
        let refusable = |hash: B256, to: Address, index: usize, credited: bool| -> Option<bool> {
            let (anchor, enforced) = (anchor?, enforced?);
            let &(_, token, originator, amount) = admissible.iter().find(|q| q.0 == hash)?;
            // A credit's own mint counts only when it is logged before the credit and after the
            // previous inbox event, so an earlier entry's identical mint is never taken for it: a
            // credit without one is judged on the supply the earlier entries minted, not skipped.
            let start = effects.logs[..index]
                .iter()
                .rposition(|log| log.address == ZONE_INBOX_ADDRESS)
                .map_or(0, |previous| previous + 1);
            let own = credited
                && effects.logs[start..index]
                    .iter()
                    .filter(|log| log.address == token)
                    .filter_map(|log| ITIP20::Transfer::decode_log_data(&log.data).ok())
                    .any(|transfer| {
                        transfer.from.is_zero()
                            && transfer.to == to
                            && transfer.amount == U256::from(amount)
                    });
            let earlier = match own {
                true => minted(token, index).checked_sub(U256::from(amount))?,
                false => minted(token, index),
            };
            let enabled = enabled
                .contains(&token)
                .then(|| minted(token, effects.logs.len()));
            self.refuses_deposit(
                anchor,
                enforced,
                token,
                originator,
                to,
                U256::from(amount) + earlier,
                enabled,
            )
        };

        fn by_hash(entries: &[QueueEntry], hash: B256) -> Option<usize> {
            entries.iter().position(|entry| entry.hash == hash)
        }
        let mut bounce_backs = entries
            .iter()
            .enumerate()
            .filter(|(_, entry)| entry.kind == EntryKind::BounceBack)
            .map(|(index, _)| index)
            .collect::<Vec<_>>()
            .into_iter();
        let mut unmatched = Vec::new();
        // The inbox walks the queue in order, so each event names the entry it settles last or a
        // later one.
        let (mut last, mut misordered) = (None::<usize>, None);
        let inbox_logs = effects
            .logs
            .iter()
            .enumerate()
            .filter(|(_, log)| log.address == ZONE_INBOX_ADDRESS);
        for (index, log) in inbox_logs {
            let data = &log.data;
            let (entry, settled) = if let Ok(e) = DepositProcessed::decode_log_data(data) {
                let settled = Settled::Credited {
                    token: e.token,
                    to: e.to,
                    amount: e.amount,
                    event: CreditEvent::Deposit,
                    refusable: refusable(e.depositHash, e.to, index, true),
                };
                (by_hash(&entries, e.depositHash), settled)
            } else if let Ok(e) = DepositFailed::decode_log_data(data) {
                // The event names no recipient: judged on the one the ciphertext names.
                let recipient =
                    by_hash(&entries, e.depositHash).and_then(|position| entries[position].to);
                let settled = Settled::Refused {
                    to: None,
                    refusable: recipient.and_then(|to| refusable(e.depositHash, to, index, false)),
                    named: None,
                };
                (by_hash(&entries, e.depositHash), settled)
            } else if let Ok(e) = VirtualDepositProcessed::decode_log_data(data) {
                // The credit's own mint, logged before its event, is no earlier entry's.
                let refusable = refusable(e.depositHash, e.to, index, true);
                let settled = Settled::Credited {
                    token: e.token,
                    to: e.to,
                    amount: e.amount,
                    event: CreditEvent::Virtual,
                    refusable,
                };
                (by_hash(&entries, e.depositHash), settled)
            } else if let Ok(e) = VirtualDepositFailed::decode_log_data(data) {
                let refusable = refusable(e.depositHash, e.to, index, false);
                let settled = Settled::Refused {
                    to: Some(e.to),
                    refusable,
                    named: Some((e.token, e.originator, e.amount)),
                };
                (by_hash(&entries, e.depositHash), settled)
            } else if let Ok(e) = WithdrawalBounceBackProcessed::decode_log_data(data) {
                let settled = Settled::Credited {
                    token: e.token,
                    to: e.zoneFallbackRecipient,
                    amount: e.amount,
                    event: CreditEvent::BounceBack,
                    refusable: None,
                };
                (bounce_backs.next(), settled)
            } else if let Ok(e) = LegacyWithdrawalBounceBackProcessed::decode_log_data(data) {
                let settled = Settled::Credited {
                    token: e.token,
                    to: e.zoneFallbackRecipient,
                    amount: e.amount,
                    event: CreditEvent::BounceBack,
                    refusable: None,
                };
                (bounce_backs.next(), settled)
            } else if let Ok(e) = WithdrawalBounceBackPending::decode_log_data(data) {
                let settled = Settled::Parked {
                    token: e.token,
                    to: e.zoneFallbackRecipient,
                    amount: e.amount,
                };
                (bounce_backs.next(), settled)
            } else {
                continue;
            };
            match entry {
                Some(position) => {
                    if let Some(previous) = last.filter(|&previous| position < previous) {
                        misordered.get_or_insert_with(|| {
                            format!("{settled:?} for entry {position} after entry {previous}")
                        });
                    }
                    last = Some(position);
                    entries[position].settled.push(settled);
                }
                None => unmatched.push(format!("{settled:?}")),
            }
        }
        let inbox = ZoneInbox::new();
        let mut parked = BTreeMap::new();
        for settled in entries.iter().flat_map(|entry| &entry.settled) {
            if let Settled::Parked { token, to, .. } = *settled {
                let slot = inbox.withdrawal_bounce_backs[token][to].slot();
                let words = self
                    .word_before(ZONE_INBOX_ADDRESS, slot)
                    .zip(self.word(ZONE_INBOX_ADDRESS, slot));
                if let Some(words) = words {
                    parked.insert((token, to), words);
                }
            }
        }
        // A zone runs Tempo's hardfork schedule, so it tells Tempo's fork at the header.
        let forks = decode_exact::<TempoHeader>(&call.header)
            .ok()
            .map(|header| Forks {
                tempo: self
                    .state
                    .evm_config()
                    .chain_spec()
                    .tempo_hardfork_at(header.timestamp()),
                zone: spec,
            });
        Some(Settlement {
            entries,
            unmatched,
            misordered,
            positions,
            parked,
            forks,
        })
    }

    /// What the step did to the zone address registry; `None` when it changed none of its slots
    /// and emitted no event, or when its next master ID is unread.
    fn registry(&self) -> Option<MasterRegistry> {
        let effects = self.effects();
        let events = effects.events::<MasterRegistered>(ZONE_ADDRESS_REGISTRY_ADDRESS);
        let changed: BTreeSet<U256> = effects
            .changes_at(ZONE_ADDRESS_REGISTRY_ADDRESS)
            .filter(|change| change.before != change.after)
            .map(|change| change.slot)
            .collect();
        if events.is_empty() && changed.is_empty() {
            return None;
        }
        let registry = ZoneAddressRegistry::new();
        let next = &registry.next_master_id;
        let mut explained = BTreeSet::from([next.slot()]);
        let registered = events
            .into_iter()
            .map(|event| {
                let id = u32::from_be_bytes(event.masterId.0);
                let recipient = &registry.recipients[id];
                let creator = &registry.creators[id];
                let record = &registry.registrations[event.requestHash];
                explained.extend([recipient.slot(), creator.slot(), record.slot()]);
                Registered {
                    stored: self.after(recipient).zip(self.after(creator)),
                    record: self.before(record).zip(self.after(record)),
                    event,
                }
            })
            .collect();
        Some(MasterRegistry {
            next: (self.before(next)?, self.after(next)?),
            registered,
            unexplained: changed.difference(&explained).copied().collect(),
        })
    }

    /// Whether ZoneIdentity, at `enforced`, or `token` refuses `to` a deposit of `amount` from
    /// the Tempo account `originator`, before the step and at `anchor` for the state Tempo
    /// mirrors: the same rules the inbox's mint runs. `None` when unread.
    ///
    /// `enabled` holds what the step minted of a token it enabled: such a token is read after
    /// the step, which nothing but its deposits' mints changed after enablement, so its supply
    /// is taken without them.
    #[allow(clippy::too_many_arguments)]
    fn refuses_deposit(
        &self,
        anchor: u64,
        enforced: bool,
        token: Address,
        originator: Address,
        to: Address,
        amount: U256,
        enabled: Option<U256>,
    ) -> Option<bool> {
        let spec = self.state.env().spec;
        Mirrored(self, anchor, enabled.map(|_| token))
            .with_read_only_storage_ctx(spec, StorageActions::disabled(), || {
                if enforced
                    && !ZoneIdentity::new().allows(token, originator, to, TransferKind::Deposit)?
                {
                    return Ok(true);
                }
                if to.is_zero()
                    || to.is_virtual()
                    || is_tip20_prefix(to)
                    // +T15: TIP-20 reserves the zone deposit address prefix as a recipient.
                    || (spec.is_t15() && ZoneDepositAddress::is_reserved(&to))
                    // +T6: TIP-20 reserves the receive-policy guard as a mint destination.
                    || (spec.is_t6() && to == RECEIVE_POLICY_GUARD_ADDRESS)
                {
                    return Ok(true);
                }
                let registry = TIP403Registry::new();
                if registry
                    .validate_receive_policy(token, ZONE_INBOX_ADDRESS, to)?
                    .is_some()
                {
                    return Ok(true);
                }
                let tip20 = TIP20Token::from_address(token)?;
                let role = match spec.is_t13() {
                    true => AuthRole::recipient(),
                    false => AuthRole::mint_recipient(),
                };
                Ok::<_, TempoPrecompileError>(
                    tip20.paused()?
                        || !tip20.has_role_internal(ZONE_INBOX_ADDRESS, ISSUER_ROLE)?
                        || !registry.is_authorized_as(tip20.transfer_policy_id()?, to, role)?
                        || tip20
                            .total_supply()?
                            .saturating_sub(enabled.unwrap_or_default())
                            .saturating_add(amount)
                            > tip20.supply_cap()?,
                )
            })
            .ok()
    }

    /// The word at `slot` of `address` after the step; `None` when the pre-state cannot say.
    fn word(&self, address: Address, slot: U256) -> Option<U256> {
        self.state.forget_missed();
        let read = self.state.database().get_storage(&address, &slot);
        if self.state.missed() {
            return None;
        }
        read.ok()
    }

    /// The zone account an encrypted deposit pays, recovered independently of the inbox and of the
    /// decryption the sequencer supplied: its ciphertext opened with the private key the sequencer
    /// holds, [`SEQUENCER_ENCRYPTION_KEY`], when the key the deposit names on Tempo at `anchor` is
    /// that key. `Some(None)` when its ciphertext does not open with that key, so the inbox can
    /// only refund it; `None` when the state cannot say or the deposit names a key the harness
    /// does not hold, such as a recorded zone's own sequencer key.
    fn deposit_recipient(
        &self,
        portal: &ZonePortalStorage,
        deposit: &Deposit,
        anchor: u64,
    ) -> Option<Option<Address>> {
        let index = usize::try_from(deposit.keyIndex).ok()?;
        let named = &portal.encryption_keys[index];
        let named = (
            self.l1(&named.x, anchor)?,
            self.l1(&named.y_parity, anchor)?,
        );
        let secret = k256::SecretKey::from_slice(SEQUENCER_ENCRYPTION_KEY.as_slice()).ok()?;
        if named != ecies::compressed_x_and_parity(secret.public_key().as_affine()) {
            return None;
        }
        let portal_address = self.state.evm_config().portal_address();
        let mut key = deposit.abi_encode();
        key.extend_from_slice(portal_address.as_slice());
        let Ok(recipient) = RECIPIENTS.get_or_try_insert(keccak256(key), || {
            let payload = &deposit.encrypted;
            let decrypted = ecies::decrypt_deposit(
                &secret,
                &payload.ephemeralPubkeyX,
                payload.ephemeralPubkeyYParity,
                &payload.ciphertext,
                &payload.nonce.0,
                &payload.tag.0,
                portal_address,
                deposit.keyIndex,
                deposit.sender,
            );
            Ok::<_, Infallible>(decrypted.map(|decrypted| decrypted.to))
        });
        Some(recipient)
    }

    /// The zone account a virtual deposit to `destination` resolves to, read independently of the
    /// inbox: the registry's recipient for the master ID the zone's address key decrypts.
    /// `Some(None)` when it resolves to none, `None` when the state cannot say.
    fn virtual_recipient(&self, destination: Address) -> Option<Option<Address>> {
        let zone_id = address_registry::zone_id(self.state.evm_config().portal_address());
        let Some(address) = ZoneDepositAddress::decode(&destination)
            .filter(|address| address.version != 0 && address.zone_id == zone_id)
        else {
            return Some(None);
        };
        // Keys are written once, possibly by the same `advanceTempo` before its deposits.
        let key = self.after(&ZoneInbox::new().address_keys[address.version])?;
        if key.is_zero() {
            return Some(None);
        }
        let plaintext = ff1::decrypt(&key.0, address.version, zone_id, address.ciphertext.0);
        let master_id = u32::from_be_bytes(plaintext[..4].try_into().ok()?);
        let recipient = self.before(&ZoneAddressRegistry::new().recipients[master_id])?;
        Some((!recipient.is_zero()).then_some(recipient))
    }

    /// `slot` after the step.
    fn after<T: Storable>(&self, slot: &Slot<T>) -> Option<T> {
        decode(slot, self.word(slot.address(), slot.slot())?)
    }

    /// `slot` before the step: as the step found it if it changed it, as it is otherwise.
    fn before<T: Storable>(&self, slot: &Slot<T>) -> Option<T> {
        decode(slot, self.word_before(slot.address(), slot.slot())?)
    }

    /// The word at `slot` of `address` before the step; `None` when the pre-state cannot say.
    fn word_before(&self, address: Address, slot: U256) -> Option<U256> {
        let changed = self
            .effects()
            .changes_at(address)
            .find(|change| change.slot == slot);
        match changed {
            Some(change) => Some(change.before),
            None => self.word(address, slot),
        }
    }

    /// `slot` on Tempo at `anchor`.
    fn l1<T: Storable>(&self, slot: &Slot<T>, anchor: u64) -> Option<T> {
        let l1 = self.state.evm_config().l1_reader();
        let word = l1
            .read_l1_storage(slot.address(), B256::from(slot.slot()), anchor)
            .ok()?;
        decode(slot, word.into())
    }
}

/// The zone's storage as a step found it, for a precompile's own read-only logic.
struct PreStep<'r, 'a, 's>(&'r Reads<'a, 's>);

/// Selects [`PreStep`]'s [`TempoStateAccess`] implementation.
struct PreStepAccess;

impl TempoStateAccess<PreStepAccess> for PreStep<'_, '_, '_> {
    fn basic(&mut self, _: Address) -> Result<AccountInfo, DatabaseError> {
        Ok(AccountInfo::default())
    }

    fn sload(&mut self, address: Address, key: U256) -> Result<U256, DatabaseError> {
        self.0.word_before(address, key).ok_or_else(|| {
            DatabaseError::new(io::Error::other("a slot the pre-state cannot say"), false)
        })
    }
}

/// The zone's storage as a step found it, with the TIP-403 registry and TIP-20 pause flags the zone
/// mirrors from Tempo read at an anchor, for a precompile's own read-only logic.
/// With a token the step enabled, whose storage it reads after the step.
struct Mirrored<'r, 'a, 's>(&'r Reads<'a, 's>, u64, Option<Address>);

impl TempoStateAccess<PreStepAccess> for Mirrored<'_, '_, '_> {
    fn basic(&mut self, _: Address) -> Result<AccountInfo, DatabaseError> {
        Ok(AccountInfo::default())
    }

    fn sload(&mut self, address: Address, key: U256) -> Result<U256, DatabaseError> {
        let unread =
            || DatabaseError::new(io::Error::other("a slot the pre-state cannot say"), false);
        let spec = self.0.state.env().spec;
        let mirrored = address == TIP403_REGISTRY_ADDRESS
            || (spec.is_t15() && is_tip20_prefix(address) && key == tip20_slots::PAUSED);
        if !mirrored && self.2 == Some(address) {
            return self.0.word(address, key).ok_or_else(unread);
        }
        if !mirrored {
            return self.0.word_before(address, key).ok_or_else(unread);
        }
        let l1 = self.0.state.evm_config().l1_reader();
        l1.read_l1_storage(address, B256::from(key), self.1)
            .map(Into::into)
            .map_err(|_| unread())
    }
}

/// How `frame` ended, as the zone's access rules tell; `None` when it halted, as out of gas
/// before the rules ran, or returned nothing, as a call to an account without code does.
fn call_end(frame: &Frame) -> Option<CallEnd> {
    Some(match &frame.outcome {
        Outcome::Return(data) if data.is_empty() => return None,
        Outcome::Return(_) => CallEnd::Returned,
        Outcome::Revert(data) if data[..] == Unauthorized {}.abi_encode()[..] => {
            CallEnd::Unauthorized
        }
        Outcome::Revert(_) => CallEnd::Failed,
        Outcome::Halt => return None,
    })
}

/// The accounts a call to a zone precompile's account-scoped getter reads, decoded as the zone's
/// rules decode it; `None` for any other call.
fn scoped_accounts(
    target: Address,
    input: &[u8],
    spec: tempo_chainspec::hardfork::TempoHardfork,
) -> Option<Vec<Address>> {
    let config = abi_decoder_config_for_spec(spec);
    if is_tip20_prefix(target) {
        use ITIP20::ITIP20Calls as C;
        return match C::abi_decode_with_config(input, config).ok()? {
            C::balanceOf(c) => Some(vec![c.account]),
            C::allowance(c) => Some(vec![c.owner, c.spender]),
            C::nonces(c) => Some(vec![c.owner]),
            _ => None,
        };
    }
    if target == NONCE_PRECOMPILE_ADDRESS {
        use INonce::INonceCalls as C;
        return match C::abi_decode_with_config(input, config).ok()? {
            C::getNonce(c) => Some(vec![c.account]),
            #[allow(unreachable_patterns)]
            _ => None,
        };
    }
    if target == STORAGE_CREDITS_ADDRESS {
        use IStorageCredits::IStorageCreditsCalls as C;
        return match C::abi_decode_with_config(input, config).ok()? {
            C::balanceOf(c) => Some(vec![c.account]),
            C::modeOf(c) => Some(vec![c.account]),
            C::budgetOf(c) => Some(vec![c.account]),
            _ => None,
        };
    }
    // Before T15 the zone forwards every signature verifier call unchanged.
    if target == SIGNATURE_VERIFIER_ADDRESS && spec.is_t15() {
        use ISignatureVerifier::ISignatureVerifierCalls as C;
        return match C::abi_decode_with_config(input, config).ok()? {
            C::verifyKeychain(c) => Some(vec![c.account]),
            C::verifyKeychainAdmin(c) => Some(vec![c.account]),
            _ => None,
        };
    }
    if target == ACCOUNT_KEYCHAIN_ADDRESS {
        use IAccountKeychain::IAccountKeychainCalls as C;
        return match C::abi_decode_with_config(input, config).ok()? {
            C::getKey(c) => Some(vec![c.account]),
            C::getRemainingLimit(c) => Some(vec![c.account]),
            C::getRemainingLimitWithPeriod(c) => Some(vec![c.account]),
            C::getAllowedCalls(c) => Some(vec![c.account]),
            C::isKeyAuthorizationWitnessBurned(c) => Some(vec![c.account]),
            C::isAdminKey(c) => Some(vec![c.account]),
            _ => None,
        };
    }
    // From T15 the inbox reveals a refund only to its owner, a reader ZoneIdentity lets read it or
    // the zero caller, and the outbox reveals its pending withdrawals only to the zero caller;
    // `read_permission` admits the zero caller.
    if target == ZONE_INBOX_ADDRESS && spec.is_t15() {
        use IZoneInbox::IZoneInboxCalls as C;
        return match C::abi_decode_with_config(input, config).ok()? {
            C::refunds(c) => Some(vec![c.owner]),
            _ => None,
        };
    }
    if target == ZONE_OUTBOX_ADDRESS && spec.is_t15() {
        use IZoneOutbox::IZoneOutboxCalls as C;
        return match C::abi_decode_with_config(input, config).ok()? {
            C::pendingWithdrawalsCount(_) | C::getPendingWithdrawals(_) => Some(Vec::new()),
            _ => None,
        };
    }
    None
}

/// Whether `decryption` carries the shared secret the sequencer's key derives for `deposit`,
/// with a Chaum-Pedersen proof the inbox accepts, as an honest sequencer proves it. Only then must
/// the inbox decrypt the deposit as the key does.
fn honest_decryption(deposit: &Deposit, decryption: &DecryptionData) -> bool {
    let payload = &deposit.encrypted;
    let key = (
        payload.ephemeralPubkeyX,
        payload.ephemeralPubkeyYParity,
        decryption.sharedSecret,
        decryption.sharedSecretYParity,
        decryption.cpProof.s,
        decryption.cpProof.c,
    );
    let Ok(honest) = HONEST.get_or_try_insert(key, || {
        Ok::<_, Infallible>(proves_shared_secret(deposit, decryption))
    });
    honest
}

/// [`honest_decryption`], recomputed.
fn proves_shared_secret(deposit: &Deposit, decryption: &DecryptionData) -> bool {
    let Ok(secret) = k256::SecretKey::from_slice(SEQUENCER_ENCRYPTION_KEY.as_slice()) else {
        return false;
    };
    let payload = &deposit.encrypted;
    let derived = ecies::compute_ecdh_proof(
        &secret,
        &payload.ephemeralPubkeyX,
        payload.ephemeralPubkeyYParity,
    )
    .is_some_and(|proof| {
        // The inbox also accepts the compact 0x05 tag for an even y, the point 0x02 names.
        let parity = match decryption.sharedSecretYParity {
            0x05 => 0x02,
            parity => parity,
        };
        (proof.shared_secret, proof.shared_secret_y_parity) == (decryption.sharedSecret, parity)
    });
    let (key_x, key_y_parity) = ecies::compressed_x_and_parity(secret.public_key().as_affine());
    derived
        && chaum_pedersen::verify(
            &payload.ephemeralPubkeyX.0,
            payload.ephemeralPubkeyYParity,
            &decryption.sharedSecret.0,
            decryption.sharedSecretYParity,
            &key_x.0,
            key_y_parity,
            &decryption.cpProof,
        )
}

/// The Tempo block number the zone is anchored to.
fn anchor_slot() -> Slot<u64> {
    Slot::new_with_ctx(
        TEMPO_BLOCK_NUMBER_SLOT,
        LayoutCtx::packed(TEMPO_BLOCK_NUMBER_OFFSET),
        TEMPO_STATE_ADDRESS,
    )
}

fn decode_identity(log: &Log) -> Option<Event> {
    Event::decode_raw_log(log.topics(), &log.data.data).ok()
}

/// Decodes the single-slot value `slot` holds from its `word`.
fn decode<T: Storable>(slot: &Slot<T>, word: U256) -> Option<T> {
    T::load(&Word(word), slot.slot(), slot.ctx()).ok()
}

/// One storage word, read-only.
struct Word(U256);

impl StorageOps for Word {
    fn store(&mut self, _: U256, _: U256) -> tempo_precompiles::Result<()> {
        Err(TempoPrecompileError::Fatal("a read-only word".into()))
    }

    fn load(&self, _: U256) -> tempo_precompiles::Result<U256> {
        Ok(self.0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempo_contracts::zones::{ChaumPedersenProof, DepositPayload};

    /// A deposit to the fixture key and the decryption an honest sequencer gives it.
    fn honestly_decrypted() -> (Deposit, DecryptionData) {
        let secret = k256::SecretKey::from_slice(SEQUENCER_ENCRYPTION_KEY.as_slice()).unwrap();
        let (key_x, key_y_parity) = ecies::compressed_x_and_parity(secret.public_key().as_affine());
        let args = ecies::encrypt_deposit(
            &key_x,
            key_y_parity,
            Address::repeat_byte(0x11),
            B256::ZERO,
            Address::repeat_byte(0x22),
            Address::repeat_byte(0x33),
            U256::ZERO,
        )
        .unwrap();
        let deposit = Deposit {
            token: Address::ZERO,
            sender: Address::repeat_byte(0x22),
            amount: 1,
            tempoRefundRecipient: Address::repeat_byte(0x22),
            keyIndex: U256::ZERO,
            encrypted: DepositPayload {
                ephemeralPubkeyX: args.eph_pub_x,
                ephemeralPubkeyYParity: args.eph_pub_y_parity,
                ciphertext: args.ciphertext.into(),
                nonce: args.nonce.into(),
                tag: args.tag.into(),
            },
        };
        let proof =
            ecies::compute_ecdh_proof(&secret, &args.eph_pub_x, args.eph_pub_y_parity).unwrap();
        let decryption = DecryptionData {
            sharedSecret: proof.shared_secret,
            sharedSecretYParity: proof.shared_secret_y_parity,
            cpProof: proof.cp_proof,
        };
        (deposit, decryption)
    }

    #[test]
    fn only_a_proven_shared_secret_admits_an_encrypted_deposit() {
        let (deposit, decryption) = honestly_decrypted();
        assert!(honest_decryption(&deposit, &decryption));

        let mut forged = decryption.clone();
        forged.cpProof = ChaumPedersenProof {
            s: B256::repeat_byte(1),
            c: decryption.cpProof.c,
        };
        assert!(
            !honest_decryption(&deposit, &forged),
            "an invalid proof lets the inbox refund"
        );

        let mut wrong = decryption;
        wrong.sharedSecretYParity ^= 1;
        assert!(
            !honest_decryption(&deposit, &wrong),
            "another point lets the inbox refund"
        );
    }
}
