//! The zone protocol checks (TIP-1160, TIP-1094, TIP-1180): what each zone step did to TIP-20
//! balances, the ZoneIdentity registry and the withdrawal queue, beside the ZoneIdentity state and
//! portal settings it ran against.

use std::{collections::BTreeMap, io};

use alloy_primitives::{Address, B256, KECCAK256_EMPTY, Log, U256, keccak256};
use alloy_sol_types::{SolEvent as _, SolEventInterface as _, SolValue as _};
use evm2::{
    DatabaseError,
    evm::{AccountInfo, Database as _},
};
use invariants_core::{Effects, Outcome, Report};
use tempo_contracts::{
    MULTICALL3_ADDRESS, PERMIT2_ADDRESS,
    precompiles::{ITIP20, TIP403_REGISTRY_ADDRESS, ZonePortalCapability},
    zones::{
        Deposit, DepositType,
        IZoneIdentity::{IZoneIdentityEvents as Event, MemberAdded, MemberRemoved},
        IZoneInbox,
        IZoneInbox::{
            DepositFailed, DepositProcessed, RefundClaimed, TokenEnabled, VirtualDepositFailed,
            VirtualDepositProcessed, WithdrawalBounceBackPending,
        },
        IZoneOutbox::{
            WithdrawalRequested, WithdrawalSenderOrg, requestWithdrawal_0Call,
            requestWithdrawal_1Call,
        },
        LegacyWithdrawalBounceBackProcessed, VirtualDeposit, WithdrawalBounceBackDeposit,
        WithdrawalBounceBackProcessed, ZONE_IDENTITY_ADDRESS, ZoneDepositAddress,
    },
};
use tempo_evm::TempoStateAccess;
use tempo_fuzz_engine::{StepState, invariant_infos};
use tempo_fuzz_types::InvariantInfo;
use tempo_invariants::{
    Ran,
    zone_protocol::{
        self, EntryKind, Executed, Identity, IdentityCall, Movement, QueueEntry, Route, Settled,
        Settlement, Withdrawal, WithdrawalCap, WithdrawalIdentity,
    },
};
use tempo_precompiles::{
    error::TempoPrecompileError,
    storage::{LayoutCtx, Slot, Storable, StorageActions, StorageOps},
    tip20::{ISSUER_ROLE, TIP20Token, is_tip20_prefix, tip20_slots},
    tip403_registry::{AuthRole, TIP403Registry},
    zone_factory::ZonePortalStorage,
};
use tempo_primitives::TempoAddressExt as _;
use zone_evm::ZoneEvmConfig;
use zone_precompiles::{
    L1StorageReader as _, ZoneOutbox,
    inbox::ZoneInbox,
    tempo_state::{TEMPO_BLOCK_NUMBER_SLOT, slots::TEMPO_BLOCK_NUMBER_OFFSET},
    zone_identity::{TransferKind, ZoneIdentity},
};
use zone_primitives::constants::{TEMPO_STATE_ADDRESS, ZONE_INBOX_ADDRESS, ZONE_OUTBOX_ADDRESS};

use crate::engine::L1;

/// The zone protocol checks, for the harness's catalog.
pub(crate) fn catalog() -> impl Iterator<Item = InvariantInfo> {
    invariant_infos(zone_protocol::CHECKS)
}

/// Judges the step `state` ends against the zone protocol checks. A pre-state checked on its own
/// ran nothing, so it breaks none of them.
pub(crate) fn check(state: &StepState<'_, ZoneEvmConfig<L1>>, report: &mut Report) {
    if state.start() {
        return;
    }
    let executed = Reads { state }.executed();
    report.run(zone_protocol::CHECKS, &executed, Some(&state.env().spec));
}

/// Reads of the zone's state around one step, and of Tempo's at its anchor.
struct Reads<'a, 's> {
    state: &'a StepState<'s, ZoneEvmConfig<L1>>,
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

        // The fee settlement is the transaction's last log, paid to the block's beneficiary.
        let beneficiary = self.state.env().block.beneficiary;
        let mut logs = effects.logs.as_slice();
        if let Some((last, rest)) = logs.split_last()
            && user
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
                let governed = ends.iter().all(|end| {
                    !end.is_zero() && *end != ZONE_INBOX_ADDRESS && *end != ZONE_OUTBOX_ADDRESS
                });
                if user && governed && !movement.amount.is_zero() && !identity_changed {
                    movement.route = self.route(&movement);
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
            identity: self.identity(anchor, &portal),
            removed,
        }
    }

    /// The ZoneIdentity route `movement` took, as the registry stood before the step.
    fn route(&self, movement: &Movement) -> Option<Route> {
        let identity = ZoneIdentity::new();
        let from_org = self.before(&identity.members[movement.from])?;
        let to_org = self.before(&identity.members[movement.to])?;
        let edge = &identity.orgs[from_org].edges[to_org][movement.token];
        Some(Route {
            from_org,
            to_org,
            from_ok: self.before(&edge.from_ok)?,
            to_ok: self.before(&edge.to_ok)?,
        })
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
        for event in &events {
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
        for queued in &call.deposits {
            let data = &queued.depositData;
            let (entry, encoded) = match queued.depositType {
                DepositType::Deposit => {
                    let deposit = Deposit::abi_decode(data).ok()?;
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
                    let entry = (kind, deposit.token, deposit.amount);
                    let refund = Some(deposit.originator);
                    (
                        (entry, refund),
                        (DepositType::ZoneVirtual, deposit, tail).abi_encode_params(),
                    )
                }
                DepositType::WithdrawalBounceBack => {
                    let deposit = WithdrawalBounceBackDeposit::abi_decode(data).ok()?;
                    let entry = (EntryKind::BounceBack, deposit.token, deposit.amount);
                    let encoded = (DepositType::WithdrawalBounceBack, deposit, tail);
                    ((entry, None), encoded.abi_encode_params())
                }
                _ => return None,
            };
            tail = keccak256(encoded);
            let ((kind, token, amount), refund_to) = entry;
            entries.push(QueueEntry {
                kind,
                hash: tail,
                token,
                amount,
                refund_to,
                settled: Vec::new(),
            });
        }

        // Deposits are judged against the anchor `advanceTempo` advanced to.
        let anchor = self.after(&anchor_slot());
        let enforced = match spec.is_t15() {
            true => anchor.and_then(|anchor| self.l1(&portal.identity_enforced, anchor)),
            false => Some(false),
        };
        let enabled: Vec<Address> = effects
            .events::<TokenEnabled>(ZONE_INBOX_ADDRESS)
            .into_iter()
            .map(|enabled| enabled.token)
            .collect();
        let minted = |token: Address| -> U256 {
            effects
                .events::<ITIP20::Transfer>(token)
                .into_iter()
                .filter(|transfer| transfer.from.is_zero())
                .map(|transfer| transfer.amount)
                .sum()
        };

        fn by_hash(entries: &mut [QueueEntry], hash: B256) -> Option<&mut QueueEntry> {
            entries.iter_mut().find(|entry| entry.hash == hash)
        }
        let mut bounce_backs = entries
            .iter()
            .enumerate()
            .filter(|(_, entry)| entry.kind == EntryKind::BounceBack)
            .map(|(index, _)| index)
            .collect::<Vec<_>>()
            .into_iter();
        let mut unmatched = Vec::new();
        for log in effects.logs_from(ZONE_INBOX_ADDRESS) {
            let data = &log.data;
            let (entry, settled) = if let Ok(e) = DepositProcessed::decode_log_data(data) {
                let settled = Settled::Credited {
                    token: e.token,
                    to: e.to,
                    amount: e.amount,
                };
                (by_hash(&mut entries, e.depositHash), settled)
            } else if let Ok(e) = DepositFailed::decode_log_data(data) {
                let settled = Settled::Refused {
                    to: None,
                    refusable: None,
                };
                (by_hash(&mut entries, e.depositHash), settled)
            } else if let Ok(e) = VirtualDepositProcessed::decode_log_data(data) {
                let settled = Settled::Credited {
                    token: e.token,
                    to: e.to,
                    amount: e.amount,
                };
                (by_hash(&mut entries, e.depositHash), settled)
            } else if let Ok(e) = VirtualDepositFailed::decode_log_data(data) {
                let refusable = match (anchor, enforced) {
                    (Some(anchor), Some(enforced)) if !enabled.contains(&e.token) => self
                        .refuses_deposit(
                            anchor,
                            enforced,
                            e.token,
                            e.originator,
                            e.to,
                            U256::from(e.amount) + minted(e.token),
                        ),
                    _ => None,
                };
                let settled = Settled::Refused {
                    to: Some(e.to),
                    refusable,
                };
                (by_hash(&mut entries, e.depositHash), settled)
            } else if let Ok(e) = WithdrawalBounceBackProcessed::decode_log_data(data) {
                let settled = Settled::Credited {
                    token: e.token,
                    to: e.zoneFallbackRecipient,
                    amount: e.amount,
                };
                (
                    bounce_backs.next().map(|index| &mut entries[index]),
                    settled,
                )
            } else if let Ok(e) = LegacyWithdrawalBounceBackProcessed::decode_log_data(data) {
                let settled = Settled::Credited {
                    token: e.token,
                    to: e.zoneFallbackRecipient,
                    amount: e.amount,
                };
                (
                    bounce_backs.next().map(|index| &mut entries[index]),
                    settled,
                )
            } else if let Ok(e) = WithdrawalBounceBackPending::decode_log_data(data) {
                let settled = Settled::Parked {
                    to: e.zoneFallbackRecipient,
                };
                (
                    bounce_backs.next().map(|index| &mut entries[index]),
                    settled,
                )
            } else {
                continue;
            };
            match entry {
                Some(entry) => entry.settled.push(settled),
                None => unmatched.push(format!("{settled:?}")),
            }
        }
        Some(Settlement { entries, unmatched })
    }

    /// Whether ZoneIdentity, at `enforced`, or `token` refuses `to` a deposit of `amount` from
    /// the Tempo account `originator`, before the step and at `anchor` for the state Tempo
    /// mirrors: the same rules the inbox's mint runs. `None` when unread.
    fn refuses_deposit(
        &self,
        anchor: u64,
        enforced: bool,
        token: Address,
        originator: Address,
        to: Address,
        amount: U256,
    ) -> Option<bool> {
        let spec = self.state.env().spec;
        Mirrored(self, anchor)
            .with_read_only_storage_ctx(spec, StorageActions::disabled(), || {
                if enforced
                    && !ZoneIdentity::new().allows(token, originator, to, TransferKind::Deposit)?
                {
                    return Ok(true);
                }
                if to.is_zero()
                    || to.is_virtual()
                    || is_tip20_prefix(to)
                    || ZoneDepositAddress::is_reserved(&to)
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
                        || tip20.total_supply()?.saturating_add(amount) > tip20.supply_cap()?,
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
struct Mirrored<'r, 'a, 's>(&'r Reads<'a, 's>, u64);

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
        if !mirrored {
            return self.0.word_before(address, key).ok_or_else(unread);
        }
        let l1 = self.0.state.evm_config().l1_reader();
        l1.read_l1_storage(address, B256::from(key), self.1)
            .map(Into::into)
            .map_err(|_| unread())
    }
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
