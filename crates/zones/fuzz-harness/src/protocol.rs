//! The zone protocol checks (TIP-1160, TIP-1094, TIP-1180): what each zone step did to TIP-20
//! balances, the ZoneIdentity registry and the withdrawal queue, beside the ZoneIdentity state and
//! portal settings it ran against.

use std::{collections::BTreeMap, io};

use alloy_primitives::{Address, B256, KECCAK256_EMPTY, Log, U256};
use alloy_sol_types::{SolEvent as _, SolEventInterface as _};
use evm2::{
    DatabaseError,
    evm::{AccountInfo, Database as _},
};
use invariants_core::{Effects, Outcome, Report};
use tempo_contracts::{
    MULTICALL3_ADDRESS, PERMIT2_ADDRESS,
    precompiles::{ITIP20, ZonePortalCapability},
    zones::{
        IZoneIdentity::{IZoneIdentityEvents as Event, MemberAdded, MemberRemoved},
        IZoneInbox::RefundClaimed,
        IZoneOutbox::{
            WithdrawalRequested, WithdrawalSenderOrg, requestWithdrawal_0Call,
            requestWithdrawal_1Call,
        },
        ZONE_IDENTITY_ADDRESS,
    },
};
use tempo_evm::TempoStateAccess;
use tempo_fuzz_engine::{StepState, invariant_infos};
use tempo_fuzz_types::InvariantInfo;
use tempo_invariants::{
    Ran,
    zone_protocol::{
        self, Executed, Identity, IdentityCall, Movement, Route, Withdrawal, WithdrawalIdentity,
    },
};
use tempo_precompiles::{
    error::TempoPrecompileError,
    storage::{LayoutCtx, Slot, Storable, StorageActions, StorageOps},
    tip20::is_tip20_prefix,
    zone_factory::ZonePortalStorage,
};
use zone_evm::ZoneEvmConfig;
use zone_precompiles::{
    L1StorageReader as _, ZoneOutbox,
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
        let withdrawals = effects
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
            if let Some(account) = account
                && let Some(org) = self.after(&identity.members[account])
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
