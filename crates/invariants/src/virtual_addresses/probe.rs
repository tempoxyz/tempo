//! View and throwaway-simulation probes for TIP-1022 virtual addresses:
//! decode round-trip, registered and unregistered resolution, non-virtual passthrough,
//! policy-on-master transfer rejection, TIP-403 virtual rejection, and reward-recipient rejection.

use std::{collections::BTreeMap, fmt};

use alloy_primitives::{Address, FixedBytes, U256};
use alloy_sol_types::SolCall;
use invariants_core::{Handle, Outcome, Probe, Simulate, check, ensure};
use tempo_contracts::{
    precompiles::{
        ADDRESS_REGISTRY_ADDRESS,
        IAddressRegistry::{self, IAddressRegistryErrors},
        ITIP20::{self, ITIP20Errors},
        ITIP403Registry::{self, ITIP403RegistryErrors, PolicyType},
        TIP403_REGISTRY_ADDRESS,
    },
    zones::ZoneDepositAddress,
};
use tempo_precompiles::tip403_registry::ALLOW_ALL_POLICY_ID;
use tempo_primitives::{MasterId, TempoAddressExt, UserTag};

use crate::{Batch, Check, Checked, ObserveError, TempoHardfork, Verdict};

/// Decode round-trip and non-virtual passthrough check ID.
pub const DECODE: &str = "TEMPO-VA-DECODE";
/// Registry resolution consistency check ID.
pub const RESOLVE: &str = "TEMPO-VA-RESOLVE";
/// Committed forward master authorization check ID.
pub const POLICY_ON_MASTER: &str = "TEMPO-VA-POLICY-ON-MASTER";
/// TIP-403 virtual-address rejection probe check ID.
pub const POLICY_PROBE: &str = "TEMPO-VA-POLICY-PROBE";
/// Policy-blocked master virtual-transfer rejection probe check ID.
pub const BLOCKED_MASTER: &str = "TEMPO-VA-BLOCKED-MASTER";
/// Pre-T7 virtual reward-recipient rejection probe check ID.
pub const REWARD_REJECT_PROBE: &str = "TEMPO-VA-REWARD-REJECT-PROBE";
/// T7+ virtual reward-recipient no-op probe check ID.
pub const REWARD_NOOP_PROBE: &str = "TEMPO-VA-REWARD-NOOP-PROBE";

/// Actor used for throwaway probes that need no pre-existing state.
const PROBE_ACTOR: Address = Address::repeat_byte(0x5b);
/// Sample user tag for synthetic virtual addresses.
const PROBE_TAG: UserTag = FixedBytes::new([0x01, 0x02, 0x03, 0x04, 0x05, 0x06]);
/// Sample master ID likely to be unregistered for negative resolution checks.
const UNREGISTERED_MASTER_ID: MasterId = FixedBytes::new([0xde, 0xad, 0xbe, 0xef]);

/// Results of probing TIP-1022 views and throwaway calls after a step.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Probes {
    pub(super) virtuals: Vec<VirtualCheck>,
    pub(super) non_virtuals: Vec<NonVirtualCheck>,
    pub(super) forward_auth: Vec<ForwardAuthCheck>,
    pub(super) policy_probes: Vec<PolicyRejectProbe>,
    pub(super) blocked_transfers: Vec<BlockedTransfer>,
    pub(super) reward_probes: Vec<RewardProbe>,
}

/// Inputs to [`Probes::probe`].
#[derive(Debug, Clone, Copy)]
pub struct At<'a> {
    pub(super) masters: &'a [(MasterId, Address)],
    pub(super) virtuals: &'a [(Address, Option<Address>)],
    pub(super) non_virtuals: &'a [Address],
    pub(super) tokens: &'a [Address],
    pub(super) holders: &'a [Address],
    pub(super) forward_auth: &'a [ForwardAuthInput],
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(super) struct ForwardAuthInput {
    pub(super) token: Address,
    pub(super) master: Address,
    pub(super) is_mint: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct ForwardAuthCheck {
    pub(super) token: Address,
    pub(super) master: Address,
    pub(super) authorized: Option<bool>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct VirtualCheck {
    addr: Address,
    master_id: MasterId,
    user_tag: UserTag,
    stored_master: Option<Address>,
    is_virtual: Option<Outcome>,
    decoded: Option<Outcome>,
    get_master: Option<Outcome>,
    resolve_virtual: Option<Outcome>,
    resolve_recipient: Option<Outcome>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct NonVirtualCheck {
    addr: Address,
    is_virtual: Option<Outcome>,
    decoded: Option<Outcome>,
    resolve_recipient: Option<Outcome>,
    resolve_virtual: Option<Outcome>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct PolicyRejectProbe {
    policy_type: PolicyType,
    counter_before: Option<u64>,
    outcome: Option<Outcome>,
    counter_after: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct BlockedTransfer {
    token: Address,
    master: Address,
    virtual_addr: Address,
    sender: Address,
    outcome: Option<Outcome>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct RewardProbe {
    token: Address,
    virtual_addr: Address,
    recipient_before: Option<Address>,
    opted_in_before: Option<u128>,
    outcome: Option<Outcome>,
    recipient_after: Option<Address>,
    opted_in_after: Option<u128>,
}

type RegistryHandles = (
    Handle<IAddressRegistry::isVirtualAddressCall>,
    Handle<IAddressRegistry::decodeVirtualAddressCall>,
    Handle<IAddressRegistry::resolveVirtualAddressCall>,
    Handle<IAddressRegistry::resolveRecipientCall>,
);

fn push_registry_views(batch: &mut Batch, addr: Address) -> RegistryHandles {
    (
        batch.push(
            None,
            ADDRESS_REGISTRY_ADDRESS,
            &IAddressRegistry::isVirtualAddressCall { addr },
        ),
        batch.push(
            None,
            ADDRESS_REGISTRY_ADDRESS,
            &IAddressRegistry::decodeVirtualAddressCall { addr },
        ),
        batch.push(
            None,
            ADDRESS_REGISTRY_ADDRESS,
            &IAddressRegistry::resolveVirtualAddressCall { virtualAddr: addr },
        ),
        batch.push(
            None,
            ADDRESS_REGISTRY_ADDRESS,
            &IAddressRegistry::resolveRecipientCall { to: addr },
        ),
    )
}

impl Probe for Probes {
    type At<'a> = At<'a>;

    fn probe<V: Simulate>(views: &mut V, at: At<'_>) -> Result<Self, ObserveError<V::Error>> {
        let synthetic = Address::new_virtual(UNREGISTERED_MASTER_ID, PROBE_TAG);
        let add_synthetic = !at.virtuals.iter().any(|(v, _)| *v == synthetic);
        let sample_virtual = at.virtuals.first().map_or(synthetic, |(v, _)| *v);
        let non_virtual_inputs: &[Address] = if at.non_virtuals.is_empty() {
            &[PROBE_ACTOR]
        } else {
            &at.non_virtuals[..at.non_virtuals.len().min(8)]
        };

        // Batch 1: registry views for virtual/non-virtual addresses plus per-token policy and pause state.
        let mut batch = Batch::default();
        let virtual_handles: Vec<_> = at
            .virtuals
            .iter()
            .copied()
            .chain(add_synthetic.then_some((synthetic, None)))
            .filter_map(|(addr, stored)| {
                let (master_id, user_tag) = addr.decode_virtual()?;
                let reg = push_registry_views(&mut batch, addr);
                let gm = batch.push(
                    None,
                    ADDRESS_REGISTRY_ADDRESS,
                    &IAddressRegistry::getMasterCall {
                        masterId: master_id,
                    },
                );
                Some((addr, master_id, user_tag, stored, reg, gm))
            })
            .collect();
        let non_virtual_handles: Vec<_> = non_virtual_inputs
            .iter()
            .filter(|a| !a.is_virtual())
            .map(|&addr| (addr, push_registry_views(&mut batch, addr)))
            .collect();
        let token_handles: Vec<_> = at
            .tokens
            .iter()
            .map(|&token| {
                (
                    token,
                    batch.push(None, token, &ITIP20::transferPolicyIdCall {}),
                    batch.push(None, token, &ITIP20::pausedCall {}),
                )
            })
            .collect();

        let answers = batch.run(views)?;
        // Bail cleanly as NotAnswered when the address registry is inactive (pre-T3 or zones).
        if virtual_handles
            .first()
            .is_some_and(|h| answers.outcome(&h.4.0).is_none())
        {
            return Err(ObserveError::NotAnswered {
                call: IAddressRegistry::isVirtualAddressCall::SIGNATURE,
                to: ADDRESS_REGISTRY_ADDRESS,
            });
        }

        let virtuals = virtual_handles
            .into_iter()
            .map(
                |(addr, master_id, user_tag, stored_master, (iv, dec, rv, rr), gm)| VirtualCheck {
                    addr,
                    master_id,
                    user_tag,
                    stored_master,
                    is_virtual: answers.outcome(&iv).cloned(),
                    decoded: answers.outcome(&dec).cloned(),
                    get_master: answers.outcome(&gm).cloned(),
                    resolve_virtual: answers.outcome(&rv).cloned(),
                    resolve_recipient: answers.outcome(&rr).cloned(),
                },
            )
            .collect();
        let non_virtuals = non_virtual_handles
            .into_iter()
            .map(|(addr, (iv, dec, rv, rr))| NonVirtualCheck {
                addr,
                is_virtual: answers.outcome(&iv).cloned(),
                decoded: answers.outcome(&dec).cloned(),
                resolve_recipient: answers.outcome(&rr).cloned(),
                resolve_virtual: answers.outcome(&rv).cloned(),
            })
            .collect();
        let token_info: BTreeMap<Address, (u64, bool)> = token_handles
            .into_iter()
            .filter_map(|(token, policy, paused)| {
                let policy_id = answers
                    .outcome(&policy)?
                    .returns::<ITIP20::transferPolicyIdCall>()?;
                let is_paused = answers.outcome(&paused)?.returns::<ITIP20::pausedCall>()?;
                Some((token, (policy_id, is_paused)))
            })
            .collect();

        // Batch 2: TIP-403 authorization queries for committed forwards and blocked-master candidates.
        let (forward_auth, blocked_transfers) = probe_policy_and_blocked(views, at, &token_info)?;
        let policy_probes = probe_policy_rejection(views, sample_virtual)?;
        let reward_probes = match token_info
            .iter()
            .find_map(|(&token, &(_, paused))| (!paused).then_some(token))
        {
            Some(token) => vec![probe_reward_rejection(views, token, sample_virtual)?],
            None => Vec::new(),
        };

        Ok(Self {
            virtuals,
            non_virtuals,
            forward_auth,
            policy_probes,
            blocked_transfers,
            reward_probes,
        })
    }
}

type PolicyProbeResult<E> = Result<(Vec<ForwardAuthCheck>, Vec<BlockedTransfer>), ObserveError<E>>;

/// Checks master authorization for committed forwards and simulates transfers to policy-blocked masters.
fn probe_policy_and_blocked<V: Simulate>(
    views: &mut V,
    at: At<'_>,
    token_info: &BTreeMap<Address, (u64, bool)>,
) -> PolicyProbeResult<V::Error> {
    enum AuthHandle {
        Recipient(Handle<ITIP403Registry::isAuthorizedRecipientCall>),
        Mint(Handle<ITIP403Registry::isAuthorizedMintRecipientCall>),
    }

    let restricted: Vec<(Address, u64)> = token_info
        .iter()
        .filter_map(|(&token, &(policy_id, paused))| {
            (!paused && policy_id != ALLOW_ALL_POLICY_ID).then_some((token, policy_id))
        })
        .collect();
    let valid_masters: Vec<(MasterId, Address)> = at
        .masters
        .iter()
        .copied()
        .filter(|(_, m)| {
            m.is_valid_master(TempoHardfork::T3) && !ZoneDepositAddress::is_reserved(m)
        })
        .collect();

    let mut batch = Batch::default();
    let fwd_handles: Vec<_> = at
        .forward_auth
        .iter()
        .filter_map(|input| {
            let &(policy_id, _) = token_info.get(&input.token)?;
            let handle = if input.is_mint {
                AuthHandle::Mint(batch.push(
                    None,
                    TIP403_REGISTRY_ADDRESS,
                    &ITIP403Registry::isAuthorizedMintRecipientCall {
                        policyId: policy_id,
                        user: input.master,
                    },
                ))
            } else {
                AuthHandle::Recipient(batch.push(
                    None,
                    TIP403_REGISTRY_ADDRESS,
                    &ITIP403Registry::isAuthorizedRecipientCall {
                        policyId: policy_id,
                        user: input.master,
                    },
                ))
            };
            Some((*input, handle))
        })
        .collect();

    let mut recipient_checks = Vec::new();
    let mut sender_checks = Vec::new();
    if !restricted.is_empty() && !valid_masters.is_empty() {
        let senders: Vec<Address> = std::iter::once(PROBE_ACTOR)
            .chain(
                at.holders
                    .iter()
                    .copied()
                    .filter(|a| !a.is_zero() && !a.is_virtual()),
            )
            .take(16)
            .collect();
        for &(token, policy_id) in &restricted {
            for &(master_id, master) in &valid_masters {
                let h = batch.push(
                    None,
                    TIP403_REGISTRY_ADDRESS,
                    &ITIP403Registry::isAuthorizedRecipientCall {
                        policyId: policy_id,
                        user: master,
                    },
                );
                recipient_checks.push((token, master_id, master, h));
            }
            for &sender in &senders {
                let h = batch.push(
                    None,
                    TIP403_REGISTRY_ADDRESS,
                    &ITIP403Registry::isAuthorizedSenderCall {
                        policyId: policy_id,
                        user: sender,
                    },
                );
                sender_checks.push((token, sender, h));
            }
        }
    }

    if fwd_handles.is_empty() && recipient_checks.is_empty() {
        return Ok((Vec::new(), Vec::new()));
    }
    let answers = batch.run(views)?;

    let forward_auth = fwd_handles
        .into_iter()
        .map(|(input, handle)| {
            let authorized = match handle {
                AuthHandle::Recipient(h) => answers
                    .outcome(&h)
                    .and_then(Outcome::returns::<ITIP403Registry::isAuthorizedRecipientCall>),
                AuthHandle::Mint(h) => answers
                    .outcome(&h)
                    .and_then(Outcome::returns::<ITIP403Registry::isAuthorizedMintRecipientCall>),
            };
            ForwardAuthCheck {
                token: input.token,
                master: input.master,
                authorized,
            }
        })
        .collect();

    let mut blocked_transfers = Vec::new();
    for (token, master_id, master, h) in recipient_checks {
        if answers
            .outcome(&h)
            .and_then(Outcome::returns::<ITIP403Registry::isAuthorizedRecipientCall>)
            != Some(false)
        {
            continue;
        }
        let Some(sender) = sender_checks.iter().find_map(|(t, s, sh)| {
            (*t == token
                && answers
                    .outcome(sh)
                    .and_then(Outcome::returns::<ITIP403Registry::isAuthorizedSenderCall>)
                    == Some(true))
            .then_some(*s)
        }) else {
            continue;
        };
        let virtual_addr = Address::new_virtual(master_id, PROBE_TAG);
        let mut sim = Batch::default();
        let transfer = sim.push(
            Some(sender),
            token,
            &ITIP20::transferCall {
                to: virtual_addr,
                amount: U256::from(1),
            },
        );
        blocked_transfers.push(BlockedTransfer {
            token,
            master,
            virtual_addr,
            sender,
            outcome: sim.simulate(views)?.outcome(&transfer).cloned(),
        });
    }
    Ok((forward_auth, blocked_transfers))
}

/// Simulates `createPolicyWithAccounts` with a virtual member for both whitelist and blacklist.
fn probe_policy_rejection<V: Simulate>(
    views: &mut V,
    virtual_addr: Address,
) -> Result<Vec<PolicyRejectProbe>, ObserveError<V::Error>> {
    let mut probes = Vec::with_capacity(2);
    for policy_type in [PolicyType::WHITELIST, PolicyType::BLACKLIST] {
        let mut sim = Batch::default();
        let before = sim.push(
            None,
            TIP403_REGISTRY_ADDRESS,
            &ITIP403Registry::policyIdCounterCall {},
        );
        let create = sim.push(
            Some(PROBE_ACTOR),
            TIP403_REGISTRY_ADDRESS,
            &ITIP403Registry::createPolicyWithAccountsCall {
                admin: PROBE_ACTOR,
                policyType: policy_type,
                accounts: vec![PROBE_ACTOR, virtual_addr],
            },
        );
        let after = sim.push(
            None,
            TIP403_REGISTRY_ADDRESS,
            &ITIP403Registry::policyIdCounterCall {},
        );
        let ran = sim.simulate(views)?;
        probes.push(PolicyRejectProbe {
            policy_type,
            counter_before: ran
                .outcome(&before)
                .and_then(Outcome::returns::<ITIP403Registry::policyIdCounterCall>),
            outcome: ran.outcome(&create).cloned(),
            counter_after: ran
                .outcome(&after)
                .and_then(Outcome::returns::<ITIP403Registry::policyIdCounterCall>),
        });
    }
    Ok(probes)
}

/// Probes `setRewardRecipient(virtual)` on an unpaused token.
fn probe_reward_rejection<V: Simulate>(
    views: &mut V,
    token: Address,
    virtual_addr: Address,
) -> Result<RewardProbe, ObserveError<V::Error>> {
    let mut sim = Batch::default();
    let info_before = sim.push(
        None,
        token,
        &ITIP20::userRewardInfoCall {
            account: PROBE_ACTOR,
        },
    );
    let opted_before = sim.push(None, token, &ITIP20::optedInSupplyCall {});
    let set = sim.push(
        Some(PROBE_ACTOR),
        token,
        &ITIP20::setRewardRecipientCall {
            recipient: virtual_addr,
        },
    );
    let info_after = sim.push(
        None,
        token,
        &ITIP20::userRewardInfoCall {
            account: PROBE_ACTOR,
        },
    );
    let opted_after = sim.push(None, token, &ITIP20::optedInSupplyCall {});
    let ran = sim.simulate(views)?;
    Ok(RewardProbe {
        token,
        virtual_addr,
        recipient_before: ran
            .outcome(&info_before)
            .and_then(Outcome::returns::<ITIP20::userRewardInfoCall>)
            .map(|r| r.rewardRecipient),
        opted_in_before: ran
            .outcome(&opted_before)
            .and_then(Outcome::returns::<ITIP20::optedInSupplyCall>),
        outcome: ran.outcome(&set).cloned(),
        recipient_after: ran
            .outcome(&info_after)
            .and_then(Outcome::returns::<ITIP20::userRewardInfoCall>)
            .map(|r| r.rewardRecipient),
        opted_in_after: ran
            .outcome(&opted_after)
            .and_then(Outcome::returns::<ITIP20::optedInSupplyCall>),
    })
}

impl fmt::Display for Probes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{} virtual, {} non-virtual",
            self.virtuals.len(),
            self.non_virtuals.len()
        )
    }
}

impl fmt::Display for VirtualCheck {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "virtual {}", self.addr)
    }
}

impl fmt::Display for ForwardAuthCheck {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "master {} on {}", self.master, self.token)
    }
}

impl fmt::Display for PolicyRejectProbe {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "createPolicyWithAccounts({:?})", self.policy_type)
    }
}

impl fmt::Display for BlockedTransfer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "transfer {} -> {} (master {}) on {}",
            self.sender, self.virtual_addr, self.master, self.token
        )
    }
}

impl fmt::Display for RewardProbe {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "setRewardRecipient({}) on {}",
            self.virtual_addr, self.token
        )
    }
}

/// Checks that `setRewardRecipient(virtual)` left `rewardRecipient` and `optedInSupply` unchanged.
fn reward_unchanged(probe: &RewardProbe) -> Verdict {
    if let (Some(before), Some(after)) = (probe.recipient_before, probe.recipient_after)
        && before != after
    {
        return Verdict::Broken(format!("rewardRecipient changed {before} -> {after}"));
    }
    if let (Some(before), Some(after)) = (probe.opted_in_before, probe.opted_in_after)
        && before != after
    {
        return Verdict::Broken(format!("optedInSupply changed {before} -> {after}"));
    }
    Verdict::Holds
}

/// Checks `isVirtualAddress`, `decodeVirtualAddress` and non-virtual passthrough views.
fn judge_decode(p: &Probes) -> Option<Verdict> {
    fn expect<C: SolCall, T: Eq>(
        armed: &mut bool,
        addr: Address,
        label: &str,
        outcome: Option<&Outcome>,
        extract: impl FnOnce(C::Return) -> T,
        expected: T,
    ) -> Option<Verdict> {
        let o = outcome?;
        *armed = true;
        (o.returns::<C>().map(extract) != Some(expected))
            .then(|| Verdict::Broken(format!("{addr}: {label} -> {o}")))
    }

    let mut armed = false;
    for v in &p.virtuals {
        if let Some(b) = expect::<IAddressRegistry::isVirtualAddressCall, _>(
            &mut armed,
            v.addr,
            "isVirtualAddress",
            v.is_virtual.as_ref(),
            |r| r,
            true,
        ) {
            return Some(b);
        }
        if let Some(b) = expect::<IAddressRegistry::decodeVirtualAddressCall, _>(
            &mut armed,
            v.addr,
            "decodeVirtualAddress",
            v.decoded.as_ref(),
            |d| (d.isVirtual, d.masterId, d.userTag),
            (true, v.master_id, v.user_tag),
        ) {
            return Some(b);
        }
    }
    for nv in &p.non_virtuals {
        if let Some(b) = expect::<IAddressRegistry::isVirtualAddressCall, _>(
            &mut armed,
            nv.addr,
            "isVirtualAddress",
            nv.is_virtual.as_ref(),
            |r| r,
            false,
        ) {
            return Some(b);
        }
        if let Some(b) = expect::<IAddressRegistry::decodeVirtualAddressCall, _>(
            &mut armed,
            nv.addr,
            "decodeVirtualAddress",
            nv.decoded.as_ref(),
            |d| (d.isVirtual, d.masterId, d.userTag),
            (false, MasterId::ZERO, UserTag::ZERO),
        ) {
            return Some(b);
        }
        if let Some(b) = expect::<IAddressRegistry::resolveRecipientCall, _>(
            &mut armed,
            nv.addr,
            "resolveRecipient",
            nv.resolve_recipient.as_ref(),
            |r| r,
            nv.addr,
        ) {
            return Some(b);
        }
        if let Some(b) = expect::<IAddressRegistry::resolveVirtualAddressCall, _>(
            &mut armed,
            nv.addr,
            "resolveVirtualAddress",
            nv.resolve_virtual.as_ref(),
            |r| r,
            Address::ZERO,
        ) {
            return Some(b);
        }
    }
    armed.then_some(Verdict::Holds)
}

/// Checks of the TIP-1022 view and throwaway simulation probes.
pub const CHECKS: &[Check<Probes>] = &[
    check! {
        id: DECODE,
        doc: "`isVirtualAddress` and `decodeVirtualAddress` round-trip every virtual address and return false/zero with passthrough `resolveRecipient` for non-virtual addresses.",
        tip: "TIP-1022",
        covers: ["TEMPO-VA3", "TEMPO-VA5"],
        since: TempoHardfork::T3,
        judge: |p: &Probes| judge_decode(p),
    },
    check! {
        id: RESOLVE,
        doc: "`getMaster`, `resolveVirtualAddress` and `resolveRecipient` agree with registry storage, resolving registered virtual aliases to their master and reverting with `VirtualAddressUnregistered` on unregistered ones.",
        tip: "TIP-1022",
        covers: ["TEMPO-VA4", "TEMPO-VA6"],
        since: TempoHardfork::T3,
        over: |p: &Probes| &p.virtuals,
        judge: |_, v| {
            let gm = match &v.get_master {
                Some(o) => match o.returns::<IAddressRegistry::getMasterCall>() {
                    Some(m) => Some(m),
                    None => {
                        return Some(Verdict::Broken(format!(
                            "getMaster({}) -> {o}",
                            v.master_id
                        )));
                    }
                },
                None => None,
            };
            let expected = match (v.stored_master, gm) {
                (Some(stored), Some(view_master)) if view_master != stored => {
                    return Some(Verdict::Broken(format!(
                        "getMaster({}) returned {view_master}, storage has {stored}",
                        v.master_id
                    )));
                }
                (Some(stored), _) => stored,
                (None, Some(view_master)) => view_master,
                (None, None) => return None,
            };
            if let Some(o) = &v.resolve_virtual
                && o.returns::<IAddressRegistry::resolveVirtualAddressCall>() != Some(expected)
            {
                return Some(Verdict::Broken(format!(
                    "resolveVirtualAddress({}) -> {o}, expected {expected}",
                    v.addr
                )));
            }
            if let Some(o) = &v.resolve_recipient {
                if expected.is_zero() {
                    if !matches!(
                        o.revert::<IAddressRegistryErrors>(),
                        Some(IAddressRegistryErrors::VirtualAddressUnregistered(_))
                    ) {
                        return Some(Verdict::Broken(format!(
                            "resolveRecipient({}) on unregistered alias -> {o}",
                            v.addr
                        )));
                    }
                } else if o.returns::<IAddressRegistry::resolveRecipientCall>() != Some(expected) {
                    return Some(Verdict::Broken(format!(
                        "resolveRecipient({}) -> {o}, expected {expected}",
                        v.addr
                    )));
                }
            }
            Some(Verdict::Holds)
        },
    },
    check! {
        id: POLICY_ON_MASTER,
        doc: "A committed TIP-20 transfer or mint to a virtual address is authorized under the token's transfer policy for the resolved master.",
        tip: "TIP-1022",
        covers: ["TEMPO-VA14"],
        since: TempoHardfork::T3,
        over: |p: &Probes| &p.forward_auth,
        judge: |_, auth| ensure!(
            auth.authorized?,
            "resolved master {} forbidden by policy on {}",
            auth.master,
            auth.token
        ),
    },
    check! {
        id: POLICY_PROBE,
        doc: "`createPolicyWithAccounts` reverts with `VirtualAddressNotAllowed` and leaves `policyIdCounter` unchanged when given a virtual address.",
        tip: "TIP-1022",
        covers: ["TEMPO-VA15"],
        since: TempoHardfork::T3,
        over: |p: &Probes| &p.policy_probes,
        judge: |_, probe| {
            let outcome = probe.outcome.as_ref()?;
            if !matches!(
                outcome.revert::<ITIP403RegistryErrors>(),
                Some(ITIP403RegistryErrors::VirtualAddressNotAllowed(_))
            ) {
                return Some(Verdict::Broken(format!(
                    "expected VirtualAddressNotAllowed, got {outcome}"
                )));
            }
            if let (Some(before), Some(after)) = (probe.counter_before, probe.counter_after)
                && before != after
            {
                return Some(Verdict::Broken(format!(
                    "policyIdCounter changed {before} -> {after}"
                )));
            }
            Some(Verdict::Holds)
        },
    },
    check! {
        id: BLOCKED_MASTER,
        doc: "A transfer to a virtual address whose resolved master is forbidden by the token's transfer policy reverts with `PolicyForbids`.",
        tip: "TIP-1022",
        covers: ["TEMPO-VA14"],
        since: TempoHardfork::T3,
        over: |p: &Probes| &p.blocked_transfers,
        judge: |_, probe| {
            let outcome = probe.outcome.as_ref()?;
            ensure!(
                matches!(
                    outcome.revert::<ITIP20Errors>(),
                    Some(ITIP20Errors::PolicyForbids(_))
                ),
                "expected PolicyForbids, got {outcome}"
            )
        },
    },
    check! {
        id: REWARD_REJECT_PROBE,
        doc: "Before T7, `setRewardRecipient` reverts with `InvalidRecipient` when passed a virtual address.",
        tip: "TIP-1022",
        covers: ["TEMPO-VA16"],
        since: TempoHardfork::T3,
        until: TempoHardfork::T7,
        over: |p: &Probes| &p.reward_probes,
        judge: |_, probe| {
            let outcome = probe.outcome.as_ref()?;
            if !matches!(
                outcome.revert::<ITIP20Errors>(),
                Some(ITIP20Errors::InvalidRecipient(_))
            ) {
                return Some(Verdict::Broken(format!(
                    "expected InvalidRecipient, got {outcome}"
                )));
            }
            Some(reward_unchanged(probe))
        },
    },
    check! {
        id: REWARD_NOOP_PROBE,
        doc: "From T7, `setRewardRecipient` with a virtual address leaves `rewardRecipient` and `optedInSupply` unchanged.",
        tip: "TIP-1022",
        covers: ["TEMPO-VA16"],
        since: TempoHardfork::T7,
        over: |p: &Probes| &p.reward_probes,
        judge: |_, probe| {
            let outcome = probe.outcome.as_ref()?;
            if !outcome.succeeded() {
                return Some(Verdict::Broken(format!(
                    "expected T7 no-op return, got {outcome}"
                )));
            }
            Some(reward_unchanged(probe))
        },
    },
];

impl Checked<TempoHardfork> for Probes {
    const CHECKS: &'static [Check<Self>] = CHECKS;
}
