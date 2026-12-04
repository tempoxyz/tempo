//! View and throwaway-simulation probes for TIP-1022 virtual addresses:
//! decode round-trip, registered and unregistered resolution, non-virtual passthrough,
//! policy-on-master transfer rejection, TIP-403 virtual rejection, and reward-recipient rejection.

use std::fmt;

use alloy_primitives::{Address, FixedBytes, U256};
use alloy_sol_types::SolCall;
use invariants_core::{Outcome, Probe, Simulate, check, ensure};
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

pub const DECODE: &str = "TEMPO-VA-DECODE";
pub const RESOLVE: &str = "TEMPO-VA-RESOLVE";
pub const POLICY_PROBE: &str = "TEMPO-VA-POLICY-PROBE";
pub const BLOCKED_MASTER: &str = "TEMPO-VA-BLOCKED-MASTER";
pub const REWARD_REJECT_PROBE: &str = "TEMPO-VA-REWARD-REJECT-PROBE";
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
    /// Virtual-address decode and resolution observations.
    pub virtuals: Vec<VirtualCheck>,
    /// Non-virtual passthrough observations.
    pub non_virtuals: Vec<NonVirtualCheck>,
    /// Throwaway `createPolicyWithAccounts` probes passing a virtual address.
    pub policy_probes: Vec<PolicyRejectProbe>,
    /// Throwaway transfers to virtual aliases of policy-blocked masters.
    pub blocked_transfers: Vec<BlockedTransfer>,
    /// Throwaway `setRewardRecipient(virtual)` probes on unpaused tokens.
    pub reward_probes: Vec<RewardProbe>,
}

/// Inputs to [`Probes::probe`].
#[derive(Debug, Clone, Copy)]
pub struct At<'a> {
    /// Registered `(master_id, master)` pairs seen in the step.
    pub masters: &'a [(MasterId, Address)],
    /// `(virtual_addr, stored_master)` pairs to verify against registry views.
    pub virtuals: &'a [(Address, Option<Address>)],
    /// Non-virtual addresses to check for passthrough.
    pub non_virtuals: &'a [Address],
    /// TIP-20 tokens relevant to the step.
    pub tokens: &'a [Address],
    /// Candidate accounts for finding an authorized sender in blocked-master probes.
    pub holders: &'a [Address],
    /// Whether to run TIP-403 virtual-member rejection probes.
    pub probe_policy: bool,
}

/// View observations for one virtual address.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VirtualCheck {
    /// The virtual address probed.
    pub addr: Address,
    /// Expected decoded master ID.
    pub master_id: MasterId,
    /// Expected decoded user tag.
    pub user_tag: UserTag,
    /// Master stored in registry storage when known (`Address::ZERO` = unregistered).
    pub stored_master: Option<Address>,
    /// Result of `isVirtualAddress(addr)`.
    pub is_virtual: Option<Outcome>,
    /// Result of `decodeVirtualAddress(addr)`.
    pub decoded: Option<Outcome>,
    /// Result of `getMaster(master_id)`.
    pub get_master: Option<Outcome>,
    /// Result of `resolveVirtualAddress(addr)`.
    pub resolve_virtual: Option<Outcome>,
    /// Result of `resolveRecipient(addr)`.
    pub resolve_recipient: Option<Outcome>,
}

/// View observations for one non-virtual address.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NonVirtualCheck {
    /// The non-virtual address probed.
    pub addr: Address,
    /// Result of `isVirtualAddress(addr)`.
    pub is_virtual: Option<Outcome>,
    /// Result of `decodeVirtualAddress(addr)`.
    pub decoded: Option<Outcome>,
    /// Result of `resolveRecipient(addr)`.
    pub resolve_recipient: Option<Outcome>,
    /// Result of `resolveVirtualAddress(addr)`.
    pub resolve_virtual: Option<Outcome>,
}

/// Throwaway `createPolicyWithAccounts` probe with a virtual address.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicyRejectProbe {
    /// Policy type attempted.
    pub policy_type: PolicyType,
    /// Policy counter before the simulated call.
    pub counter_before: Option<u64>,
    /// Simulated call outcome.
    pub outcome: Option<Outcome>,
    /// Policy counter after the simulated call.
    pub counter_after: Option<u64>,
}

/// Throwaway transfer to a virtual address whose master is forbidden as recipient.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlockedTransfer {
    /// TIP-20 token probed.
    pub token: Address,
    /// Resolved master forbidden by the token's policy.
    pub master: Address,
    /// Virtual alias targeted.
    pub virtual_addr: Address,
    /// Authorized sender used for the simulated transfer.
    pub sender: Address,
    /// Simulated `transfer` outcome.
    pub outcome: Option<Outcome>,
}

/// Throwaway `setRewardRecipient(virtual)` probe on an unpaused TIP-20 token.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RewardProbe {
    /// TIP-20 token probed.
    pub token: Address,
    /// Virtual alias passed to `setRewardRecipient`.
    pub virtual_addr: Address,
    /// Caller's reward recipient before the call.
    pub recipient_before: Option<Address>,
    /// Token's `optedInSupply` before the call.
    pub opted_in_before: Option<u128>,
    /// Simulated `setRewardRecipient` outcome.
    pub outcome: Option<Outcome>,
    /// Caller's reward recipient after the call.
    pub recipient_after: Option<Address>,
    /// Token's `optedInSupply` after the call.
    pub opted_in_after: Option<u128>,
}

impl Probe for Probes {
    type At<'a> = At<'a>;

    fn probe<V: Simulate>(views: &mut V, at: At<'_>) -> Result<Self, ObserveError<V::Error>> {
        let sample_virtual = at
            .virtuals
            .first()
            .map(|(v, _)| *v)
            .unwrap_or_else(|| Address::new_virtual(UNREGISTERED_MASTER_ID, PROBE_TAG));

        // Bail cleanly as NotAnswered when the address registry is inactive (pre-T3 or zones).
        let mut guard = Batch::default();
        let active = guard.push(
            None,
            ADDRESS_REGISTRY_ADDRESS,
            &IAddressRegistry::isVirtualAddressCall {
                addr: sample_virtual,
            },
        );
        if guard.run(views)?.outcome(&active).is_none() {
            return Err(ObserveError::NotAnswered {
                call: IAddressRegistry::isVirtualAddressCall::SIGNATURE,
                to: ADDRESS_REGISTRY_ADDRESS,
            });
        }

        // Include one synthetic virtual address to exercise unregistered resolution when free.
        let mut virtual_inputs: Vec<(Address, Option<Address>)> = at.virtuals.to_vec();
        let synthetic = Address::new_virtual(UNREGISTERED_MASTER_ID, PROBE_TAG);
        if !virtual_inputs.iter().any(|(v, _)| *v == synthetic) {
            virtual_inputs.push((synthetic, None));
        }
        let non_virtual_inputs: Vec<Address> = if at.non_virtuals.is_empty() {
            vec![PROBE_ACTOR]
        } else {
            at.non_virtuals.iter().copied().take(8).collect()
        };

        let mut batch = Batch::default();
        let virtual_handles: Vec<_> = virtual_inputs
            .iter()
            .filter_map(|&(addr, stored)| {
                let (master_id, user_tag) = addr.decode_virtual()?;
                let is_virtual = batch.push(
                    None,
                    ADDRESS_REGISTRY_ADDRESS,
                    &IAddressRegistry::isVirtualAddressCall { addr },
                );
                let decoded = batch.push(
                    None,
                    ADDRESS_REGISTRY_ADDRESS,
                    &IAddressRegistry::decodeVirtualAddressCall { addr },
                );
                let get_master = batch.push(
                    None,
                    ADDRESS_REGISTRY_ADDRESS,
                    &IAddressRegistry::getMasterCall {
                        masterId: master_id,
                    },
                );
                let resolve_virtual = batch.push(
                    None,
                    ADDRESS_REGISTRY_ADDRESS,
                    &IAddressRegistry::resolveVirtualAddressCall { virtualAddr: addr },
                );
                let resolve_recipient = batch.push(
                    None,
                    ADDRESS_REGISTRY_ADDRESS,
                    &IAddressRegistry::resolveRecipientCall { to: addr },
                );
                Some((
                    addr,
                    master_id,
                    user_tag,
                    stored,
                    is_virtual,
                    decoded,
                    get_master,
                    resolve_virtual,
                    resolve_recipient,
                ))
            })
            .collect();
        let non_virtual_handles: Vec<_> = non_virtual_inputs
            .iter()
            .filter(|addr| !addr.is_virtual())
            .map(|&addr| {
                let is_virtual = batch.push(
                    None,
                    ADDRESS_REGISTRY_ADDRESS,
                    &IAddressRegistry::isVirtualAddressCall { addr },
                );
                let decoded = batch.push(
                    None,
                    ADDRESS_REGISTRY_ADDRESS,
                    &IAddressRegistry::decodeVirtualAddressCall { addr },
                );
                let resolve_recipient = batch.push(
                    None,
                    ADDRESS_REGISTRY_ADDRESS,
                    &IAddressRegistry::resolveRecipientCall { to: addr },
                );
                let resolve_virtual = batch.push(
                    None,
                    ADDRESS_REGISTRY_ADDRESS,
                    &IAddressRegistry::resolveVirtualAddressCall { virtualAddr: addr },
                );
                (
                    addr,
                    is_virtual,
                    decoded,
                    resolve_recipient,
                    resolve_virtual,
                )
            })
            .collect();
        let answers = batch.run(views)?;

        let virtuals = virtual_handles
            .into_iter()
            .map(
                |(addr, master_id, user_tag, stored_master, iv, dec, gm, rv, rr)| VirtualCheck {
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
            .map(|(addr, iv, dec, rr, rv)| NonVirtualCheck {
                addr,
                is_virtual: answers.outcome(&iv).cloned(),
                decoded: answers.outcome(&dec).cloned(),
                resolve_recipient: answers.outcome(&rr).cloned(),
                resolve_virtual: answers.outcome(&rv).cloned(),
            })
            .collect();

        let policy_probes = if at.probe_policy {
            probe_policy_rejection(views, sample_virtual)?
        } else {
            Vec::new()
        };
        let blocked_transfers = probe_blocked_masters(views, at)?;
        let reward_probes = probe_reward_rejection(views, at.tokens, sample_virtual)?;

        Ok(Self {
            virtuals,
            non_virtuals,
            policy_probes,
            blocked_transfers,
            reward_probes,
        })
    }
}

/// Simulates `createPolicyWithAccounts` with a virtual member for both whitelist and blacklist.
fn probe_policy_rejection<V: Simulate>(
    views: &mut V,
    virtual_addr: Address,
) -> Result<Vec<PolicyRejectProbe>, ObserveError<V::Error>> {
    let mut probes = Vec::with_capacity(2);
    for policy_type in [PolicyType::WHITELIST, PolicyType::BLACKLIST] {
        let mut batch = Batch::default();
        let before = batch.push(
            None,
            TIP403_REGISTRY_ADDRESS,
            &ITIP403Registry::policyIdCounterCall {},
        );
        let create = batch.push(
            Some(PROBE_ACTOR),
            TIP403_REGISTRY_ADDRESS,
            &ITIP403Registry::createPolicyWithAccountsCall {
                admin: PROBE_ACTOR,
                policyType: policy_type,
                accounts: vec![PROBE_ACTOR, virtual_addr],
            },
        );
        let after = batch.push(
            None,
            TIP403_REGISTRY_ADDRESS,
            &ITIP403Registry::policyIdCounterCall {},
        );
        let ran = batch.simulate(views)?;
        probes.push(PolicyRejectProbe {
            policy_type,
            counter_before: ran
                .outcome(&before)
                .and_then(|o| o.returns::<ITIP403Registry::policyIdCounterCall>()),
            outcome: ran.outcome(&create).cloned(),
            counter_after: ran
                .outcome(&after)
                .and_then(|o| o.returns::<ITIP403Registry::policyIdCounterCall>()),
        });
    }
    Ok(probes)
}

/// Finds masters forbidden from receiving on an unpaused token and probes `transfer(virtual, 1)`.
fn probe_blocked_masters<V: Simulate>(
    views: &mut V,
    at: At<'_>,
) -> Result<Vec<BlockedTransfer>, ObserveError<V::Error>> {
    if at.masters.is_empty() || at.tokens.is_empty() {
        return Ok(Vec::new());
    }
    let mut batch = Batch::default();
    let token_reads: Vec<_> = at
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
    let restricted_tokens: Vec<(Address, u64)> = token_reads
        .into_iter()
        .filter_map(|(token, policy, paused)| {
            let policy_id = answers
                .outcome(&policy)?
                .returns::<ITIP20::transferPolicyIdCall>()?;
            let is_paused = answers.outcome(&paused)?.returns::<ITIP20::pausedCall>()?;
            (!is_paused && policy_id != ALLOW_ALL_POLICY_ID).then_some((token, policy_id))
        })
        .collect();
    if restricted_tokens.is_empty() {
        return Ok(Vec::new());
    }

    let valid_masters: Vec<(MasterId, Address)> = at
        .masters
        .iter()
        .copied()
        .filter(|(_, m)| {
            m.is_valid_master(TempoHardfork::T3) && !ZoneDepositAddress::is_reserved(m)
        })
        .collect();
    if valid_masters.is_empty() {
        return Ok(Vec::new());
    }

    let senders: Vec<Address> = std::iter::once(PROBE_ACTOR)
        .chain(
            at.holders
                .iter()
                .copied()
                .filter(|a| !a.is_zero() && !a.is_virtual()),
        )
        .take(16)
        .collect();

    let mut batch = Batch::default();
    let mut recipient_checks = Vec::new();
    let mut sender_checks = Vec::new();
    for &(token, policy_id) in &restricted_tokens {
        for &(master_id, master) in &valid_masters {
            let h = batch.push(
                None,
                TIP403_REGISTRY_ADDRESS,
                &ITIP403Registry::isAuthorizedRecipientCall {
                    policyId: policy_id,
                    user: master,
                },
            );
            recipient_checks.push((token, policy_id, master_id, master, h));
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
    let answers = batch.run(views)?;

    let mut probes = Vec::new();
    for (token, _, master_id, master, h) in recipient_checks {
        if answers
            .outcome(&h)
            .and_then(|o| o.returns::<ITIP403Registry::isAuthorizedRecipientCall>())
            != Some(false)
        {
            continue;
        }
        let Some(sender) = sender_checks.iter().find_map(|(t, s, sh)| {
            (*t == token
                && answers
                    .outcome(sh)
                    .and_then(|o| o.returns::<ITIP403Registry::isAuthorizedSenderCall>())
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
        let ran = sim.simulate(views)?;
        probes.push(BlockedTransfer {
            token,
            master,
            virtual_addr,
            sender,
            outcome: ran.outcome(&transfer).cloned(),
        });
    }
    Ok(probes)
}

/// Probes `setRewardRecipient(virtual)` on the first unpaused touched token.
fn probe_reward_rejection<V: Simulate>(
    views: &mut V,
    tokens: &[Address],
    virtual_addr: Address,
) -> Result<Vec<RewardProbe>, ObserveError<V::Error>> {
    if tokens.is_empty() {
        return Ok(Vec::new());
    }
    let mut batch = Batch::default();
    let paused: Vec<_> = tokens
        .iter()
        .map(|&token| (token, batch.push(None, token, &ITIP20::pausedCall {})))
        .collect();
    let answers = batch.run(views)?;
    let Some(token) = paused.into_iter().find_map(|(token, h)| {
        (answers.outcome(&h)?.returns::<ITIP20::pausedCall>() == Some(false)).then_some(token)
    }) else {
        return Ok(Vec::new());
    };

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
    Ok(vec![RewardProbe {
        token,
        virtual_addr,
        recipient_before: ran
            .outcome(&info_before)
            .and_then(|o| o.returns::<ITIP20::userRewardInfoCall>())
            .map(|r| r.rewardRecipient),
        opted_in_before: ran
            .outcome(&opted_before)
            .and_then(|o| o.returns::<ITIP20::optedInSupplyCall>()),
        outcome: ran.outcome(&set).cloned(),
        recipient_after: ran
            .outcome(&info_after)
            .and_then(|o| o.returns::<ITIP20::userRewardInfoCall>())
            .map(|r| r.rewardRecipient),
        opted_in_after: ran
            .outcome(&opted_after)
            .and_then(|o| o.returns::<ITIP20::optedInSupplyCall>()),
    }])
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

impl fmt::Display for NonVirtualCheck {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "non-virtual {}", self.addr)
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

/// Checks of the TIP-1022 view and throwaway simulation probes.
pub const CHECKS: &[Check<Probes>] = &[
    check! {
        id: DECODE,
        doc: "`isVirtualAddress` and `decodeVirtualAddress` round-trip every virtual address and return false/zero with passthrough `resolveRecipient` for non-virtual addresses.",
        tip: "TIP-1022",
        covers: ["TEMPO-VA3", "TEMPO-VA5"],
        since: TempoHardfork::T3,
        judge: |p: &Probes| {
            let mut armed = false;
            for v in &p.virtuals {
                if let Some(outcome) = &v.is_virtual {
                    armed = true;
                    if outcome.returns::<IAddressRegistry::isVirtualAddressCall>() != Some(true) {
                        return Some(Verdict::Broken(format!(
                            "{}: isVirtualAddress ended with {outcome}",
                            v.addr
                        )));
                    }
                }
                if let Some(outcome) = &v.decoded {
                    armed = true;
                    let Some(dec) =
                        outcome.returns::<IAddressRegistry::decodeVirtualAddressCall>()
                    else {
                        return Some(Verdict::Broken(format!(
                            "{}: decodeVirtualAddress ended with {outcome}",
                            v.addr
                        )));
                    };
                    if (dec.isVirtual, dec.masterId, dec.userTag) != (true, v.master_id, v.user_tag)
                    {
                        return Some(Verdict::Broken(format!(
                            "{}: decodeVirtualAddress returned ({}, {}, {})",
                            v.addr, dec.isVirtual, dec.masterId, dec.userTag
                        )));
                    }
                }
            }
            for nv in &p.non_virtuals {
                if let Some(outcome) = &nv.is_virtual {
                    armed = true;
                    if outcome.returns::<IAddressRegistry::isVirtualAddressCall>() != Some(false) {
                        return Some(Verdict::Broken(format!(
                            "{}: isVirtualAddress ended with {outcome}",
                            nv.addr
                        )));
                    }
                }
                if let Some(outcome) = &nv.decoded {
                    armed = true;
                    let Some(dec) =
                        outcome.returns::<IAddressRegistry::decodeVirtualAddressCall>()
                    else {
                        return Some(Verdict::Broken(format!(
                            "{}: decodeVirtualAddress ended with {outcome}",
                            nv.addr
                        )));
                    };
                    if (dec.isVirtual, dec.masterId, dec.userTag)
                        != (false, MasterId::ZERO, UserTag::ZERO)
                    {
                        return Some(Verdict::Broken(format!(
                            "{}: decodeVirtualAddress returned ({}, {}, {})",
                            nv.addr, dec.isVirtual, dec.masterId, dec.userTag
                        )));
                    }
                }
                if let Some(outcome) = &nv.resolve_recipient {
                    armed = true;
                    if outcome.returns::<IAddressRegistry::resolveRecipientCall>() != Some(nv.addr)
                    {
                        return Some(Verdict::Broken(format!(
                            "{}: resolveRecipient ended with {outcome}",
                            nv.addr
                        )));
                    }
                }
                if let Some(outcome) = &nv.resolve_virtual {
                    armed = true;
                    if outcome.returns::<IAddressRegistry::resolveVirtualAddressCall>()
                        != Some(Address::ZERO)
                    {
                        return Some(Verdict::Broken(format!(
                            "{}: resolveVirtualAddress ended with {outcome}",
                            nv.addr
                        )));
                    }
                }
            }
            armed.then_some(Verdict::Holds)
        },
    },
    check! {
        id: RESOLVE,
        doc: "`getMaster`, `resolveVirtualAddress` and `resolveRecipient` agree with registry storage, resolving registered virtual aliases to their master and reverting with `VirtualAddressUnregistered` on unregistered ones.",
        tip: "TIP-1022",
        covers: ["TEMPO-VA4", "TEMPO-VA6"],
        since: TempoHardfork::T3,
        over: |p: &Probes| &p.virtuals,
        judge: |_, v| {
            let gm = v
                .get_master
                .as_ref()
                .and_then(Outcome::returns::<IAddressRegistry::getMasterCall>);
            let expected = match (v.stored_master, gm) {
                (Some(stored), Some(view_master)) => {
                    if view_master != stored {
                        return Some(Verdict::Broken(format!(
                            "getMaster({}) returned {view_master}, storage has {stored}",
                            v.master_id
                        )));
                    }
                    stored
                }
                (Some(stored), None) => stored,
                (None, Some(view_master)) => view_master,
                (None, None) => return None,
            };
            if let Some(outcome) = &v.resolve_virtual
                && outcome.returns::<IAddressRegistry::resolveVirtualAddressCall>()
                    != Some(expected)
            {
                return Some(Verdict::Broken(format!(
                    "resolveVirtualAddress({}) ended with {outcome}, expected {expected}",
                    v.addr
                )));
            }
            if let Some(outcome) = &v.resolve_recipient {
                if expected.is_zero() {
                    if !matches!(
                        outcome.revert::<IAddressRegistryErrors>(),
                        Some(IAddressRegistryErrors::VirtualAddressUnregistered(_))
                    ) {
                        return Some(Verdict::Broken(format!(
                            "resolveRecipient({}) on unregistered alias ended with {outcome}",
                            v.addr
                        )));
                    }
                } else if outcome.returns::<IAddressRegistry::resolveRecipientCall>()
                    != Some(expected)
                {
                    return Some(Verdict::Broken(format!(
                        "resolveRecipient({}) ended with {outcome}, expected {expected}",
                        v.addr
                    )));
                }
            }
            Some(Verdict::Holds)
        },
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
            if let (Some(before), Some(after)) = (probe.recipient_before, probe.recipient_after)
                && before != after
            {
                return Some(Verdict::Broken(format!(
                    "rewardRecipient changed {before} -> {after}"
                )));
            }
            if let (Some(before), Some(after)) = (probe.opted_in_before, probe.opted_in_after)
                && before != after
            {
                return Some(Verdict::Broken(format!(
                    "optedInSupply changed {before} -> {after}"
                )));
            }
            Some(Verdict::Holds)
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
            if let (Some(before), Some(after)) = (probe.recipient_before, probe.recipient_after)
                && before != after
            {
                return Some(Verdict::Broken(format!(
                    "rewardRecipient changed {before} -> {after}"
                )));
            }
            if let (Some(before), Some(after)) = (probe.opted_in_before, probe.opted_in_after)
                && before != after
            {
                return Some(Verdict::Broken(format!(
                    "optedInSupply changed {before} -> {after}"
                )));
            }
            Some(Verdict::Holds)
        },
    },
];

impl Checked<TempoHardfork> for Probes {
    const CHECKS: &'static [Check<Self>] = CHECKS;
}
