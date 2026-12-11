//! Zone protocol invariants: transfer admission (TIP-1160), deposit addresses (TIP-1094), the
//! ZoneIdentity registry (TIP-1180), and the zone's mint and burn authorities.

use std::{collections::BTreeMap, iter};

use alloy_primitives::{Address, U256};
use invariants_core::{check, ensure};
use tempo_contracts::{
    precompiles::RECEIVE_POLICY_GUARD_ADDRESS,
    zones::{IZoneIdentity::IZoneIdentityEvents as Event, ZoneDepositAddress},
};
use tempo_primitives::TempoAddressExt as _;

use super::{
    CallEnd, Checkpoint, EntryKind, Executed, Forks, Identity, Movement, OutboxSetting,
    QueuePositions, RefusedIdentityCall, Settled,
};
use crate::{Check, TempoHardfork, Verdict};
use tempo_contracts::zones::IZoneIdentity::IZoneIdentityCalls as IdentityCalls;

/// A zone step against the protocol rules its transfers, supply changes, registry changes and
/// withdrawal requests follow.
/// Whether TIP-1180's permission model admits `refused`'s call against the registry it ran on,
/// `None` for a view or a call whose org or account the producer did not read.
pub fn admitted(refused: &RefusedIdentityCall) -> Option<bool> {
    let RefusedIdentityCall {
        caller,
        call,
        registrar,
        org_count,
        admins,
        members,
        reserved,
    } = refused;
    let caller = *caller;
    let registrar_ok = !registrar.is_zero() && caller == *registrar;
    let admin = |org: u64| admins.get(&org).copied();
    let administers =
        |org: u64| admin(org).map(|admin| org != 0 && !admin.is_zero() && admin == caller);
    let exists = |org: u64| org <= *org_count;
    let org_of = |account: &Address| members.get(account).copied();
    Some(match call {
        IdentityCalls::createOrg(c) => registrar_ok && !c.admin.is_zero(),
        IdentityCalls::setOrgAdmin(c) => {
            registrar_ok && c.orgId != 0 && exists(c.orgId) && !c.admin.is_zero()
        }
        IdentityCalls::addMembers(c) => {
            let mut free = true;
            for account in &c.accounts {
                free &= !reserved.contains(account) && org_of(account)? == 0;
            }
            administers(c.orgId)? && free
        }
        IdentityCalls::removeMember(c) => {
            let org = org_of(&c.account)?;
            org != 0 && administers(org)?
        }
        IdentityCalls::setEdge(c) => {
            let sending = c.fromOrg != 0 && administers(c.fromOrg)?;
            let receiving = c.toOrg != 0 && administers(c.toOrg)?;
            (sending || receiving)
                && exists(c.fromOrg)
                && exists(c.toOrg)
                && c.fromOrg != 0
                && c.toOrg != 0
        }
        IdentityCalls::setL1Target(c) => administers(c.orgId)? && !c.target.is_zero(),
        IdentityCalls::setL1Policy(c) => administers(c.orgId)?,
        IdentityCalls::setReader(c) => {
            administers(c.orgId)? && c.readers.iter().all(|reader| !reader.is_zero())
        }
        _ => return None,
    })
}

pub const CHECKS: &[Check<Executed>] = &[
    // The converse of TEMPO-ZONE-IDENTITY-AUTHORITY: a call the permission model admits is not
    // refused for access.
    // <https://github.com/tempoxyz/tempo/blob/ff96dd676cc3aba0a972dc5e224596b98ac2bd01/tips/tip-1180.md#L48-L84>
    check! {
        id: "TEMPO-ZONE-IDENTITY-LIVE",
        doc: "A ZoneIdentity call reverts with Unauthorized, UnknownOrg, InvalidAddress or AlreadyMember only when TIP-1180's permission model refuses it: the registrar creates orgs and replaces admins, an org's admin adds accounts in no org that may join, removes its members, sets its half of an edge between existing orgs other than 0, and sets its Tempo rules and nonzero readers.",
        tip: "TIP-1180",
        since: TempoHardfork::T15,
        over: |m: &Executed| m.identity.refused.iter().filter(|_| m.user),
        judge: |_, refused| {
            let admitted = admitted(refused)?;
            ensure!(!admitted, "{refused} was refused though the permission model admits it")
        },
    },
    // The converse of TEMPO-ZONE-TRANSFER-ADMISSION for the org check.
    // <https://github.com/tempoxyz/tempo/blob/ff96dd676cc3aba0a972dc5e224596b98ac2bd01/tips/tip-1180.md#L86-L94>
    check! {
        id: "TEMPO-ZONE-TRANSFER-LIVE",
        doc: "While ZoneIdentity is enforced, a transfer reverts with OrgPolicyForbids only when its sender or recipient is in org 0 or the edge between their orgs lacks a half for the token.",
        tip: "TIP-1180",
        since: TempoHardfork::T15,
        over: |m: &Executed| m.identity.refused_transfers.iter().filter(|_| m.user),
        judge: |_, refused| {
            let r = refused.route;
            ensure!(
                !(r.from_org != 0 && r.to_org != 0 && r.from_ok && r.to_ok),
                "{refused} was refused with OrgPolicyForbids along org {} to org {}, an edge both orgs allow",
                r.from_org,
                r.to_org
            )
        },
    },
    // A user transaction moves a TIP-20 between zone accounts only while the portal enforces
    // ZoneIdentity at the anchor (never before T15), never to a deposit address, and a nonzero
    // amount only along an edge both orgs allow.
    // <https://github.com/tempoxyz/tempo/blob/ff96dd676cc3aba0a972dc5e224596b98ac2bd01/tips/tip-1160.md#L251-L255>
    // <https://github.com/tempoxyz/tempo/blob/ff96dd676cc3aba0a972dc5e224596b98ac2bd01/tips/tip-1160.md#L128-L145>
    check! {
        id: "TEMPO-ZONE-TRANSFER-ADMISSION",
        doc: "A user transaction moves a TIP-20 between zone accounts only while ZoneIdentity is enforced at the anchor, never to a deposit address, and a nonzero amount only along an edge both orgs allow.",
        tip: "TIP-1160",
        over: |m: &Executed| m.transfers.iter().filter(|t| m.user && between_accounts(m, t)),
        judge: |m, t| {
            let Movement { token, from, to, amount, route } = **t;
            if !m.enforced? {
                return Some(Verdict::Broken(format!(
                    "moved {amount} of {token} from {from} to {to} while the zone admits no transfers"
                )));
            }
            if ZoneDepositAddress::is_reserved(&to) {
                return Some(Verdict::Broken(format!(
                    "moved {amount} of {token} from {from} to the deposit address {to}"
                )));
            }
            if amount.is_zero() {
                return Some(Verdict::Holds);
            }
            // Unread, or the step changed the registry it would be judged against.
            let route = route?;
            ensure!(
                route.from_org != 0 && route.to_org != 0 && route.from_ok && route.to_ok,
                "moved {amount} of {token} from {from} (org {}) to {to} (org {}), the edge allows \
                 sending {} and receiving {}",
                route.from_org,
                route.to_org,
                route.from_ok,
                route.to_ok
            )
        },
    },
    // The outbox is the zone's sole burn authority, and a user transaction mints only the refunds
    // the inbox, the sole mint authority, pays out.
    // <https://github.com/tempoxyz/tempo/blob/ff96dd676cc3aba0a972dc5e224596b98ac2bd01/zones/specs/spec.md#L339-L351>
    check! {
        id: "TEMPO-ZONE-MINT-BURN-AUTHORITY",
        doc: "Only the outbox burns, and a user transaction mints only the refunds the inbox pays out.",
        tip: "TIP-1160",
        over: |m: &Executed| {
            m.transfers
                .iter()
                // TIP-20 `transferFrom` accepts `from == 0` for a zero amount, which emits a
                // zero-value `Transfer` from the zero address without minting anything.
                .filter(|t| t.from.is_zero() != t.to.is_zero() && !t.amount.is_zero())
        },
        judge: |m, t| {
            let Movement { token, from, to, amount, .. } = **t;
            if to.is_zero() {
                return ensure!(
                    from == m.outbox,
                    "burned {amount} of {token} from {from}, not the outbox"
                );
            }
            if !m.user {
                return None;
            }
            let minted = m
                .transfers
                .iter()
                .filter(|other| other.from.is_zero() && (other.token, other.to, other.amount) == (token, to, amount))
                .count();
            let refunded = m
                .refunds
                .iter()
                .filter(|&&(recipient, refunded, paid)| (refunded, recipient, U256::from(paid)) == (token, to, amount))
                .count();
            ensure!(
                minted <= refunded,
                "minted {amount} of {token} to {to} {minted} times in a user transaction, the inbox \
                 paid {refunded} such refunds"
            )
        },
    },
    // Only the registrar creates orgs and replaces their admins, and only an org's admin changes
    // its members, edges, Tempo rules and readers.
    // <https://github.com/tempoxyz/tempo/blob/ff96dd676cc3aba0a972dc5e224596b98ac2bd01/crates/contracts/src/zones/zone_identity.rs#L31-L41>
    check! {
        id: "TEMPO-ZONE-IDENTITY-AUTHORITY",
        doc: "Only the registrar creates orgs and sets their admins, only an org's admin changes its members, Tempo rules and readers, and each org's admin only its own half of an edge.",
        tip: "TIP-1180",
        since: TempoHardfork::T15,
        over: |m: &Executed| m.identity.calls.iter().flatten(),
        judge: |m, call| {
            let identity = &m.identity;
            let caller = call.caller;
            // The events of the calls before this one, then this call's own as it emits them.
            let mut prior: Vec<&Event> = identity
                .calls
                .iter()
                .flatten()
                .take_while(|other| !std::ptr::eq(*other, *call))
                .flat_map(|other| &other.events)
                .collect();
            // The edges as the calls before this one left them.
            let mut edges = identity.edges.clone();
            for event in &prior {
                if let Event::EdgeUpdated(edge) = event
                    && let Some(halves) = edges.get_mut(&(edge.fromOrg, edge.toOrg, edge.token))
                {
                    *halves = (edge.fromOk, edge.toOk);
                }
            }
            let mut verdict = None;
            for event in &call.events {
                let administers =
                    |org: u64| admin_at(identity, &prior, org).map(|admin| !admin.is_zero() && admin == caller);
                let (authorized, done) = match event {
                    Event::OrgCreated(_) | Event::OrgAdminUpdated(_) => {
                        let registrar = identity.registrar?;
                        (!registrar.is_zero() && caller == registrar, "without being the registrar")
                    }
                    Event::EdgeUpdated(edge) => {
                        let sending = administers(edge.fromOrg)?;
                        let receiving = administers(edge.toOrg)?;
                        // Each org's admin sets only its own half of the edge.
                        let key = (edge.fromOrg, edge.toOrg, edge.token);
                        let halves = match edges.get(&key) {
                            Some(&(from_ok, to_ok)) => {
                                (edge.fromOk == from_ok || sending)
                                    && (edge.toOk == to_ok || receiving)
                            }
                            None => true,
                        };
                        if identity.edges.contains_key(&key) {
                            edges.insert(key, (edge.fromOk, edge.toOk));
                        }
                        (
                            (sending || receiving) && halves,
                            "changing a half of the edge of an org it does not administer",
                        )
                    }
                    _ => (
                        administers(named_orgs(event).next()?)?,
                        "without administering the org",
                    ),
                };
                if !authorized {
                    return Some(Verdict::Broken(format!("{caller} emitted {event:?} {done}")));
                }
                verdict = Some(Verdict::Holds);
                prior.push(event);
            }
            verdict
        },
    },
    // The registry changes only with its events: orgs are numbered in order, every org has a
    // nonzero admin, an event names only orgs that exist, and each membership event leaves its
    // account in the org it names.
    // <https://github.com/tempoxyz/tempo/blob/ff96dd676cc3aba0a972dc5e224596b98ac2bd01/crates/zones/precompiles/src/zone_identity/mod.rs#L1-L3>
    check! {
        id: "TEMPO-ZONE-IDENTITY-WELLFORMED",
        doc: "The ZoneIdentity registry changes only with its events, numbers orgs in order with a nonzero admin, and each membership event leaves its account in the org it names.",
        tip: "TIP-1180",
        since: TempoHardfork::T15,
        over: |m: &Executed| {
            iter::once(&m.identity).filter(|identity| identity.writes > 0 || !identity.events.is_empty())
        },
        judge: |_, identity| {
            if identity.events.is_empty() {
                return Some(Verdict::Broken(format!(
                    "changed {} ZoneIdentity slots without an event",
                    identity.writes
                )));
            }
            let (before, after) = identity.org_count?;
            let created: Vec<u64> = identity
                .events
                .iter()
                .filter_map(|event| match event {
                    Event::OrgCreated(created) => Some(created.orgId),
                    _ => None,
                })
                .collect();
            if after < before || created.iter().copied().ne(before.saturating_add(1)..=after) {
                return Some(Verdict::Broken(format!(
                    "created orgs {created:?} while the org count moved {before} -> {after}"
                )));
            }
            for event in &identity.events {
                if let Some(org) = named_orgs(event).find(|&org| org == 0 || org > after) {
                    return Some(Verdict::Broken(format!(
                        "emitted {event:?}, naming org {org} of {after}"
                    )));
                }
                let admin = match event {
                    Event::OrgCreated(created) => created.admin,
                    Event::OrgAdminUpdated(updated) => updated.admin,
                    _ => continue,
                };
                if admin.is_zero() {
                    return Some(Verdict::Broken(format!("emitted {event:?}, naming no admin")));
                }
            }
            if let Some((org, _)) = identity.admins.iter().find(|(_, (_, admin))| admin.is_zero()) {
                return Some(Verdict::Broken(format!("left org {org} without an admin")));
            }
            // Membership is exclusive: an account joins an org only from none (or the org itself),
            // leaves only the org it is in, and its last membership event decides its org.
            let mut joined: BTreeMap<Address, Option<u64>> = BTreeMap::new();
            for event in &identity.events {
                let (account, org) = match event {
                    Event::MemberAdded(added) => (added.account, added.orgId),
                    Event::MemberRemoved(removed) => (removed.account, removed.orgId),
                    _ => continue,
                };
                if account.is_zero() || account.is_virtual() {
                    return Some(Verdict::Broken(format!("made {account} a member")));
                }
                let current = joined
                    .entry(account)
                    .or_insert_with(|| identity.members.get(&account).map(|&(before, _)| before));
                match event {
                    Event::MemberAdded(_) => {
                        if let Some(was) = *current
                            && was != 0
                            && was != org
                        {
                            return Some(Verdict::Broken(format!(
                                "added {account} to org {org} while it was in org {was}"
                            )));
                        }
                        *current = Some(org);
                    }
                    _ => {
                        if let Some(was) = *current
                            && was != org
                        {
                            return Some(Verdict::Broken(format!(
                                "removed {account} from org {org} while it was in org {was}"
                            )));
                        }
                        *current = Some(0);
                    }
                }
            }
            for (account, org) in joined {
                let (Some(org), Some(&(_, stored))) = (org, identity.members.get(&account)) else {
                    continue;
                };
                if stored != org {
                    return Some(Verdict::Broken(format!(
                        "left {account} in org {stored}, its last membership event names org {org}"
                    )));
                }
            }
            Some(Verdict::Holds)
        },
    },
    // A user's withdrawal request takes the next index, burns its amount and fee, and names a
    // nonzero fallback recipient. The outbox enforces these at every fork.
    // <https://github.com/tempoxyz/tempo/blob/ff96dd676cc3aba0a972dc5e224596b98ac2bd01/zones/specs/spec.md#L146>
    check! {
        id: "TEMPO-ZONE-WITHDRAWAL-REQUEST",
        doc: "A withdrawal request takes the next index, burns its amount and fee, and names a nonzero fallback recipient.",
        tip: "TIP-1094",
        over: |m: &Executed| m.withdrawals.iter().filter(|_| m.user),
        judge: |m, withdrawal| {
            let position = m.withdrawals.iter().position(|w| std::ptr::eq(w, *withdrawal))?;
            let requested = &withdrawal.requested;
            let index = requested.withdrawalIndex;
            if requested.amount == 0 {
                return Some(Verdict::Broken(format!("queued withdrawal {index} of nothing")));
            }
            if let Some(fallback) = withdrawal.fallback
                && fallback.is_zero()
            {
                return Some(Verdict::Broken(format!(
                    "queued withdrawal {index} with fallback recipient {fallback}"
                )));
            }
            if let Some((before, after)) = m.withdrawal_index {
                let count = m.withdrawals.len() as u64;
                if before.checked_add(position as u64) != Some(index)
                    || before.checked_add(count) != Some(after)
                {
                    return Some(Verdict::Broken(format!(
                        "queued withdrawal {index} as request {position} of {count}, the next index \
                         moved {before} -> {after}"
                    )));
                }
            }
            let token = requested.token;
            let burned: U256 = m
                .transfers
                .iter()
                .filter(|t| t.token == token && t.from == m.outbox && t.to.is_zero())
                .map(|t| t.amount)
                .sum();
            let charged: U256 = m
                .withdrawals
                .iter()
                .filter(|w| w.requested.token == token)
                .map(|w| U256::from(w.requested.amount) + U256::from(w.requested.fee))
                .sum();
            ensure!(
                burned == charged,
                "burned {burned} of {token} for withdrawals charging {charged}"
            )
        },
    },
    // From T15 a user's withdrawal request names neither a deposit address as its Tempo recipient
    // nor one as its fallback recipient.
    // <https://github.com/tempoxyz/tempo/blob/ff96dd676cc3aba0a972dc5e224596b98ac2bd01/tips/tip-1094.md#L398>
    check! {
        id: "TEMPO-ZONE-WITHDRAWAL-DEPOSIT-ADDRESS",
        doc: "A withdrawal request names neither a deposit address as Tempo recipient nor one as fallback.",
        tip: "TIP-1094",
        since: TempoHardfork::T15,
        over: |m: &Executed| m.withdrawals.iter().filter(|_| m.user),
        judge: |_, withdrawal| {
            let requested = &withdrawal.requested;
            let index = requested.withdrawalIndex;
            if ZoneDepositAddress::is_reserved(&requested.to) {
                return Some(Verdict::Broken(format!(
                    "queued withdrawal {index} to the deposit address {}",
                    requested.to
                )));
            }
            let fallback = withdrawal.fallback?;
            ensure!(
                !ZoneDepositAddress::is_reserved(&fallback),
                "queued withdrawal {index} with the deposit address {fallback} as fallback recipient"
            )
        },
    },
    // With a per-block withdrawal cap set, the outbox counts each user withdrawal request against
    // the block it is made in, and admits at most the cap's worth of them per block. The outbox
    // enforces the cap at every fork.
    // <https://github.com/tempoxyz/tempo/blob/ff96dd676cc3aba0a972dc5e224596b98ac2bd01/zones/specs/spec.md#L146>
    check! {
        id: "TEMPO-ZONE-WITHDRAWAL-RATE",
        doc: "With a per-block withdrawal cap set, each user withdrawal request counts against its block, and no block admits more requests than the cap.",
        tip: "TIP-1094",
        over: |m: &Executed| m.withdrawal_cap.iter().filter(|_| m.user && !m.withdrawals.is_empty()),
        judge: |m, cap| {
            let (max, after) = cap.max;
            if max != after || max == 0 {
                return None;
            }
            let ((block_before, before), (block_after, counted)) = cap.counted;
            let requested = m.withdrawals.len() as u64;
            let carried = if block_before == cap.block { u64::from(before) } else { 0 };
            if block_after != cap.block || u64::from(counted) != carried + requested {
                return Some(Verdict::Broken(format!(
                    "counted {counted} withdrawals for block {block_after} after {requested} requests \
                     in block {}, {before} counted for block {block_before} before",
                    cap.block
                )));
            }
            ensure!(
                counted <= max,
                "admitted {counted} withdrawal requests in block {} under a cap of {max}",
                cap.block
            )
        },
    },
    // Each deposit-queue entry an `advanceTempo` imports settles once, as the queue holds it: an
    // encrypted deposit is credited or refunded, a bounce-back credited or parked, a virtual
    // deposit credited, refunded or (unresolved) refunded silently, and one the sequencer rejected
    // only refunded, never resolved. A credit pays, and a park holds, the entry's token and amount
    // for the recipient its ciphertext, address or withdrawal names, never one that resolves to
    // none or that ZoneIdentity or the token refuses, and a deposit decrypted or resolved to a
    // recipient is refunded only when the registry or the token refuses it the deposit.
    // <https://github.com/tempoxyz/tempo/blob/ff96dd676cc3aba0a972dc5e224596b98ac2bd01/tips/tip-1094.md#L398>
    // <https://github.com/tempoxyz/tempo/blob/ff96dd676cc3aba0a972dc5e224596b98ac2bd01/zones/specs/spec.md#L339-L351>
    check! {
        id: "TEMPO-ZONE-DEPOSIT-SETTLEMENT",
        doc: "Each imported deposit-queue entry settles once: credited or parked with its own token and amount, refunded only when refused, parked only as a bounce-back, and never resolved once the sequencer rejected it.",
        tip: "TIP-1094",
        over: |m: &Executed| m.settlement.iter().flat_map(|s| &s.entries),
        judge: |_, entry| {
            let settled = entry.settled.as_slice();
            let fits = settled.iter().all(|s| match (entry.kind, s) {
                (_, Settled::Credited { token, to, amount, event, refusable }) => {
                    !matches!(entry.kind, EntryKind::Virtual { rejected: true })
                        && !entry.unresolved
                        && event.credits(entry.kind)
                        && *refusable != Some(true)
                        && (*token, *amount) == (entry.token, entry.amount)
                        && entry.to.is_none_or(|expected| expected == *to)
                }
                (EntryKind::Deposit, Settled::Refused { to, named, .. }) => {
                    to.is_none() && named.is_none()
                }
                (EntryKind::Virtual { rejected }, Settled::Refused { to, named, .. }) => {
                    !rejected
                        && to.is_some()
                        && entry.to.is_none_or(|expected| Some(expected) == *to)
                        && entry.refund_to.is_some_and(|originator| {
                            *named == Some((entry.token, originator, entry.amount))
                        })
                }
                (EntryKind::BounceBack, Settled::Parked { token, to, amount }) => {
                    (*token, *amount) == (entry.token, entry.amount)
                        && entry.to.is_none_or(|expected| expected == *to)
                }
                _ => false,
            });
            // A virtual deposit resolved to a recipient is credited or refunded with an event;
            // one resolved to none, or rejected, only silently.
            let once = match entry.kind {
                EntryKind::Deposit | EntryKind::BounceBack => settled.len() == 1,
                EntryKind::Virtual { rejected: false } if entry.unresolved => settled.is_empty(),
                EntryKind::Virtual { rejected: false } if entry.to.is_some() => settled.len() == 1,
                EntryKind::Virtual { .. } => settled.len() <= 1,
            };
            if !fits || !once {
                return Some(Verdict::Broken(format!(
                    "settled {entry} of {} {} as {settled:?}",
                    entry.amount, entry.token
                )));
            }
            // An encrypted deposit's refund names no recipient: it is judged on the one its
            // ciphertext names.
            if let [Settled::Refused { to, refusable: Some(false), .. }] = settled
                && let Some(to) = to.or(entry.to)
            {
                return Some(Verdict::Broken(format!(
                    "refunded {entry} of {} {}, though neither ZoneIdentity nor the token refuses \
                     its recipient {to}",
                    entry.amount, entry.token
                )));
            }
            Some(Verdict::Holds)
        },
    },
    // An `advanceTempo` mints exactly what its settlement events credit, and queues exactly one
    // Tempo refund, free of fees, for each imported deposit it did not credit; no settlement event
    // names an entry it did not import.
    // <https://github.com/tempoxyz/tempo/blob/ff96dd676cc3aba0a972dc5e224596b98ac2bd01/zones/specs/spec.md#L339-L351>
    check! {
        id: "TEMPO-ZONE-DEPOSIT-ACCOUNTING",
        doc: "An advanceTempo mints exactly what its settlement events credit and queues one fee-free Tempo refund for each imported deposit it did not credit.",
        tip: "TIP-1094",
        over: |m: &Executed| m.settlement.iter(),
        judge: |m, settlement| {
            if let Some(event) = settlement.unmatched.first() {
                return Some(Verdict::Broken(format!("emitted {event}, naming no imported entry")));
            }
            if let Some(event) = &settlement.misordered {
                return Some(Verdict::Broken(format!("emitted {event}, out of queue order")));
            }
            let mut minted: Vec<(Address, Address, U256)> = m
                .transfers
                .iter()
                .filter(|t| t.from.is_zero() && !t.to.is_zero() && !t.amount.is_zero())
                .map(|t| (t.token, t.to, t.amount))
                .collect();
            let mut credited: Vec<(Address, Address, U256)> = settlement
                .entries
                .iter()
                .flat_map(|entry| &entry.settled)
                .filter_map(|s| match *s {
                    Settled::Credited { token, to, amount, .. } if amount != 0 => {
                        Some((token, to, U256::from(amount)))
                    }
                    _ => None,
                })
                .collect();
            minted.sort();
            credited.sort();
            if minted != credited {
                return Some(Verdict::Broken(format!(
                    "minted {minted:?} while crediting {credited:?}"
                )));
            }
            let mut refunded: Vec<(Address, Address, u128, u128)> = m
                .withdrawals
                .iter()
                .map(|w| (w.requested.token, w.requested.to, w.requested.amount, w.requested.fee))
                .collect();
            let mut owed: Vec<(Address, Address, u128, u128)> = settlement
                .entries
                .iter()
                .filter(|entry| {
                    !entry.settled.iter().any(|s| matches!(s, Settled::Credited { .. }))
                })
                .filter_map(|entry| Some((entry.token, entry.refund_to?, entry.amount, 0)))
                .collect();
            refunded.sort();
            owed.sort();
            ensure!(
                refunded == owed,
                "queued Tempo refunds {refunded:?} for uncredited deposits owing {owed:?}"
            )
        },
    },
    // A bounce-back the inbox parks instead of crediting adds its amount to the balance the inbox
    // holds for its token and fallback recipient, which the recipient later claims.
    // <https://github.com/tempoxyz/tempo/blob/ff96dd676cc3aba0a972dc5e224596b98ac2bd01/zones/specs/spec.md#L339-L351>
    check! {
        id: "TEMPO-ZONE-BOUNCE-BACK-PARKING",
        doc: "An advanceTempo that parks bounce-backs raises the inbox's held balance for each token and fallback recipient by exactly the amounts it parks for them.",
        tip: "TIP-1094",
        over: |m: &Executed| m.settlement.iter().filter(|s| !s.parked.is_empty()),
        judge: |_, settlement| {
            let mut owed: BTreeMap<(Address, Address), U256> = BTreeMap::new();
            for settled in settlement.entries.iter().flat_map(|entry| &entry.settled) {
                if let Settled::Parked { token, to, amount } = *settled {
                    *owed.entry((token, to)).or_default() += U256::from(amount);
                }
            }
            for (&(token, to), &(before, after)) in &settlement.parked {
                let parked = owed.get(&(token, to)).copied().unwrap_or_default();
                if before.checked_add(parked) != Some(after) {
                    return Some(Verdict::Broken(format!(
                        "parked {parked} of {token} for {to} while its held balance moved {before} -> {after}"
                    )));
                }
            }
            Some(Verdict::Holds)
        },
    },
    // While ZoneIdentity is enforced, a user's withdrawal request goes only to a Tempo recipient
    // the sender's org may withdraw the token to, names a fallback recipient other than the sender
    // only along an edge the sender may pay in the zone, and commits the sender's org exactly when
    // it reveals it with a callback; every other request commits org 0.
    // <https://github.com/tempoxyz/tempo/blob/bca09c12ee8e12bbde175596eab51019736cf5c8/crates/zones/precompiles/src/outbox/mod.rs#L202-L223>
    // <https://github.com/tempoxyz/tempo/blob/7b6b6c89648a3320ec973efcb72f79c72527bcef/zones/specs/spec.md#L738>
    check! {
        id: "TEMPO-ZONE-WITHDRAWAL-IDENTITY",
        doc: "While ZoneIdentity is enforced a withdrawal request goes only where the sender's org may withdraw, bounces back only along an edge the sender may pay, and commits the sender's org exactly when it reveals it with a callback; every other request commits org 0.",
        tip: "TIP-1180",
        since: TempoHardfork::T15,
        over: |m: &Executed| m.withdrawals.iter().filter(|_| m.user),
        judge: |m, withdrawal| {
            let requested = &withdrawal.requested;
            let (index, sender, token) = (requested.withdrawalIndex, requested.sender, requested.token);
            let org = withdrawal.sender_org;
            if !m.enforced? {
                return ensure!(
                    org == 0,
                    "queued withdrawal {index} committing org {org} while ZoneIdentity is not enforced"
                );
            }
            if org != 0 && (requested.gasLimit == 0 || withdrawal.reveal == Some(false)) {
                return Some(Verdict::Broken(format!(
                    "queued withdrawal {index} committing org {org} without revealing it to a callback"
                )));
            }
            let Some(identity) = withdrawal.identity else {
                return Some(Verdict::Holds);
            };
            if !identity.withdraw_ok {
                return Some(Verdict::Broken(format!(
                    "queued withdrawal {index} of {token} from {sender} (org {}) to {}, which its org \
                     may not withdraw to",
                    identity.org, requested.to
                )));
            }
            if identity.fallback_ok == Some(false) {
                return Some(Verdict::Broken(format!(
                    "queued withdrawal {index} of {token} from {sender} (org {}) with fallback \
                     recipient {}, which it may not pay in the zone",
                    identity.org,
                    withdrawal.fallback.unwrap_or_default()
                )));
            }
            // An untraced request committing an org revealed it.
            let expected = if withdrawal.reveal.unwrap_or(org != 0) { identity.org } else { 0 };
            ensure!(
                org == expected,
                "queued withdrawal {index} committing org {org}, its sender {sender} in org {} \
                 revealing {:?}",
                identity.org,
                withdrawal.reveal
            )
        },
    },
    // No zone transfer or mint credits ReceivePolicyGuard, a TIP-1022 virtual address or a
    // TIP-1094 deposit address.
    // <https://github.com/tempoxyz/tempo/blob/ff96dd676cc3aba0a972dc5e224596b98ac2bd01/tips/tip-1160.md#L257-L258>
    // <https://github.com/tempoxyz/tempo/blob/ff96dd676cc3aba0a972dc5e224596b98ac2bd01/tips/tip-1094.md#L398>
    check! {
        id: "TEMPO-ZONE-RESERVED-NO-CREDIT",
        doc: "No zone transfer or mint credits ReceivePolicyGuard, a virtual address or a deposit address.",
        tip: "TIP-1160",
        since: TempoHardfork::T15,
        over: |m: &Executed| m.transfers.iter().filter(|t| !t.to.is_zero()),
        judge: |_, t| {
            let Movement { token, from, to, amount, .. } = **t;
            ensure!(
                to != RECEIVE_POLICY_GUARD_ADDRESS
                    && !to.is_virtual()
                    && !ZoneDepositAddress::is_reserved(&to),
                "moved {amount} of {token} from {from} to {to}"
            )
        },
    },
    // From T15 no zone step ends with code at the Permit2 or Multicall3 predeploys.
    // <https://github.com/tempoxyz/tempo/blob/ff96dd676cc3aba0a972dc5e224596b98ac2bd01/tips/tip-1160.md#L155-L160>
    // <https://github.com/tempoxyz/tempo/blob/ff96dd676cc3aba0a972dc5e224596b98ac2bd01/tips/tip-1160.md#L256>
    check! {
        id: "TEMPO-ZONE-T15-PREDEPLOYS",
        doc: "From T15 no zone step ends with code at the Permit2 or Multicall3 predeploys.",
        tip: "TIP-1160",
        since: TempoHardfork::T15,
        over: |m: &Executed| m.removed.keys(),
        judge: |m, address| ensure!(!m.removed[*address], "left code at {address}"),
    },
    // Before T15 a zone admits no transfer-family call on its tokens: each reverts with
    // `Unauthorized`.
    // <https://github.com/tempoxyz/tempo/blob/ff96dd676cc3aba0a972dc5e224596b98ac2bd01/tips/tip-1160.md#L251>
    check! {
        id: "TEMPO-ZONE-TRANSFER-LOCKED",
        doc: "Before T15 every transfer-family call on a zone token reverts with Unauthorized.",
        tip: "TIP-1160",
        until: TempoHardfork::T15,
        over: |m: &Executed| m.transfer_calls.iter().flatten().filter(|_| m.user),
        judge: |_, call| ensure!(
            call.end == CallEnd::Unauthorized,
            "{call} ended {:?} before T15",
            call.end
        ),
    },
    // From T15 a transfer-family call succeeds only while the portal enforces ZoneIdentity at the
    // anchor, whatever it moves.
    // <https://github.com/tempoxyz/tempo/blob/ff96dd676cc3aba0a972dc5e224596b98ac2bd01/tips/tip-1160.md#L252>
    check! {
        id: "TEMPO-ZONE-TRANSFER-CALLS",
        doc: "From T15 no transfer-family call on a zone token returns unless ZoneIdentity is enforced at the anchor.",
        tip: "TIP-1160",
        since: TempoHardfork::T15,
        over: |m: &Executed| {
            m.transfer_calls
                .iter()
                .flatten()
                .filter(|call| m.user && call.end == CallEnd::Returned)
        },
        judge: |m, call| ensure!(m.enforced?, "{call} returned while ZoneIdentity is not enforced"),
    },
    // From T15 a zone token's `paused` flag is Tempo's at the anchor: the zone reads it through
    // its mirror of Tempo state.
    // <https://github.com/tempoxyz/tempo/blob/ff96dd676cc3aba0a972dc5e224596b98ac2bd01/tips/tip-1160.md#L259>
    check! {
        id: "TEMPO-ZONE-PAUSE-MIRROR",
        doc: "From T15 a zone token answers paused() with Tempo's flag for the token at the anchor.",
        tip: "TIP-1160",
        since: TempoHardfork::T15,
        over: |m: &Executed| m.paused.iter(),
        judge: |_, read| {
            let tempo = read.tempo?;
            ensure!(read.zone == tempo, "{read} answered {}, Tempo's flag is {tempo}", read.zone)
        },
    },
    // A zone never persists a write to state it mirrors from Tempo: a TIP-20 `paused` slot or the
    // TIP-403 registry.
    // <https://github.com/tempoxyz/tempo/blob/ff96dd676cc3aba0a972dc5e224596b98ac2bd01/tips/tip-1160.md#L259-L261>
    check! {
        id: "TEMPO-ZONE-MIRRORED-NO-WRITE",
        doc: "A zone step never writes a TIP-20 paused slot or the TIP-403 registry, which the zone mirrors from Tempo.",
        tip: "TIP-1160",
        over: |m: &Executed| m.mirrored_writes.iter(),
        judge: |_, write| Some(Verdict::Broken(format!(
            "wrote {write}, which the zone mirrors from Tempo"
        ))),
    },
    // Deposit-address keys are initialized in version order, one per step, each announced by its
    // event, and an initialized key never changes.
    // <https://github.com/tempoxyz/tempo/blob/ff96dd676cc3aba0a972dc5e224596b98ac2bd01/tips/tip-1094.md>
    check! {
        id: "TEMPO-ZONE-DEPOSIT-KEYS",
        doc: "An initialized deposit-address key never changes, and keys are initialized in version order, at most one per step, each with its VirtualAddressKeyInitialized event.",
        tip: "TIP-1094",
        over: |m: &Executed| m.address_keys.iter(),
        judge: |_, keys| {
            let mut new = Vec::new();
            for (&version, &(before, after)) in &keys.keys {
                if before == after {
                    continue;
                }
                if !before.is_zero() {
                    return Some(Verdict::Broken(format!(
                        "changed the initialized key of version {version}"
                    )));
                }
                new.push(version);
            }
            if new.len() > 1 {
                return Some(Verdict::Broken(format!("initialized versions {new:?} in one step")));
            }
            if let Some(&version) = new.first() {
                let in_order = match version {
                    0 => Some(false),
                    1 => Some(true),
                    _ => keys.keys.get(&(version - 1)).map(|(before, _)| !before.is_zero()),
                };
                if in_order == Some(false) {
                    return Some(Verdict::Broken(format!(
                        "initialized version {version} before the version under it"
                    )));
                }
            }
            // A version announced but unread can't be told initialized or not.
            if keys.initialized.iter().any(|version| !keys.keys.contains_key(version)) {
                return None;
            }
            ensure!(
                keys.initialized == new,
                "announced versions {:?}, initialized {new:?}",
                keys.initialized
            )
        },
    },
    // From T15 an `advanceTempo` executes queue entries in order, each once: the processed
    // position moves by exactly the entries imported, and stays between the settled position
    // and the queue head at the anchor.
    // <https://github.com/tempoxyz/tempo/blob/ff96dd676cc3aba0a972dc5e224596b98ac2bd01/tips/tip-1171.md>
    check! {
        id: "TEMPO-ZONE-DEPOSIT-QUEUE",
        doc: "From T15 an advanceTempo moves the processed deposit number by exactly the entries it imports, and leaves it between the portal's settled number and its deposit count at the anchor.",
        tip: "TIP-1171",
        since: TempoHardfork::T15,
        over: |m: &Executed| m.settlement.iter().filter(|s| s.positions.is_some()),
        judge: |_, settlement| {
            let QueuePositions { processed: (before, after), settled, count } = settlement.positions?;
            let imported = settlement.entries.len() as u64;
            if before.checked_add(imported) != Some(after) {
                return Some(Verdict::Broken(format!(
                    "imported {imported} entries while the processed number moved {before} -> {after}"
                )));
            }
            ensure!(
                settled <= after && after <= count,
                "left the processed number at {after}, outside settled {settled} and count {count}"
            )
        },
    },
    // A getter that reads accounts the zone keeps private returns only to one of them or, from
    // T15, to a reader ZoneIdentity lets read them, and refuses no such caller. From T15 the
    // inbox's refund and the outbox's pending-withdrawal views also answer the zero caller, which
    // an input may name as a transaction's sender; the producer counts it as allowed there.
    // <https://github.com/tempoxyz/tempo/blob/ff96dd676cc3aba0a972dc5e224596b98ac2bd01/crates/zones/precompiles/src/privacy.rs#L10-L23>
    check! {
        id: "TEMPO-ZONE-READ-SCOPE",
        doc: "An account-scoped getter returns to a caller exactly when it is one of the accounts it reads or, from T15, ZoneIdentity lets it read one of them, or it is the zero caller of an inbox or outbox view.",
        tip: "TIP-1180",
        over: |m: &Executed| {
            m.reads
                .iter()
                .flatten()
                .filter(|read| m.user && read.end != CallEnd::Failed)
        },
        judge: |_, read| {
            let named = read.accounts.contains(&read.caller);
            let allowed = named || read.delegated?;
            ensure!(
                allowed == (read.end == CallEnd::Returned),
                "{read} ended {:?}, the caller {} read them",
                read.end,
                if allowed { "may" } else { "may not" }
            )
        },
    },
    // `advanceTempo` imports only what Tempo committed: the next header after the one the zone
    // imported, the portal's deposit queue and token enablements exactly, and one decryption per
    // encrypted deposit. The sequencer cannot prove a decryption it did not do, so a deposit whose
    // proof does not verify is refunded, never credited.
    // <https://github.com/tempoxyz/tempo/blob/ff96dd676cc3aba0a972dc5e224596b98ac2bd01/zones/specs/spec.md#L586-L588>
    // <https://github.com/tempoxyz/tempo/blob/ff96dd676cc3aba0a972dc5e224596b98ac2bd01/zones/specs/spec.md#L1453>
    check! {
        id: "TEMPO-ZONE-FORGED-ADVANCE",
        doc: "An advanceTempo that changes the header, deposits, decryptions or enabled tokens the sequencer read from Tempo reverts, except that one whose decryption proofs do not verify may refund those deposits and credits none.",
        tip: "TIP-1094",
        over: |m: &Executed| m.forged.iter(),
        judge: |_, forged| {
            if forged.refunds {
                ensure!(
                    forged.end != CallEnd::Returned || forged.credited == 0,
                    "{forged} credited {} deposits",
                    forged.credited
                )
            } else {
                ensure!(forged.end != CallEnd::Returned, "{forged} returned")
            }
        },
    },
    // A checkpoint-only block authenticates Tempo headers and nothing else: the portal work of the
    // Tempo blocks it crosses waits, in order, for the next full block.
    // <https://github.com/tempoxyz/tempo/blob/c7dd852dba8e9384d272a11594f81ce1a1d122f8/zones/specs/spec.md#L894-L896>
    check! {
        id: "TEMPO-ZONE-CHECKPOINT-ONLY",
        doc: "An advanceTempoHeaders advances the imported Tempo block number by exactly the headers it imports and leaves the processed deposit and token-enablement cursors unchanged.",
        tip: "TIP-1096",
        over: |m: &Executed| m.checkpoint.iter(),
        judge: |_, checkpoint| {
            let Checkpoint { headers, anchor: (before, after), deposits, tokens } = **checkpoint;
            if before.checked_add(headers) != Some(after) {
                return Some(Verdict::Broken(format!(
                    "imported {headers} headers while the anchor moved {before} -> {after}"
                )));
            }
            if deposits.0 != deposits.1 {
                return Some(Verdict::Broken(format!(
                    "moved the processed deposits {:?} -> {:?}",
                    deposits.0, deposits.1
                )));
            }
            ensure!(
                tokens.0 == tokens.1,
                "moved the processed token enablements {:?} -> {:?}",
                tokens.0,
                tokens.1
            )
        },
    },
    // T15 removes Permit2 and Multicall3 from zones and gives the address registry and
    // ZoneIdentity their code at the boundary: a zone that crosses into T15 ends its first T15
    // block with the predeploys of a zone started at T15.
    // <https://github.com/tempoxyz/tempo/blob/ff96dd676cc3aba0a972dc5e224596b98ac2bd01/tips/tip-1160.md#L155-L160>
    check! {
        id: "TEMPO-ZONE-T15-BOUNDARY",
        doc: "A zone that crosses into T15 holds, at its first T15 block, the predeploy code of a zone started at T15.",
        tip: "TIP-1160",
        since: TempoHardfork::T15,
        over: |m: &Executed| m.boundary.iter(),
        judge: |_, code| ensure!(
            code.crossed == code.started,
            "holds code {} where a zone started at T15 holds {}",
            code.crossed,
            code.started
        ),
    },
    // Only the sequencer, holding the portal's sequencer role at the anchor, or the zone system
    // sets the outbox's Tempo gas rate and per-block withdrawal cap; the gas rate never exceeds the
    // portal's `maxTempoGasRate` at the anchor, and neither changes but by such a call.
    // <https://github.com/tempoxyz/tempo/blob/ff96dd676cc3aba0a972dc5e224596b98ac2bd01/zones/specs/spec.md#L238-L239>
    // <https://github.com/tempoxyz/tempo/blob/ff96dd676cc3aba0a972dc5e224596b98ac2bd01/zones/specs/spec.md#L472-L476>
    check! {
        id: "TEMPO-ZONE-OUTBOX-CONFIG",
        doc: "The outbox's Tempo gas rate and withdrawal cap change only by the sequencer's setter calls, and the gas rate never exceeds the portal's maximum at the anchor.",
        tip: "TIP-1094",
        over: |m: &Executed| m.outbox_config.iter().filter(|_| m.user),
        judge: |_, config| {
            for setter in &config.setters {
                if !setter.caller.is_zero() && !setter.sequencer? {
                    return Some(Verdict::Broken(format!(
                        "{setter} returned without the sequencer role"
                    )));
                }
                if let OutboxSetting::GasRate(rate) = setter.set
                    && rate > config.max_gas_rate?
                {
                    return Some(Verdict::Broken(format!(
                        "{setter} returned past the portal's maximum {}",
                        config.max_gas_rate?
                    )));
                }
            }
            let rate = config
                .setters
                .iter()
                .rev()
                .find_map(|setter| match setter.set {
                    OutboxSetting::GasRate(rate) => Some(rate),
                    OutboxSetting::MaxPerBlock(_) => None,
                })
                .unwrap_or(config.gas_rate.0);
            let max = config
                .setters
                .iter()
                .rev()
                .find_map(|setter| match setter.set {
                    OutboxSetting::MaxPerBlock(max) => Some(max),
                    OutboxSetting::GasRate(_) => None,
                })
                .unwrap_or(config.max_per_block.0);
            ensure!(
                (rate, max) == (config.gas_rate.1, config.max_per_block.1),
                "{config}, its setters set gas rate {rate} and cap {max}"
            )
        },
    },
    // While the portal's pause at the anchor is active the outbox queues no withdrawal request.
    // <https://github.com/tempoxyz/tempo/blob/ff96dd676cc3aba0a972dc5e224596b98ac2bd01/zones/specs/spec.md#L744>
    check! {
        id: "TEMPO-ZONE-WITHDRAWAL-PAUSE",
        doc: "No withdrawal request is queued while the portal's pause at the anchor is active.",
        tip: "TIP-1094",
        over: |m: &Executed| m
            .outbox_config
            .iter()
            .filter(|_| m.user && !m.withdrawals.is_empty()),
        judge: |m, config| {
            let expiry = config.pause_expiry?;
            ensure!(
                config.timestamp >= expiry,
                "queued {} withdrawal requests at {} while the portal is paused until {expiry}",
                m.withdrawals.len(),
                config.timestamp
            )
        },
    },
    // A withdrawal request's fee is `(WITHDRAWAL_BASE_GAS + gasLimit) * tempoGasRate` at the
    // time of the request. Judged only in steps that leave the gas rate alone.
    // <https://github.com/tempoxyz/tempo/blob/ff96dd676cc3aba0a972dc5e224596b98ac2bd01/zones/specs/spec.md#L753-L754>
    check! {
        id: "TEMPO-ZONE-WITHDRAWAL-FEE",
        doc: "A withdrawal request's fee is (50,000 + gasLimit) times the outbox's Tempo gas rate.",
        tip: "TIP-1094",
        over: |m: &Executed| m.withdrawals.iter().filter(|_| m.user),
        judge: |m, withdrawal| {
            let config = m.outbox_config.as_ref()?;
            let (rate, after) = config.gas_rate;
            if rate != after
                || config
                    .setters
                    .iter()
                    .any(|setter| matches!(setter.set, OutboxSetting::GasRate(_)))
            {
                return None;
            }
            let requested = &withdrawal.requested;
            let expected = (u128::from(WITHDRAWAL_BASE_GAS) + u128::from(requested.gasLimit))
                .checked_mul(rate);
            ensure!(
                expected == Some(requested.fee),
                "queued withdrawal {} with fee {} at gas rate {rate} and gas limit {}",
                requested.withdrawalIndex,
                requested.fee,
                requested.gasLimit
            )
        },
    },
    // A master's binding is immutable: the inbox credits a virtual deposit to the recipient the
    // registry holds, and TEMPO-ZONE-DEPOSIT-SETTLEMENT judges it against that same binding as the
    // step found it, so a rebinding would be followed there, not caught.
    // <https://github.com/tempoxyz/tempo/blob/7587e586b0bd22341b9ef7b1409e34cca6d210d3/crates/zones/precompiles/src/address_registry.rs#L69-L120>
    check! {
        id: "TEMPO-ZONE-MASTER-REGISTRY",
        doc: "The zone address registry assigns master IDs in order with one MasterRegistered each, stores each master's recipient and creator once and never rewrites them, writes and emits nothing for a request it already recorded, and stores a creator equal to the recipient as none.",
        tip: "TIP-1094",
        over: |m: &Executed| m.registry.iter(),
        judge: |_, registry| {
            if let Some(slot) = registry.unexplained.first() {
                return Some(Verdict::Broken(format!(
                    "wrote slot {slot:#x}, which no registration it announced accounts for"
                )));
            }
            let (before, after) = registry.next;
            for (index, registered) in registry.registered.iter().enumerate() {
                let event = &registered.event;
                let id = u64::from(u32::from_be_bytes(event.masterId.0));
                let expected = u64::try_from(index).ok().and_then(|index| before.checked_add(index));
                if expected != Some(id) {
                    return Some(Verdict::Broken(format!(
                        "registered master {id} where the next ID was {expected:?}"
                    )));
                }
                if event.creator == event.recipient {
                    return Some(Verdict::Broken(format!(
                        "registered master {id} naming its recipient {} as its creator",
                        event.recipient
                    )));
                }
                if registered.stored.is_some_and(|stored| stored != (event.recipient, event.creator)) {
                    return Some(Verdict::Broken(format!(
                        "registered master {id} to {} with creator {} while storing {:?}",
                        event.recipient, event.creator, registered.stored
                    )));
                }
                let repeated = registry.registered[..index]
                    .iter()
                    .any(|earlier| earlier.event.requestHash == event.requestHash);
                if repeated || registered.record.is_some_and(|(was, now)| was != 0 || now != id + 1) {
                    return Some(Verdict::Broken(format!(
                        "registered master {id} for request {}, recorded {:?}",
                        event.requestHash, registered.record
                    )));
                }
            }
            let count = u64::try_from(registry.registered.len()).ok();
            ensure!(
                count.and_then(|count| before.checked_add(count)) == Some(after),
                "moved the next master ID {before} -> {after} with {} registrations",
                registry.registered.len()
            )
        },
    },
    // A zone follows Tempo's hardfork schedule and its block's timestamp is at least the last
    // imported header's, so it imports a header at T15 only at T15; Tempo queues virtual deposits
    // only from T15, so a header before it carries none.
    // <https://github.com/tempoxyz/tempo/blob/7587e586b0bd22341b9ef7b1409e34cca6d210d3/crates/zones/precompiles/src/tempo_state.rs#L119-L121>
    check! {
        id: "TEMPO-ZONE-T15-FORK-ORDER",
        doc: "An advanceTempo importing a Tempo header at T15 runs in a zone block at T15, and one importing a header before T15 imports no virtual deposit.",
        tip: "TIP-1094",
        over: |m: &Executed| m.settlement.iter(),
        judge: |_, settlement| {
            let Forks { tempo, zone } = settlement.forks?;
            if tempo.is_t15() && !zone.is_t15() {
                return Some(Verdict::Broken(format!(
                    "ran at {zone:?} importing a Tempo header at {tempo:?}"
                )));
            }
            let virtuals = settlement
                .entries
                .iter()
                .filter(|entry| matches!(entry.kind, EntryKind::Virtual { .. }))
                .count();
            ensure!(
                tempo.is_t15() || virtuals == 0,
                "imported {virtuals} virtual deposits from a Tempo header at {tempo:?}"
            )
        },
    },
];

/// The fixed Tempo gas every withdrawal pays for, beside its own `gasLimit`.
const WITHDRAWAL_BASE_GAS: u64 = 50_000;

/// Whether `t` moves an account's funds as a transfer-family call does, rather than minting,
/// burning, paying out of the inbox or outbox, or the outbox pulling what it then burns for a
/// withdrawal, which move funds internally. A transfer into the inbox or outbox counts.
fn between_accounts(m: &Executed, t: &Movement) -> bool {
    if t.from.is_zero() || t.to.is_zero() || t.from == m.inbox || t.from == m.outbox {
        return false;
    }
    if t.to != m.outbox {
        return true;
    }
    // The outbox burns each pull right after it.
    let mut after = m
        .transfers
        .iter()
        .skip_while(|other| !std::ptr::eq(*other, t))
        .skip(1);
    !after.next().is_some_and(|burn| {
        (burn.token, burn.from, burn.amount) == (t.token, m.outbox, t.amount) && burn.to.is_zero()
    })
}

/// The admin of `org` after `prior`: the last one those events made it, else its admin before
/// the step, zero for none; `None` for org 0 or when neither is known.
fn admin_at(identity: &Identity, prior: &[&Event], org: u64) -> Option<Address> {
    let made = prior.iter().rev().find_map(|event| match event {
        Event::OrgCreated(created) if created.orgId == org => Some(created.admin),
        Event::OrgAdminUpdated(updated) if updated.orgId == org => Some(updated.admin),
        _ => None,
    });
    let admin = made.or_else(|| identity.admins.get(&org).map(|(before, _)| *before))?;
    (org != 0).then_some(admin)
}

/// The orgs a registry event names.
fn named_orgs(event: &Event) -> impl Iterator<Item = u64> {
    let (first, second) = match event {
        Event::OrgCreated(e) => (e.orgId, None),
        Event::OrgAdminUpdated(e) => (e.orgId, None),
        Event::MemberAdded(e) => (e.orgId, None),
        Event::MemberRemoved(e) => (e.orgId, None),
        Event::EdgeUpdated(e) => (e.fromOrg, Some(e.toOrg)),
        Event::L1TargetUpdated(e) => (e.orgId, None),
        Event::L1PolicyUpdated(e) => (e.orgId, None),
        Event::ReaderUpdated(e) => (e.orgId, None),
    };
    iter::once(first).chain(second)
}

#[cfg(test)]
mod tests {
    use alloy_primitives::{Address, B256, U256, address};
    use invariants_core::Report;
    use tempo_contracts::zones::IZoneIdentity::{EdgeUpdated, MemberAdded, OrgCreated};

    use super::*;
    use crate::zone_protocol::{
        AddressKeys, CreditEvent, Forged, IdentityCall, MasterRegistry, MirroredWrite,
        OutboxConfig, OutboxSetter, PausedRead, QueueEntry, Registered, Route, ScopedRead,
        Settlement, TransferCall, Withdrawal, WithdrawalCap, WithdrawalIdentity,
    };
    use alloy_primitives::FixedBytes;
    use tempo_contracts::zones::{
        IZoneAddressRegistry::MasterRegistered, IZoneOutbox::WithdrawalRequested,
    };
    use test_case::test_case;

    const INBOX: Address = address!("0x1c00000000000000000000000000000000000001");
    const OUTBOX: Address = address!("0x1c00000000000000000000000000000000000002");
    const TOKEN: Address = address!("0x20c0000000000000000000000000000000000000");
    const ALICE: Address = address!("0x00000000000000000000000000000000000a11ce");
    const BOB: Address = address!("0x0000000000000000000000000000000000000b0b");
    const REGISTRAR: Address = address!("0x00000000000000000000000000000000000000c3");
    /// A TIP-1094 deposit address of zone 1.
    const DEPOSIT: Address = address!("0x00000001fcfcfcfcfcfcfcfcfc01aabbccddeeff");

    fn moved(from: Address, to: Address, amount: u64) -> Movement {
        Movement {
            token: TOKEN,
            from,
            to,
            amount: U256::from(amount),
            route: None,
        }
    }

    /// A transfer from org 1 to org 2 along an edge both allow.
    fn transfer(from: Address, to: Address, amount: u64) -> Movement {
        Movement {
            route: Some(Route {
                from_org: 1,
                to_org: 2,
                from_ok: true,
                to_ok: true,
            }),
            ..moved(from, to, amount)
        }
    }

    fn withdrawal(index: u64, amount: u128, fee: u128) -> Withdrawal {
        Withdrawal {
            requested: WithdrawalRequested {
                withdrawalIndex: index,
                sender: ALICE,
                token: TOKEN,
                to: BOB,
                amount,
                fee,
                memo: B256::ZERO,
                gasLimit: 0,
                fallbackNonce: 1,
                data: Default::default(),
                revealTo: Default::default(),
            },
            fallback: Some(ALICE),
            sender_org: 0,
            reveal: Some(false),
            identity: Some(WithdrawalIdentity {
                org: 1,
                withdraw_ok: true,
                fallback_ok: None,
            }),
        }
    }

    /// The first withdrawal of `m` revealing its sender's org 1 to a callback.
    fn revealed(m: &mut Executed) -> &mut Withdrawal {
        let withdrawal = &mut m.withdrawals[0];
        withdrawal.requested.gasLimit = 100_000;
        withdrawal.reveal = Some(true);
        withdrawal.sender_org = 1;
        withdrawal
    }

    /// A user transaction that transfers along an edge, claims a refund, requests a withdrawal
    /// of 100 with a fee of 5, and has the registrar create org 3 whose admin adds Bob to it.
    pub(super) fn executed() -> Executed {
        let created = Event::OrgCreated(OrgCreated {
            orgId: 3,
            admin: ALICE,
        });
        let added = Event::MemberAdded(MemberAdded {
            account: BOB,
            orgId: 3,
        });
        Executed {
            user: true,
            inbox: INBOX,
            outbox: OUTBOX,
            enforced: Some(true),
            transfers: vec![
                transfer(ALICE, BOB, 10),
                moved(Address::ZERO, BOB, 7),
                moved(ALICE, OUTBOX, 105),
                moved(OUTBOX, Address::ZERO, 105),
            ],
            refunds: vec![(BOB, TOKEN, 7)],
            withdrawals: vec![withdrawal(4, 100, 5)],
            withdrawal_index: Some((4, 5)),
            identity: Identity {
                calls: Some(vec![
                    IdentityCall {
                        caller: REGISTRAR,
                        events: vec![created.clone()],
                    },
                    IdentityCall {
                        caller: ALICE,
                        events: vec![added.clone()],
                    },
                ]),
                events: vec![created, added],
                writes: 3,
                registrar: Some(REGISTRAR),
                org_count: Some((2, 3)),
                admins: [(3, (Address::ZERO, ALICE))].into(),
                members: [(BOB, (0, 3))].into(),
                edges: BTreeMap::new(),
                ..Default::default()
            },
            removed: [(Address::repeat_byte(0xca), false)].into(),
            transfer_calls: None,
            paused: vec![PausedRead {
                token: TOKEN,
                zone: false,
                tempo: Some(false),
            }],
            mirrored_writes: vec![],
            address_keys: Some(AddressKeys {
                keys: [
                    (1, (B256::repeat_byte(1), B256::repeat_byte(1))),
                    (2, (B256::ZERO, B256::repeat_byte(2))),
                ]
                .into(),
                initialized: vec![2],
            }),
            reads: Some(vec![
                ScopedRead {
                    target: TOKEN,
                    caller: ALICE,
                    accounts: vec![ALICE],
                    end: CallEnd::Returned,
                    delegated: Some(false),
                },
                ScopedRead {
                    target: TOKEN,
                    caller: ALICE,
                    accounts: vec![BOB],
                    end: CallEnd::Unauthorized,
                    delegated: Some(false),
                },
            ]),
            withdrawal_cap: Some(WithdrawalCap {
                max: (2, 2),
                counted: ((9, 1), (10, 1)),
                block: 10,
            }),
            settlement: None,
            forged: Vec::new(),
            checkpoint: None,
            boundary: Vec::new(),
            outbox_config: None,
            registry: None,
        }
    }

    fn entry(kind: EntryKind, byte: u8, amount: u128, settled: Settled) -> QueueEntry {
        QueueEntry {
            kind,
            hash: B256::repeat_byte(byte),
            token: TOKEN,
            amount,
            refund_to: (kind != EntryKind::BounceBack).then_some(ALICE),
            to: matches!(kind, EntryKind::Deposit | EntryKind::BounceBack).then_some(BOB),
            unresolved: false,
            settled: vec![settled],
        }
    }

    /// An `advanceTempo` importing a deposit of 50 credited to Bob, a virtual deposit of 30
    /// refused (refunded to Alice) and a bounce-back of 20 parked for Bob.
    fn advanced() -> Executed {
        let mut refund = withdrawal(4, 30, 0);
        refund.requested.to = ALICE;
        Executed {
            user: false,
            transfers: vec![moved(Address::ZERO, BOB, 50)],
            refunds: vec![],
            withdrawals: vec![refund],
            withdrawal_cap: None,
            identity: Identity::default(),
            settlement: Some(Settlement {
                entries: vec![
                    entry(
                        EntryKind::Deposit,
                        1,
                        50,
                        Settled::Credited {
                            token: TOKEN,
                            to: BOB,
                            amount: 50,
                            event: CreditEvent::Deposit,
                            refusable: None,
                        },
                    ),
                    entry(
                        EntryKind::Virtual { rejected: false },
                        2,
                        30,
                        Settled::Refused {
                            to: Some(BOB),
                            refusable: Some(true),
                            named: Some((TOKEN, ALICE, 30)),
                        },
                    ),
                    entry(
                        EntryKind::BounceBack,
                        3,
                        20,
                        Settled::Parked {
                            token: TOKEN,
                            to: BOB,
                            amount: 20,
                        },
                    ),
                ],
                unmatched: vec![],
                misordered: None,
                positions: Some(QueuePositions {
                    processed: (7, 10),
                    settled: 5,
                    count: 12,
                }),
                parked: BTreeMap::from([((TOKEN, BOB), (U256::ZERO, U256::from(20)))]),
                forks: Some(Forks {
                    tempo: TempoHardfork::T15,
                    zone: TempoHardfork::T15,
                }),
            }),
            reads: None,
            ..executed()
        }
    }

    /// The IDs of the checks `m` breaks at T15.
    fn broken(m: &Executed) -> Vec<String> {
        let mut report = Report::default();
        report.run(CHECKS, m, Some(&TempoHardfork::T15));
        report
            .violations
            .into_iter()
            .map(|v| v.id.into_owned())
            .collect()
    }

    #[test]
    fn a_step_that_follows_the_rules_breaks_nothing() {
        assert_eq!(broken(&executed()), Vec::<String>::new());
    }

    #[test]
    fn a_transfer_while_identity_is_not_enforced_breaks_admission() {
        let m = Executed {
            enforced: Some(false),
            ..executed()
        };
        assert_eq!(broken(&m), ["TEMPO-ZONE-TRANSFER-ADMISSION"]);
    }

    #[test]
    fn a_transfer_without_both_edge_halves_breaks_admission() {
        let mut m = executed();
        m.transfers[0].route = Some(Route {
            from_org: 1,
            to_org: 2,
            from_ok: true,
            to_ok: false,
        });
        assert_eq!(broken(&m), ["TEMPO-ZONE-TRANSFER-ADMISSION"]);
    }

    #[test]
    fn a_transfer_from_an_account_in_no_org_breaks_admission() {
        let mut m = executed();
        m.transfers[0].route = Some(Route {
            from_org: 0,
            to_org: 0,
            from_ok: true,
            to_ok: true,
        });
        assert_eq!(broken(&m), ["TEMPO-ZONE-TRANSFER-ADMISSION"]);
    }

    #[test]
    fn a_zero_transfer_needs_no_edge() {
        let mut m = executed();
        m.transfers[0] = Movement {
            route: Some(Route {
                from_org: 0,
                to_org: 0,
                from_ok: false,
                to_ok: false,
            }),
            ..moved(ALICE, BOB, 0)
        };
        assert_eq!(broken(&m), Vec::<String>::new());
    }

    #[test]
    fn a_transfer_to_a_deposit_address_breaks_admission_and_no_credit() {
        let mut m = executed();
        m.transfers[0].to = DEPOSIT;
        assert_eq!(
            broken(&m),
            [
                "TEMPO-ZONE-TRANSFER-ADMISSION",
                "TEMPO-ZONE-RESERVED-NO-CREDIT"
            ]
        );
    }

    #[test]
    fn a_system_mint_to_the_receive_policy_guard_breaks_no_credit() {
        let mut m = executed();
        m.user = false;
        m.transfers = vec![moved(Address::ZERO, RECEIVE_POLICY_GUARD_ADDRESS, 1)];
        m.identity = Identity::default();
        assert_eq!(broken(&m), ["TEMPO-ZONE-RESERVED-NO-CREDIT"]);
    }

    #[test]
    fn a_mint_without_a_refund_breaks_mint_burn_authority() {
        let m = Executed {
            refunds: Vec::new(),
            ..executed()
        };
        assert_eq!(broken(&m), ["TEMPO-ZONE-MINT-BURN-AUTHORITY"]);
    }

    #[test]
    fn a_zero_amount_transfer_from_the_zero_address_is_not_a_mint() {
        let mut m = executed();
        m.refunds = Vec::new();
        m.transfers = vec![moved(Address::ZERO, BOB, 0)];
        assert!(
            !broken(&m)
                .iter()
                .any(|id| id == "TEMPO-ZONE-MINT-BURN-AUTHORITY")
        );
    }

    #[test]
    fn a_burn_outside_the_outbox_breaks_mint_burn_authority() {
        let mut m = executed();
        m.user = false;
        m.transfers.push(moved(ALICE, Address::ZERO, 1));
        assert_eq!(broken(&m), ["TEMPO-ZONE-MINT-BURN-AUTHORITY"]);
    }

    #[test]
    fn an_org_created_by_another_than_the_registrar_breaks_identity_authority() {
        let mut m = executed();
        m.identity.registrar = Some(BOB);
        assert_eq!(broken(&m), ["TEMPO-ZONE-IDENTITY-AUTHORITY"]);
    }

    #[test]
    fn an_abdicated_registrar_breaks_identity_authority() {
        let mut m = executed();
        m.identity.registrar = Some(Address::ZERO);
        assert_eq!(broken(&m), ["TEMPO-ZONE-IDENTITY-AUTHORITY"]);
    }

    #[test]
    fn a_member_added_by_another_than_the_admin_breaks_identity_authority() {
        let mut m = executed();
        m.identity.calls.as_mut().unwrap()[1].caller = BOB;
        assert_eq!(broken(&m), ["TEMPO-ZONE-IDENTITY-AUTHORITY"]);
    }

    #[test]
    fn an_edge_set_by_either_admin_holds() {
        let mut m = executed();
        let edge = Event::EdgeUpdated(EdgeUpdated {
            fromOrg: 2,
            toOrg: 3,
            token: TOKEN,
            fromOk: false,
            toOk: true,
        });
        m.identity.admins.insert(2, (BOB, BOB));
        m.identity.events.push(edge.clone());
        m.identity.calls.as_mut().unwrap()[1].events.push(edge);
        assert_eq!(broken(&m), Vec::<String>::new());
        m.identity.calls.as_mut().unwrap()[1].caller = REGISTRAR;
        assert_eq!(broken(&m), ["TEMPO-ZONE-IDENTITY-AUTHORITY"]);
    }

    #[test]
    fn registry_writes_without_events_break_wellformed() {
        let mut m = executed();
        m.identity.events.clear();
        m.identity.calls = None;
        assert_eq!(broken(&m), ["TEMPO-ZONE-IDENTITY-WELLFORMED"]);
    }

    #[test]
    fn an_org_count_that_skips_breaks_wellformed() {
        let mut m = executed();
        m.identity.org_count = Some((2, 4));
        assert_eq!(broken(&m), ["TEMPO-ZONE-IDENTITY-WELLFORMED"]);
    }

    #[test]
    fn a_member_left_outside_its_org_breaks_wellformed() {
        let mut m = executed();
        m.identity.members.insert(BOB, (0, 0));
        assert_eq!(broken(&m), ["TEMPO-ZONE-IDENTITY-WELLFORMED"]);
    }

    #[test]
    fn a_member_moved_between_orgs_breaks_wellformed() {
        let mut m = executed();
        m.identity.members.insert(BOB, (2, 3));
        assert_eq!(broken(&m), ["TEMPO-ZONE-IDENTITY-WELLFORMED"]);
    }

    #[test]
    fn a_withdrawal_over_the_block_cap_breaks_withdrawal_rate() {
        let mut m = executed();
        m.withdrawal_cap = Some(WithdrawalCap {
            max: (2, 2),
            counted: ((10, 2), (10, 3)),
            block: 10,
        });
        assert_eq!(broken(&m), ["TEMPO-ZONE-WITHDRAWAL-RATE"]);
    }

    #[test]
    fn an_uncounted_withdrawal_breaks_withdrawal_rate() {
        let mut m = executed();
        m.withdrawal_cap = Some(WithdrawalCap {
            max: (2, 2),
            counted: ((10, 1), (10, 1)),
            block: 10,
        });
        assert_eq!(broken(&m), ["TEMPO-ZONE-WITHDRAWAL-RATE"]);
        m.withdrawal_cap = Some(WithdrawalCap {
            max: (0, 0),
            counted: ((10, 1), (10, 1)),
            block: 10,
        });
        assert_eq!(broken(&m), Vec::<String>::new());
    }

    fn configured(setters: Vec<OutboxSetter>) -> OutboxConfig {
        OutboxConfig {
            gas_rate: (2, 2),
            max_per_block: (0, 0),
            max_gas_rate: Some(10),
            pause_expiry: Some(0),
            timestamp: 100,
            setters,
        }
    }

    fn set(sequencer: bool, set: OutboxSetting) -> OutboxSetter {
        OutboxSetter {
            caller: ALICE,
            sequencer: Some(sequencer),
            set,
        }
    }

    /// One withdrawal of 100 paying its fee of 100,000 at gas rate 2.
    fn charged() -> Executed {
        let mut m = executed();
        m.withdrawals = vec![withdrawal(4, 100, 100_000)];
        for movement in &mut m.transfers {
            if movement.amount == U256::from(105) {
                movement.amount = U256::from(100_100);
            }
        }
        m.outbox_config = Some(configured(Vec::new()));
        m
    }

    #[test]
    fn a_withdrawal_at_the_gas_rate_breaks_nothing() {
        assert_eq!(broken(&charged()), Vec::<String>::new());
    }

    #[test]
    fn a_withdrawal_fee_off_the_gas_rate_breaks_withdrawal_fee() {
        let mut m = charged();
        m.withdrawals[0].requested.fee = 99_999;
        assert!(
            broken(&m)
                .iter()
                .any(|id| id == "TEMPO-ZONE-WITHDRAWAL-FEE")
        );
        // A step that sets the rate is not judged.
        let config = m.outbox_config.as_mut().unwrap();
        config.gas_rate = (2, 3);
        config.setters = vec![set(true, OutboxSetting::GasRate(3))];
        assert!(
            !broken(&m)
                .iter()
                .any(|id| id == "TEMPO-ZONE-WITHDRAWAL-FEE")
        );
    }

    #[test]
    fn a_withdrawal_while_paused_breaks_withdrawal_pause() {
        let mut m = charged();
        m.outbox_config.as_mut().unwrap().pause_expiry = Some(101);
        assert!(
            broken(&m)
                .iter()
                .any(|id| id == "TEMPO-ZONE-WITHDRAWAL-PAUSE")
        );
        m.outbox_config.as_mut().unwrap().pause_expiry = Some(100);
        assert!(
            !broken(&m)
                .iter()
                .any(|id| id == "TEMPO-ZONE-WITHDRAWAL-PAUSE")
        );
    }

    #[test]
    fn outbox_settings_change_only_by_the_sequencer() {
        let outbox = |config: OutboxConfig| {
            let mut m = executed();
            m.outbox_config = Some(config);
            broken(&m).iter().any(|id| id == "TEMPO-ZONE-OUTBOX-CONFIG")
        };
        let mut config = configured(vec![
            set(true, OutboxSetting::GasRate(5)),
            set(true, OutboxSetting::MaxPerBlock(3)),
            set(true, OutboxSetting::GasRate(10)),
        ]);
        config.gas_rate = (2, 10);
        config.max_per_block = (0, 3);
        assert!(!outbox(config.clone()));
        // Not the last setter's value.
        config.gas_rate = (2, 5);
        assert!(outbox(config.clone()));
        config.gas_rate = (2, 10);
        // Past the portal's maximum.
        config.max_gas_rate = Some(9);
        assert!(outbox(config.clone()));
        config.max_gas_rate = Some(10);
        // Without the sequencer role.
        config.setters[1].sequencer = Some(false);
        assert!(outbox(config.clone()));
        // Changed with no setter.
        let mut config = configured(Vec::new());
        config.max_per_block = (0, 1);
        assert!(outbox(config));
    }

    #[test]
    fn a_settled_advance_breaks_nothing() {
        assert_eq!(broken(&advanced()), Vec::<String>::new());
    }

    #[test]
    fn a_rejected_virtual_deposit_credited_breaks_settlement() {
        let mut m = advanced();
        let settlement = m.settlement.as_mut().unwrap();
        settlement.entries[1].kind = EntryKind::Virtual { rejected: true };
        settlement.entries[1].settled = vec![Settled::Credited {
            token: TOKEN,
            to: BOB,
            amount: 30,
            event: CreditEvent::Virtual,
            refusable: Some(false),
        }];
        m.transfers.push(moved(Address::ZERO, BOB, 30));
        m.withdrawals.clear();
        assert_eq!(broken(&m), ["TEMPO-ZONE-DEPOSIT-SETTLEMENT"]);
    }

    /// `advanced` with its virtual deposit credited to Bob, as `event` announced, `refusable`.
    fn virtual_credited(event: CreditEvent, refusable: Option<bool>) -> Executed {
        let mut m = advanced();
        m.settlement.as_mut().unwrap().entries[1].settled = vec![Settled::Credited {
            token: TOKEN,
            to: BOB,
            amount: 30,
            event,
            refusable,
        }];
        m.transfers.push(moved(Address::ZERO, BOB, 30));
        m.withdrawals.clear();
        m
    }

    #[test]
    fn a_virtual_credit_breaks_settlement_only_when_refusable_or_misannounced() {
        assert_eq!(
            broken(&virtual_credited(CreditEvent::Virtual, Some(false))),
            Vec::<String>::new()
        );
        assert_eq!(
            broken(&virtual_credited(CreditEvent::Virtual, None)),
            Vec::<String>::new()
        );
        assert_eq!(
            broken(&virtual_credited(CreditEvent::Virtual, Some(true))),
            ["TEMPO-ZONE-DEPOSIT-SETTLEMENT"]
        );
        assert_eq!(
            broken(&virtual_credited(CreditEvent::Deposit, Some(false))),
            ["TEMPO-ZONE-DEPOSIT-SETTLEMENT"]
        );
    }

    #[test]
    fn an_unrefusable_refund_breaks_settlement() {
        let mut m = advanced();
        m.settlement.as_mut().unwrap().entries[1].settled = vec![Settled::Refused {
            to: Some(BOB),
            refusable: Some(false),
            named: Some((TOKEN, ALICE, 30)),
        }];
        assert_eq!(broken(&m), ["TEMPO-ZONE-DEPOSIT-SETTLEMENT"]);
    }

    /// `advanced` with its encrypted deposit to Bob refunded, `refusable`.
    fn encrypted_refunded(refusable: Option<bool>) -> Executed {
        let mut m = advanced();
        deposit_refunded(&mut m);
        let Some(Settled::Refused { refusable: r, .. }) = m.settlement.as_mut().unwrap().entries[0]
            .settled
            .first_mut()
        else {
            unreachable!()
        };
        *r = refusable;
        m
    }

    #[test]
    fn an_encrypted_deposit_refunded_breaks_settlement_only_when_admitted() {
        assert_eq!(
            broken(&encrypted_refunded(Some(false))),
            ["TEMPO-ZONE-DEPOSIT-SETTLEMENT"]
        );
        assert_eq!(
            broken(&encrypted_refunded(Some(true))),
            Vec::<String>::new()
        );
        assert_eq!(broken(&encrypted_refunded(None)), Vec::<String>::new());
    }

    #[test]
    fn an_encrypted_deposit_credited_though_refused_breaks_settlement() {
        let mut m = advanced();
        let Some(Settled::Credited { refusable, .. }) = m.settlement.as_mut().unwrap().entries[0]
            .settled
            .first_mut()
        else {
            unreachable!()
        };
        *refusable = Some(true);
        assert_eq!(broken(&m), ["TEMPO-ZONE-DEPOSIT-SETTLEMENT"]);
    }

    #[test]
    fn a_refund_naming_another_deposit_breaks_settlement() {
        let mut m = advanced();
        m.settlement.as_mut().unwrap().entries[1].settled = vec![Settled::Refused {
            to: Some(BOB),
            refusable: Some(true),
            named: Some((TOKEN, BOB, 30)),
        }];
        assert_eq!(broken(&m), ["TEMPO-ZONE-DEPOSIT-SETTLEMENT"]);
    }

    #[test]
    fn a_resolved_virtual_deposit_refunded_silently_breaks_settlement() {
        let mut m = advanced();
        let virtual_deposit = &mut m.settlement.as_mut().unwrap().entries[1];
        virtual_deposit.settled.clear();
        assert_eq!(broken(&m), Vec::<String>::new(), "unread recipient");
        let virtual_deposit = &mut m.settlement.as_mut().unwrap().entries[1];
        virtual_deposit.to = Some(BOB);
        assert_eq!(broken(&m), ["TEMPO-ZONE-DEPOSIT-SETTLEMENT"]);
    }

    #[test]
    fn an_unresolved_virtual_deposit_settled_with_an_event_breaks_settlement() {
        let mut m = advanced();
        m.settlement.as_mut().unwrap().entries[1].unresolved = true;
        assert_eq!(broken(&m), ["TEMPO-ZONE-DEPOSIT-SETTLEMENT"]);
        let virtual_deposit = &mut m.settlement.as_mut().unwrap().entries[1];
        virtual_deposit.settled.clear();
        assert_eq!(broken(&m), Vec::<String>::new());
    }

    #[test]
    fn a_deposit_settled_twice_or_parked_breaks_settlement() {
        let mut m = advanced();
        let entries = &mut m.settlement.as_mut().unwrap().entries;
        entries[0].settled.push(Settled::Refused {
            to: None,
            refusable: None,
            named: None,
        });
        assert_eq!(broken(&m), ["TEMPO-ZONE-DEPOSIT-SETTLEMENT"]);
        let mut m = advanced();
        m.settlement.as_mut().unwrap().entries[0].settled = vec![Settled::Parked {
            token: TOKEN,
            to: BOB,
            amount: 50,
        }];
        assert!(broken(&m).contains(&"TEMPO-ZONE-DEPOSIT-SETTLEMENT".to_owned()));
    }

    #[test]
    fn a_mint_off_the_credits_breaks_accounting() {
        let mut m = advanced();
        m.transfers[0] = moved(Address::ZERO, BOB, 49);
        assert!(broken(&m).contains(&"TEMPO-ZONE-DEPOSIT-ACCOUNTING".to_owned()));
    }

    #[test]
    fn a_missing_or_charged_refund_breaks_accounting() {
        let mut m = advanced();
        m.withdrawals.clear();
        assert_eq!(broken(&m), ["TEMPO-ZONE-DEPOSIT-ACCOUNTING"]);
        let mut m = advanced();
        m.withdrawals[0].requested.fee = 1;
        assert!(broken(&m).contains(&"TEMPO-ZONE-DEPOSIT-ACCOUNTING".to_owned()));
    }

    #[test]
    fn an_event_naming_no_entry_breaks_accounting() {
        let mut m = advanced();
        m.settlement
            .as_mut()
            .unwrap()
            .unmatched
            .push("DepositProcessed".into());
        assert_eq!(broken(&m), ["TEMPO-ZONE-DEPOSIT-ACCOUNTING"]);
    }

    #[test]
    fn an_org_left_without_an_admin_breaks_wellformed() {
        let mut m = executed();
        m.identity.admins.insert(3, (ALICE, Address::ZERO));
        assert_eq!(broken(&m), ["TEMPO-ZONE-IDENTITY-WELLFORMED"]);
    }

    #[test]
    fn a_withdrawal_to_a_deposit_address_breaks_withdrawal_deposit_address() {
        let mut m = executed();
        m.withdrawals[0].requested.to = DEPOSIT;
        assert_eq!(broken(&m), ["TEMPO-ZONE-WITHDRAWAL-DEPOSIT-ADDRESS"]);
    }

    #[test]
    fn a_deposit_address_fallback_breaks_withdrawal_deposit_address() {
        let mut m = executed();
        m.withdrawals[0].fallback = Some(DEPOSIT);
        assert_eq!(broken(&m), ["TEMPO-ZONE-WITHDRAWAL-DEPOSIT-ADDRESS"]);
    }

    #[test]
    fn a_zero_fallback_breaks_withdrawal_request() {
        let mut m = executed();
        m.withdrawals[0].fallback = Some(Address::ZERO);
        assert_eq!(broken(&m), ["TEMPO-ZONE-WITHDRAWAL-REQUEST"]);
    }

    #[test]
    fn a_withdrawal_burning_less_than_it_charges_breaks_withdrawal_request() {
        let mut m = executed();
        m.withdrawals[0].requested.fee = 6;
        assert_eq!(broken(&m), ["TEMPO-ZONE-WITHDRAWAL-REQUEST"]);
    }

    #[test]
    fn a_withdrawal_off_the_next_index_breaks_withdrawal_request() {
        let m = Executed {
            withdrawal_index: Some((4, 6)),
            ..executed()
        };
        assert_eq!(broken(&m), ["TEMPO-ZONE-WITHDRAWAL-REQUEST"]);
    }

    #[test]
    fn a_withdrawal_its_org_may_not_make_breaks_withdrawal_identity() {
        let mut m = executed();
        m.withdrawals[0].identity.as_mut().unwrap().withdraw_ok = false;
        assert_eq!(broken(&m), ["TEMPO-ZONE-WITHDRAWAL-IDENTITY"]);
    }

    #[test]
    fn a_fallback_off_an_edge_breaks_withdrawal_identity() {
        let mut m = executed();
        m.withdrawals[0].fallback = Some(BOB);
        m.withdrawals[0].identity.as_mut().unwrap().fallback_ok = Some(false);
        assert_eq!(broken(&m), ["TEMPO-ZONE-WITHDRAWAL-IDENTITY"]);
        m.withdrawals[0].identity.as_mut().unwrap().fallback_ok = Some(true);
        assert_eq!(broken(&m), Vec::<String>::new());
    }

    #[test]
    fn a_withdrawal_is_judged_only_while_identity_is_enforced() {
        let mut m = executed();
        m.transfers.remove(0);
        m.withdrawals[0].identity.as_mut().unwrap().withdraw_ok = false;
        m.enforced = Some(false);
        assert_eq!(broken(&m), Vec::<String>::new());
        m.enforced = None;
        assert_eq!(broken(&m), Vec::<String>::new());
    }

    #[test]
    fn a_revealed_org_is_the_senders() {
        let mut m = executed();
        revealed(&mut m);
        assert_eq!(broken(&m), Vec::<String>::new());
        revealed(&mut m).sender_org = 2;
        assert_eq!(broken(&m), ["TEMPO-ZONE-WITHDRAWAL-IDENTITY"]);
        // An org-0 sender that reveals commits 0, emitting no event.
        revealed(&mut m).sender_org = 0;
        assert_eq!(broken(&m), ["TEMPO-ZONE-WITHDRAWAL-IDENTITY"]);
        m.withdrawals[0].identity.as_mut().unwrap().org = 0;
        assert_eq!(broken(&m), Vec::<String>::new());
    }

    #[test]
    fn an_org_committed_without_a_reveal_breaks_withdrawal_identity() {
        let mut m = executed();
        m.withdrawals[0].sender_org = 1;
        assert_eq!(broken(&m), ["TEMPO-ZONE-WITHDRAWAL-IDENTITY"]);
        // Nor without a callback to reveal it to, though calls were not traced.
        m.withdrawals[0].reveal = None;
        assert_eq!(broken(&m), ["TEMPO-ZONE-WITHDRAWAL-IDENTITY"]);
        m.withdrawals[0].requested.gasLimit = 100_000;
        assert_eq!(broken(&m), Vec::<String>::new());
        // Nor while ZoneIdentity is not enforced.
        m.transfers.remove(0);
        m.enforced = Some(false);
        assert_eq!(broken(&m), ["TEMPO-ZONE-WITHDRAWAL-IDENTITY"]);
    }

    #[test]
    fn an_unread_identity_judges_only_the_org_reveal() {
        let mut m = executed();
        revealed(&mut m).identity = None;
        m.withdrawals[0].sender_org = 7;
        assert_eq!(broken(&m), Vec::<String>::new());
        m.withdrawals[0].reveal = Some(false);
        assert_eq!(broken(&m), ["TEMPO-ZONE-WITHDRAWAL-IDENTITY"]);
    }

    #[test]
    fn a_removed_predeploy_with_code_breaks_t15_predeploys() {
        let mut m = executed();
        m.removed.insert(Address::repeat_byte(0xca), true);
        assert_eq!(broken(&m), ["TEMPO-ZONE-T15-PREDEPLOYS"]);
    }

    #[test]
    fn identity_checks_start_at_t15() {
        let mut m = executed();
        m.identity.registrar = Some(BOB);
        let mut report = Report::default();
        report.run(CHECKS, &m, Some(&TempoHardfork::T14));
        assert!(report.violations.is_empty());
    }

    /// The IDs of the checks `m` breaks at T14.
    fn broken_before_t15(m: &Executed) -> Vec<String> {
        let mut report = Report::default();
        report.run(CHECKS, m, Some(&TempoHardfork::T14));
        report
            .violations
            .into_iter()
            .map(|v| v.id.into_owned())
            .collect()
    }

    #[test]
    fn withdrawal_request_and_rate_are_judged_before_t15() {
        let mut m = executed();
        m.withdrawals[0].requested.fee = 6;
        assert_eq!(broken_before_t15(&m), ["TEMPO-ZONE-WITHDRAWAL-REQUEST"]);

        let mut m = executed();
        m.withdrawal_cap = Some(WithdrawalCap {
            max: (2, 2),
            counted: ((10, 2), (10, 3)),
            block: 10,
        });
        assert_eq!(broken_before_t15(&m), ["TEMPO-ZONE-WITHDRAWAL-RATE"]);
    }

    #[test]
    fn deposit_address_withdrawals_are_judged_only_from_t15() {
        let mut m = executed();
        m.withdrawals[0].requested.to = DEPOSIT;
        m.withdrawals[0].fallback = Some(DEPOSIT);
        assert_eq!(broken_before_t15(&m), Vec::<String>::new());
    }
    #[test]
    fn a_transfer_call_while_identity_is_not_enforced_breaks_transfer_calls() {
        let mut m = executed();
        m.transfers.remove(0);
        m.enforced = Some(false);
        m.transfer_calls = Some(vec![TransferCall {
            token: TOKEN,
            caller: ALICE,
            end: CallEnd::Returned,
        }]);
        assert_eq!(broken(&m), ["TEMPO-ZONE-TRANSFER-CALLS"]);
        m.transfer_calls.as_mut().unwrap()[0].end = CallEnd::Unauthorized;
        assert_eq!(broken(&m), Vec::<String>::new());
    }

    #[test]
    fn a_transfer_call_that_returns_before_t15_breaks_transfer_locked() {
        let mut m = executed();
        m.transfer_calls = Some(vec![TransferCall {
            token: TOKEN,
            caller: ALICE,
            end: CallEnd::Returned,
        }]);
        assert_eq!(broken_before_t15(&m), ["TEMPO-ZONE-TRANSFER-LOCKED"]);
        m.transfer_calls.as_mut().unwrap()[0].end = CallEnd::Failed;
        assert_eq!(broken_before_t15(&m), ["TEMPO-ZONE-TRANSFER-LOCKED"]);
        m.transfer_calls.as_mut().unwrap()[0].end = CallEnd::Unauthorized;
        assert_eq!(broken_before_t15(&m), Vec::<String>::new());
    }

    #[test]
    fn a_pause_flag_off_tempo_breaks_pause_mirror() {
        let mut m = executed();
        m.paused[0].tempo = Some(true);
        assert_eq!(broken(&m), ["TEMPO-ZONE-PAUSE-MIRROR"]);
        m.paused[0].tempo = None;
        assert_eq!(broken(&m), Vec::<String>::new());
        m.paused[0].tempo = Some(true);
        assert_eq!(broken_before_t15(&m), Vec::<String>::new());
    }

    #[test]
    fn a_mirrored_write_breaks_mirrored_no_write_at_every_fork() {
        let mut m = executed();
        m.mirrored_writes.push(MirroredWrite {
            address: TOKEN,
            slot: U256::from(9),
        });
        assert_eq!(broken(&m), ["TEMPO-ZONE-MIRRORED-NO-WRITE"]);
        assert_eq!(broken_before_t15(&m), ["TEMPO-ZONE-MIRRORED-NO-WRITE"]);
    }

    #[test]
    fn deposit_keys_change_only_by_ordered_announced_initialization() {
        let keys = |m: &mut Executed| m.address_keys.as_mut().unwrap().clone();
        let judged = |k: AddressKeys| {
            broken(&Executed {
                address_keys: Some(k),
                ..executed()
            })
        };
        let mut m = executed();

        let mut k = keys(&mut m);
        k.keys
            .insert(1, (B256::repeat_byte(1), B256::repeat_byte(3)));
        assert_eq!(judged(k), ["TEMPO-ZONE-DEPOSIT-KEYS"], "rotated key");

        let mut k = keys(&mut m);
        k.keys.insert(1, (B256::ZERO, B256::ZERO));
        assert_eq!(judged(k), ["TEMPO-ZONE-DEPOSIT-KEYS"], "out of order");

        let mut k = keys(&mut m);
        k.keys.insert(3, (B256::ZERO, B256::repeat_byte(4)));
        k.initialized.push(3);
        assert_eq!(judged(k), ["TEMPO-ZONE-DEPOSIT-KEYS"], "two in one step");

        let mut k = keys(&mut m);
        k.initialized.clear();
        assert_eq!(judged(k), ["TEMPO-ZONE-DEPOSIT-KEYS"], "unannounced");

        let mut k = keys(&mut m);
        k.keys.insert(0, (B256::ZERO, B256::repeat_byte(5)));
        k.keys.remove(&2);
        k.initialized = vec![0];
        assert_eq!(judged(k), ["TEMPO-ZONE-DEPOSIT-KEYS"], "version 0");

        let mut k = keys(&mut m);
        k.keys.remove(&1);
        assert_eq!(judged(k), Vec::<String>::new(), "unread predecessor");

        let mut k = keys(&mut m);
        k.keys.remove(&2);
        assert_eq!(judged(k), Vec::<String>::new(), "unread announced key");
    }

    fn broke(m: &Executed, id: &str) -> bool {
        broken(m).iter().any(|broken| broken == id)
    }

    #[test]
    fn a_transfer_with_an_unread_route_is_not_judged_by_its_edge() {
        let mut m = executed();
        m.transfers[0].route = None;
        let mut report = Report::default();
        report.run(CHECKS, &m, Some(&TempoHardfork::T15));
        assert!(report.violations.is_empty());
        assert_eq!(report.counts["TEMPO-ZONE-TRANSFER-ADMISSION"].fired, 0);
    }

    #[test]
    fn a_user_transfer_into_the_outbox_or_inbox_is_judged() {
        let off_edge = Route {
            from_org: 1,
            to_org: 0,
            from_ok: true,
            to_ok: false,
        };
        for to in [OUTBOX, INBOX] {
            let mut m = executed();
            m.transfers.push(Movement {
                route: Some(off_edge),
                ..moved(ALICE, to, 3)
            });
            assert!(broke(&m, "TEMPO-ZONE-TRANSFER-ADMISSION"), "{to}");
        }
        // The outbox's pull for a withdrawal, burned right after, is not a transfer.
        let mut m = executed();
        m.transfers[2].route = Some(off_edge);
        assert!(!broke(&m, "TEMPO-ZONE-TRANSFER-ADMISSION"));
        // A pull not burned is.
        m.transfers.swap(2, 1);
        assert!(broke(&m, "TEMPO-ZONE-TRANSFER-ADMISSION"));
    }

    #[test]
    fn identical_withdrawals_sharing_an_index_break_withdrawal_request() {
        let mut m = executed();
        m.withdrawals.push(m.withdrawals[0].clone());
        m.withdrawal_index = Some((4, 6));
        m.transfers[2] = moved(ALICE, OUTBOX, 210);
        m.transfers[3] = moved(OUTBOX, Address::ZERO, 210);
        assert!(broke(&m, "TEMPO-ZONE-WITHDRAWAL-REQUEST"));
        m.withdrawals[1].requested.withdrawalIndex = 5;
        assert!(!broke(&m, "TEMPO-ZONE-WITHDRAWAL-REQUEST"));
    }

    #[test]
    fn an_admin_appointed_later_in_the_step_breaks_identity_authority() {
        use tempo_contracts::zones::IZoneIdentity::OrgAdminUpdated;

        let added = Event::MemberAdded(MemberAdded {
            account: ALICE,
            orgId: 3,
        });
        let appointed = Event::OrgAdminUpdated(OrgAdminUpdated {
            orgId: 3,
            admin: BOB,
        });
        let calls = |first: (Address, &Event), second: (Address, &Event)| {
            [first, second]
                .map(|(caller, event)| IdentityCall {
                    caller,
                    events: vec![event.clone()],
                })
                .to_vec()
        };
        let mut m = executed();
        m.identity.admins = [(3, (ALICE, BOB))].into();
        m.identity.members = [(ALICE, (0, 3))].into();
        m.identity.org_count = Some((3, 3));
        m.identity.events = vec![added.clone(), appointed.clone()];
        m.identity.calls = Some(calls((BOB, &added), (REGISTRAR, &appointed)));
        assert!(
            broke(&m, "TEMPO-ZONE-IDENTITY-AUTHORITY"),
            "before appointment"
        );

        m.identity.events = vec![appointed.clone(), added.clone()];
        m.identity.calls = Some(calls((REGISTRAR, &appointed), (BOB, &added)));
        assert!(
            !broke(&m, "TEMPO-ZONE-IDENTITY-AUTHORITY"),
            "after appointment"
        );

        // The replaced admin no longer administers the org.
        m.identity.calls = Some(calls((REGISTRAR, &appointed), (ALICE, &added)));
        assert!(broke(&m, "TEMPO-ZONE-IDENTITY-AUTHORITY"), "replaced admin");
    }

    #[test]
    fn a_bounce_back_paid_to_another_breaks_settlement() {
        let mut m = advanced();
        let entries = &mut m.settlement.as_mut().unwrap().entries;
        let bounce = entries
            .iter_mut()
            .find(|entry| entry.kind == EntryKind::BounceBack)
            .unwrap();
        bounce.to = Some(ALICE);
        assert_eq!(broken(&m), ["TEMPO-ZONE-DEPOSIT-SETTLEMENT"]);
        bounce_unread(&mut m);
        assert_eq!(broken(&m), Vec::<String>::new());
    }

    #[test]
    fn an_encrypted_deposit_credited_to_another_breaks_settlement() {
        let mut m = advanced();
        let entries = &mut m.settlement.as_mut().unwrap().entries;
        let Settled::Credited { to, .. } = &mut entries[0].settled[0] else {
            panic!("the deposit is credited");
        };
        *to = ALICE;
        m.transfers = vec![moved(Address::ZERO, ALICE, 50)];
        assert_eq!(broken(&m), ["TEMPO-ZONE-DEPOSIT-SETTLEMENT"]);
        bounce_unread(&mut m);
        assert_eq!(broken(&m), Vec::<String>::new());
    }

    #[test]
    fn an_encrypted_deposit_that_does_not_open_credited_breaks_settlement() {
        let mut m = advanced();
        let deposit = &mut m.settlement.as_mut().unwrap().entries[0];
        deposit.to = None;
        deposit.unresolved = true;
        assert_eq!(broken(&m), ["TEMPO-ZONE-DEPOSIT-SETTLEMENT"]);
        deposit_refunded(&mut m);
        assert_eq!(broken(&m), Vec::<String>::new());
    }

    /// Refunds [`advanced`]'s encrypted deposit instead of crediting it.
    fn deposit_refunded(m: &mut Executed) {
        m.settlement.as_mut().unwrap().entries[0].settled = vec![Settled::Refused {
            to: None,
            refusable: None,
            named: None,
        }];
        m.transfers.clear();
        let mut refund = withdrawal(5, 50, 0);
        refund.requested.to = ALICE;
        m.withdrawals.push(refund);
    }

    fn bounce_unread(m: &mut Executed) {
        for entry in &mut m.settlement.as_mut().unwrap().entries {
            entry.to = None;
        }
    }

    #[test]
    fn a_checkpoint_moves_only_the_anchor_by_its_headers() {
        let judge = |anchor, deposits: u64, tokens: u64| {
            let mut m = executed();
            m.checkpoint = Some(Checkpoint {
                headers: 3,
                anchor,
                deposits: ((4, B256::ZERO), (deposits, B256::ZERO)),
                tokens: ((1, B256::ZERO), (tokens, B256::ZERO)),
            });
            broken(&m)
        };
        assert_eq!(judge((7, 10), 4, 1), Vec::<String>::new());
        assert_eq!(judge((7, 9), 4, 1), ["TEMPO-ZONE-CHECKPOINT-ONLY"]);
        assert_eq!(judge((7, 10), 5, 1), ["TEMPO-ZONE-CHECKPOINT-ONLY"]);
        assert_eq!(judge((7, 10), 4, 2), ["TEMPO-ZONE-CHECKPOINT-ONLY"]);
    }

    #[test]
    fn a_crossed_predeploy_must_match_a_zone_started_at_t15() {
        let judge = |crossed| {
            let mut m = executed();
            m.boundary.push(crate::zone_protocol::BoundaryCode {
                address: Address::repeat_byte(0xca),
                crossed,
                started: B256::repeat_byte(1),
            });
            broken(&m)
        };
        assert_eq!(judge(B256::repeat_byte(1)), Vec::<String>::new());
        assert_eq!(judge(B256::repeat_byte(2)), ["TEMPO-ZONE-T15-BOUNDARY"]);
    }

    #[test]
    fn queue_positions_follow_the_imported_entries() {
        let positions = |processed, settled, count| {
            let mut m = advanced();
            m.settlement.as_mut().unwrap().positions = Some(QueuePositions {
                processed,
                settled,
                count,
            });
            broken(&m)
        };
        assert_eq!(positions((7, 10), 5, 12), Vec::<String>::new());
        assert_eq!(positions((7, 10), 10, 10), Vec::<String>::new());
        assert_eq!(positions((7, 11), 5, 12), ["TEMPO-ZONE-DEPOSIT-QUEUE"]);
        assert_eq!(positions((7, 10), 5, 9), ["TEMPO-ZONE-DEPOSIT-QUEUE"]);
        assert_eq!(positions((7, 10), 11, 12), ["TEMPO-ZONE-DEPOSIT-QUEUE"]);
    }

    #[test]
    fn scoped_reads_return_exactly_to_allowed_callers() {
        let mut m = executed();
        m.reads.as_mut().unwrap()[1].end = CallEnd::Returned;
        assert_eq!(broken(&m), ["TEMPO-ZONE-READ-SCOPE"]);
        m.reads.as_mut().unwrap()[1].delegated = Some(true);
        assert_eq!(broken(&m), Vec::<String>::new());
        m.reads.as_mut().unwrap()[1].end = CallEnd::Unauthorized;
        assert_eq!(broken(&m), ["TEMPO-ZONE-READ-SCOPE"]);
        m.reads.as_mut().unwrap()[1].delegated = None;
        assert_eq!(broken(&m), Vec::<String>::new());
        m.reads.as_mut().unwrap()[0].end = CallEnd::Unauthorized;
        assert_eq!(broken(&m), ["TEMPO-ZONE-READ-SCOPE"]);
    }

    #[test]
    fn each_admin_sets_only_its_own_half_of_an_edge() {
        let mut m = executed();
        let edge = |from_ok, to_ok| {
            Event::EdgeUpdated(EdgeUpdated {
                fromOrg: 2,
                toOrg: 3,
                token: TOKEN,
                fromOk: from_ok,
                toOk: to_ok,
            })
        };
        m.identity.admins.insert(2, (BOB, BOB));
        m.identity.edges.insert((2, 3, TOKEN), (false, false));
        // Alice administers org 3, the receiving side.
        m.identity.events.push(edge(false, true));
        m.identity.calls.as_mut().unwrap()[1]
            .events
            .push(edge(false, true));
        assert_eq!(broken(&m), Vec::<String>::new());

        let mut sends = m.clone();
        sends.identity.events.push(edge(true, true));
        sends.identity.calls.as_mut().unwrap()[1]
            .events
            .push(edge(true, true));
        assert_eq!(broken(&sends), ["TEMPO-ZONE-IDENTITY-AUTHORITY"]);

        // Bob, the sending admin, opens his half in a later call.
        m.identity.events.push(edge(true, true));
        m.identity.calls.as_mut().unwrap().push(IdentityCall {
            caller: BOB,
            events: vec![edge(true, true)],
        });
        assert_eq!(broken(&m), Vec::<String>::new());
    }
    /// Whether a forged `advanceTempo` that ended `end` with `credited` decrypted credits breaks
    /// the forged-advance check, when its fault is to decryption proofs alone (`refunds`) or not.
    #[test_case(false, CallEnd::Failed, 0 => false)]
    #[test_case(false, CallEnd::Returned, 0 => true)]
    #[test_case(true, CallEnd::Returned, 0 => false)]
    #[test_case(true, CallEnd::Returned, 1 => true)]
    #[test_case(true, CallEnd::Failed, 1 => false)]
    fn a_forged_advance_reverts_or_credits_no_decryption(
        refunds: bool,
        end: CallEnd,
        credited: usize,
    ) -> bool {
        let m = Executed {
            forged: vec![Forged {
                fault: "a test fault",
                refunds,
                end,
                credited,
            }],
            ..advanced()
        };
        broke(&m, "TEMPO-ZONE-FORGED-ADVANCE")
    }

    /// A `MasterRegistered` for master `id` of `recipient` with `creator`, under request `request`.
    fn registered(id: u32, recipient: Address, creator: Address, request: u8) -> Registered {
        Registered {
            event: MasterRegistered {
                recipient,
                masterId: FixedBytes::from(id.to_be_bytes()),
                creator,
                requestHash: B256::repeat_byte(request),
            },
            stored: Some((recipient, creator)),
            record: Some((0, u64::from(id) + 1)),
        }
    }

    /// A step registering master 5 to Alice with no creator and master 6 to Bob created by Alice.
    fn registering() -> Executed {
        Executed {
            registry: Some(MasterRegistry {
                next: (5, 7),
                registered: vec![
                    registered(5, ALICE, Address::ZERO, 1),
                    registered(6, BOB, ALICE, 2),
                ],
                unexplained: Vec::new(),
            }),
            ..executed()
        }
    }

    #[test]
    fn master_registrations_follow_the_registry_rules() {
        const ID: &str = "TEMPO-ZONE-MASTER-REGISTRY";
        assert_eq!(broken(&registering()), Vec::<String>::new());
        fn registry(m: &mut Executed) -> &mut MasterRegistry {
            m.registry.as_mut().unwrap()
        }

        // A write no registration accounts for, such as rebinding an earlier master.
        let mut m = registering();
        registry(&mut m).unexplained.push(U256::from(9));
        assert!(broke(&m, ID));

        // An ID out of order.
        let mut m = registering();
        registry(&mut m).registered.swap(0, 1);
        assert!(broke(&m, ID));

        // The next ID not moved by the registrations.
        let mut m = registering();
        registry(&mut m).next.1 = 8;
        assert!(broke(&m, ID));

        // A recipient bound as its own creator.
        let mut m = registering();
        registry(&mut m).registered[1] = registered(6, BOB, BOB, 2);
        assert!(broke(&m, ID));

        // A binding stored other than announced.
        let mut m = registering();
        registry(&mut m).registered[1].stored = Some((ALICE, ALICE));
        assert!(broke(&m, ID));

        // A request already recorded registered again.
        let mut m = registering();
        registry(&mut m).registered[1].record = Some((4, 7));
        assert!(broke(&m, ID));

        // One request registered twice in a step.
        let mut m = registering();
        registry(&mut m).registered[1].event.requestHash = B256::repeat_byte(1);
        assert!(broke(&m, ID));

        // Unread bindings and records are not judged.
        let mut m = registering();
        registry(&mut m).registered[1].stored = None;
        registry(&mut m).registered[1].record = None;
        assert_eq!(broken(&m), Vec::<String>::new());
    }

    /// Whether `advanced`, which imports a virtual deposit, breaks the fork-order check when its
    /// header is at `tempo` and its zone block at `zone`.
    #[test_case(TempoHardfork::T15, TempoHardfork::T15 => false)]
    #[test_case(TempoHardfork::T15, TempoHardfork::T14 => true)]
    #[test_case(TempoHardfork::T14, TempoHardfork::T15 => true)]
    #[test_case(TempoHardfork::T14, TempoHardfork::T14 => true)]
    fn virtual_deposits_and_the_zone_fork_follow_tempo_t15(
        tempo: TempoHardfork,
        zone: TempoHardfork,
    ) -> bool {
        let mut m = advanced();
        m.settlement.as_mut().unwrap().forks = Some(Forks { tempo, zone });
        broke(&m, "TEMPO-ZONE-T15-FORK-ORDER")
    }

    #[test]
    fn an_import_before_tempo_t15_without_virtual_deposits_keeps_fork_order() {
        let mut m = advanced();
        let settlement = m.settlement.as_mut().unwrap();
        settlement
            .entries
            .retain(|entry| entry.kind != EntryKind::Virtual { rejected: false });
        settlement.forks = Some(Forks {
            tempo: TempoHardfork::T14,
            zone: TempoHardfork::T14,
        });
        assert!(!broke(&m, "TEMPO-ZONE-T15-FORK-ORDER"));
    }
}

#[cfg(test)]
mod liveness_tests {
    use alloy_primitives::Address;
    use invariants_core::Report;
    use tempo_contracts::zones::IZoneIdentity;

    use super::*;
    use crate::zone_protocol::{RefusedTransfer, Route};

    const REGISTRAR: Address = Address::repeat_byte(0xbb);
    const ADMIN: Address = Address::repeat_byte(0xa1);
    const OTHER: Address = Address::repeat_byte(0xa2);
    const ALICE: Address = Address::repeat_byte(0x11);

    fn refused(caller: Address, call: IdentityCalls) -> RefusedIdentityCall {
        RefusedIdentityCall {
            caller,
            call,
            registrar: REGISTRAR,
            org_count: 2,
            admins: [
                (0, Address::ZERO),
                (1, ADMIN),
                (2, OTHER),
                (3, Address::ZERO),
            ]
            .into(),
            members: [(ALICE, 0), (ADMIN, 1), (Address::ZERO, 0)].into(),
            reserved: vec![Address::ZERO],
        }
    }

    fn breaks(m: &Executed) -> Vec<String> {
        let mut report = Report::default();
        report.run(CHECKS, m, Some(&TempoHardfork::T15));
        report
            .violations
            .into_iter()
            .map(|v| v.id.into_owned())
            .filter(|id| id.ends_with("-LIVE"))
            .collect()
    }

    #[test]
    fn the_permission_model_decides_refused_registry_calls() {
        use IZoneIdentity::*;
        let edge = |from, to| {
            IdentityCalls::setEdge(setEdgeCall {
                fromOrg: from,
                toOrg: to,
                tokens: vec![],
                allowed: true,
            })
        };
        let add = |org, account| {
            IdentityCalls::addMembers(addMembersCall {
                orgId: org,
                accounts: vec![account],
            })
        };
        for (caller, call, want) in [
            (
                REGISTRAR,
                IdentityCalls::createOrg(createOrgCall { admin: ADMIN }),
                true,
            ),
            (
                ADMIN,
                IdentityCalls::createOrg(createOrgCall { admin: ADMIN }),
                false,
            ),
            (
                REGISTRAR,
                IdentityCalls::createOrg(createOrgCall {
                    admin: Address::ZERO,
                }),
                false,
            ),
            (
                REGISTRAR,
                IdentityCalls::setOrgAdmin(setOrgAdminCall {
                    orgId: 2,
                    admin: ADMIN,
                }),
                true,
            ),
            (
                REGISTRAR,
                IdentityCalls::setOrgAdmin(setOrgAdminCall {
                    orgId: 3,
                    admin: ADMIN,
                }),
                false,
            ),
            (
                REGISTRAR,
                IdentityCalls::setOrgAdmin(setOrgAdminCall {
                    orgId: 0,
                    admin: ADMIN,
                }),
                false,
            ),
            (ADMIN, add(1, ALICE), true),
            (ADMIN, add(1, ADMIN), false),
            (ADMIN, add(1, Address::ZERO), false),
            (OTHER, add(1, ALICE), false),
            (
                ADMIN,
                IdentityCalls::removeMember(removeMemberCall { account: ADMIN }),
                true,
            ),
            (
                ADMIN,
                IdentityCalls::removeMember(removeMemberCall { account: ALICE }),
                false,
            ),
            (ADMIN, edge(1, 2), true),
            (OTHER, edge(1, 2), true),
            (ADMIN, edge(1, 0), false),
            (ADMIN, edge(1, 3), false),
            (ALICE, edge(1, 2), false),
            (
                ADMIN,
                IdentityCalls::setReader(setReaderCall {
                    orgId: 1,
                    readers: vec![ALICE],
                    allowed: true,
                }),
                true,
            ),
            (
                ADMIN,
                IdentityCalls::setReader(setReaderCall {
                    orgId: 1,
                    readers: vec![Address::ZERO],
                    allowed: true,
                }),
                false,
            ),
        ] {
            let r = refused(caller, call);
            assert_eq!(admitted(&r), Some(want), "{r}");
        }
    }

    #[test]
    fn a_refused_call_or_transfer_the_rules_admit_breaks() {
        let mut m = super::tests::executed();
        m.user = true;
        m.identity.refused.push(refused(
            REGISTRAR,
            IdentityCalls::createOrg(IZoneIdentity::createOrgCall { admin: ADMIN }),
        ));
        let route = |from_ok, to_ok| Route {
            from_org: 1,
            to_org: 2,
            from_ok,
            to_ok,
        };
        m.identity.refused_transfers.push(RefusedTransfer {
            token: Address::repeat_byte(0x20),
            from: ALICE,
            to: ADMIN,
            route: route(true, true),
        });
        assert_eq!(
            breaks(&m),
            vec!["TEMPO-ZONE-IDENTITY-LIVE", "TEMPO-ZONE-TRANSFER-LIVE"]
        );
        m.identity.refused[0].caller = ADMIN;
        m.identity.refused_transfers[0].route = route(true, false);
        assert!(breaks(&m).is_empty());
    }
}
