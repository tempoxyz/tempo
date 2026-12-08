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

use super::{CallEnd, EntryKind, Executed, Identity, Movement, QueuePositions, Settled};
use crate::{Check, TempoHardfork, Verdict};

/// A zone step against the protocol rules its transfers, supply changes, registry changes and
/// withdrawal requests follow.
pub const CHECKS: &[Check<Executed>] = &[
    // A TIP-20 `Transfer` between zone accounts in a user transaction, being neither a mint, a
    // burn, a payout from the inbox or outbox, nor the outbox's pull of a withdrawal's amount and
    // fee that it burns next, happens only while the portal enforces ZoneIdentity at the anchor
    // (never before T15) and never credits a deposit address. A nonzero one also needs both
    // accounts in orgs other than 0 whose edge for the token has both halves set; a route that is
    // unread, or that the step's own registry changes make stale, leaves that part unjudged.
    // <https://github.com/tempoxyz/tempo/blob/6239eb73649ff3388fe0e1b920c9e693a207190b/tips/tip-1160.md#L254-L255>
    // <https://github.com/tempoxyz/tempo/blob/6239eb73649ff3388fe0e1b920c9e693a207190b/tips/tip-1160.md#L128-L142>
    // <https://github.com/tempoxyz/tempo/blob/7b0522ee19692f6b14a1d32274d97fc7e446bbf0/tips/tip-1180.md#L91>
    check! {
        id: "TEMPO-ZONE-TRANSFER-ADMISSION",
        doc: "In a user transaction, a TIP-20 transfer between zone accounts, other than an inbox or outbox payout and the outbox's pull of a withdrawal it burns, happens only while the portal enforces ZoneIdentity at the anchor and never to a deposit address, and a nonzero one only between accounts in orgs other than 0 whose edge for the token has both halves set.",
        tip: "TIP-1160",
        covers: ["TIP-1160-3", "TIP-1180-1"],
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
    // The outbox is the zone's sole burn authority: every nonzero burn, in any step, is from the
    // outbox. In a user transaction the only mints are the refunds the inbox, the sole mint
    // authority, pays out, so each nonzero mint of an amount of a token to an account needs its own
    // `RefundClaimed` from the inbox for that recipient, token and amount. Mints in system
    // transactions are not judged here.
    // <https://github.com/tempoxyz/tempo/blob/6239eb73649ff3388fe0e1b920c9e693a207190b/zones/specs/spec.md#L339-L351>
    check! {
        id: "TEMPO-ZONE-MINT-BURN-AUTHORITY",
        doc: "Every nonzero burn is from the outbox, and a user transaction mints an amount of a token to an account no more times than the inbox emits RefundClaimed for that recipient, token and amount.",
        tip: "Zones spec",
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
    // Judged per event of each ZoneIdentity call that returned, against the registry as the calls
    // before it in the step left it: `OrgCreated` and `OrgAdminUpdated` only from the registrar,
    // which abdication zeroes; `EdgeUpdated` only from an admin of its sending or receiving org,
    // changing only the halves of the orgs it administers (an edge whose halves were unread is
    // judged only by its caller); every other event only from the admin of the org it names. An
    // unread registrar or admin, or an event naming org 0, leaves the call unjudged.
    // <https://github.com/tempoxyz/tempo/blob/7b0522ee19692f6b14a1d32274d97fc7e446bbf0/tips/tip-1180.md#L296-L297>
    // <https://github.com/tempoxyz/tempo/blob/7b0522ee19692f6b14a1d32274d97fc7e446bbf0/tips/tip-1180.md#L75-L83>
    check! {
        id: "TEMPO-ZONE-IDENTITY-AUTHORITY",
        doc: "In each ZoneIdentity call that returns, only the registrar, none after abdication, creates orgs or sets an org's admin, only an admin of an org on an edge updates it and only the halves of orgs it administers, and only an org's admin changes its members, L1 rules or readers.",
        tip: "TIP-1180",
        covers: ["TIP-1180-3", "TIP-1180-4"],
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
    // A step that changes ZoneIdentity storage emits at least one registry event. Its `OrgCreated`
    // events number the new orgs consecutively, from the org count before the step to the count
    // after it; every event names only orgs from 1 to that count and only nonzero admins; and every
    // org the events name ends the step with a nonzero admin. Membership events name only nonzero,
    // non-virtual accounts, add an account only when it is in no other org, remove it only from the
    // org it is in, and leave its stored org where the last of them put it. Without the org counts
    // only the first rule is judged; unread admins and memberships leave those parts unjudged.
    // <https://github.com/tempoxyz/tempo/blob/7b0522ee19692f6b14a1d32274d97fc7e446bbf0/tips/tip-1180.md#L295-L296>
    // <https://github.com/tempoxyz/tempo/blob/7b0522ee19692f6b14a1d32274d97fc7e446bbf0/tips/tip-1180.md#L75-L78>
    check! {
        id: "TEMPO-ZONE-IDENTITY-WELLFORMED",
        doc: "A step that changes ZoneIdentity storage emits a registry event, OrgCreated numbers new orgs consecutively up to the org count, events name only existing orgs other than 0 and only nonzero admins, every org they name keeps a nonzero admin, and membership events name only nonzero non-virtual accounts, add one only when it is in no other org, remove it only from its own org and leave it where the last of them put it.",
        tip: "TIP-1180",
        covers: ["TIP-1180-2", "TIP-1180-3"],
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
    // Each withdrawal a user transaction queues has a nonzero amount and a nonzero stored fallback
    // recipient; the step's requests take consecutive indexes from the outbox's next withdrawal
    // index, which ends just past them; and for each token the outbox burns exactly the requests'
    // amounts plus fees. The outbox enforces these at every fork. An unread fallback recipient or
    // index leaves that part unjudged.
    // <https://github.com/tempoxyz/tempo/blob/6239eb73649ff3388fe0e1b920c9e693a207190b/zones/specs/spec.md#L736>
    // <https://github.com/tempoxyz/tempo/blob/6239eb73649ff3388fe0e1b920c9e693a207190b/zones/specs/spec.md#L744>
    check! {
        id: "TEMPO-ZONE-WITHDRAWAL-REQUEST",
        doc: "In a user transaction, every queued withdrawal has a nonzero amount and fallback recipient, the requests take consecutive indexes from the outbox's next withdrawal index, which moves past them, and for each token the outbox burns exactly their amounts plus fees.",
        tip: "Zones spec",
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
    // <https://github.com/tempoxyz/tempo/blob/6239eb73649ff3388fe0e1b920c9e693a207190b/tips/tip-1094.md#L398>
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
    // With a nonzero `maxWithdrawalsPerBlock` that the step leaves unchanged, the outbox counts a
    // user transaction's withdrawal requests against the zone block it runs in: the count rises by
    // exactly the requests, restarting from 0 when it was for an earlier block, and ends at most at
    // the cap. A step that changes the cap is not judged. The outbox enforces the cap at every
    // fork.
    // <https://github.com/tempoxyz/tempo/blob/6239eb73649ff3388fe0e1b920c9e693a207190b/zones/specs/spec.md#L742>
    // <https://github.com/tempoxyz/tempo/blob/6239eb73649ff3388fe0e1b920c9e693a207190b/zones/specs/spec.md#L239>
    check! {
        id: "TEMPO-ZONE-WITHDRAWAL-RATE",
        doc: "With a nonzero per-block withdrawal cap the step leaves unchanged, a user transaction's withdrawal requests raise their block's count by exactly their number, from 0 in a new block, and leave it at most at the cap.",
        tip: "Zones spec",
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
    // Each deposit-queue entry an `advanceTempo` imports settles with exactly one inbox event, a
    // virtual deposit with at most one, since TIP-1094 refunds one silently when it fails before
    // its recipient resolves. The event fits the entry: a credit pays the entry's token and amount,
    // a bounce-back's to its stored fallback recipient, and is never for a virtual deposit the
    // sequencer rejected; an encrypted deposit's refund is `DepositFailed`; a virtual deposit's
    // refund is `VirtualDepositFailed` naming its resolved recipient, never for one the sequencer
    // rejected, and never when the step finds that neither ZoneIdentity nor the token refuses that
    // recipient; and only a bounce-back is parked, for its fallback recipient.
    // <https://github.com/tempoxyz/tempo/blob/6239eb73649ff3388fe0e1b920c9e693a207190b/tips/tip-1094.md#L639-L640>
    // <https://github.com/tempoxyz/tempo/blob/6239eb73649ff3388fe0e1b920c9e693a207190b/tips/tip-1094.md#L354>
    // <https://github.com/tempoxyz/tempo/blob/6239eb73649ff3388fe0e1b920c9e693a207190b/tips/tip-1171.md#L441>
    // <https://github.com/tempoxyz/tempo/blob/6239eb73649ff3388fe0e1b920c9e693a207190b/zones/specs/spec.md#L831-L833>
    check! {
        id: "TEMPO-ZONE-DEPOSIT-SETTLEMENT",
        doc: "Each deposit-queue entry an advanceTempo imports settles with exactly one inbox event, a virtual deposit with at most one: a credit of the entry's token and amount, a bounce-back's to its stored fallback recipient, never of a virtual deposit the sequencer rejected; DepositFailed for an encrypted deposit; VirtualDepositFailed for a virtual deposit the sequencer did not reject, naming a recipient ZoneIdentity or the token refuses; or parking, only of a bounce-back, for its fallback recipient.",
        tip: "TIP-1094",
        covers: ["TIP-1094-3", "TIP-1094-4", "TIP-1171-1"],
        over: |m: &Executed| m.settlement.iter().flat_map(|s| &s.entries),
        judge: |_, entry| {
            let settled = entry.settled.as_slice();
            let fits = settled.iter().all(|s| match (entry.kind, s) {
                (_, Settled::Credited { token, to, amount }) => {
                    !matches!(entry.kind, EntryKind::Virtual { rejected: true })
                        && (*token, *amount) == (entry.token, entry.amount)
                        && entry.to.is_none_or(|expected| expected == *to)
                }
                (EntryKind::Deposit, Settled::Refused { to, .. }) => to.is_none(),
                (EntryKind::Virtual { rejected }, Settled::Refused { to, .. }) => {
                    !rejected && to.is_some()
                }
                (EntryKind::BounceBack, Settled::Parked { to }) => {
                    entry.to.is_none_or(|expected| expected == *to)
                }
                _ => false,
            });
            let once = match entry.kind {
                EntryKind::Deposit | EntryKind::BounceBack => settled.len() == 1,
                EntryKind::Virtual { .. } => settled.len() <= 1,
            };
            if !fits || !once {
                return Some(Verdict::Broken(format!(
                    "settled {entry} of {} {} as {settled:?}",
                    entry.amount, entry.token
                )));
            }
            if let [Settled::Refused { to: Some(to), refusable: Some(false) }] = settled {
                return Some(Verdict::Broken(format!(
                    "refunded {entry} of {} {}, though neither ZoneIdentity nor the token refuses \
                     its recipient {to}",
                    entry.amount, entry.token
                )));
            }
            Some(Verdict::Holds)
        },
    },
    // An `advanceTempo` emits settlement events only for entries it imported, its nonzero mints are
    // exactly the nonzero credits those events make, and the withdrawals it queues are exactly one
    // Tempo refund, free of fees, of each imported entry it did not credit other than a
    // bounce-back, paying the entry's token and amount to its refund recipient.
    // <https://github.com/tempoxyz/tempo/blob/6239eb73649ff3388fe0e1b920c9e693a207190b/tips/tip-1094.md#L640-L641>
    check! {
        id: "TEMPO-ZONE-DEPOSIT-ACCOUNTING",
        doc: "An advanceTempo's settlement events name only entries it imported, its nonzero mints are exactly its nonzero credits, and the only withdrawals it queues are one fee-free Tempo refund of each uncredited entry other than a bounce-back, paying the entry's token and amount to its refund recipient.",
        tip: "TIP-1094",
        covers: ["TIP-1094-4", "TIP-1094-5"],
        over: |m: &Executed| m.settlement.iter(),
        judge: |m, settlement| {
            if let Some(event) = settlement.unmatched.first() {
                return Some(Verdict::Broken(format!("emitted {event}, naming no imported entry")));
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
                    Settled::Credited { token, to, amount } if amount != 0 => {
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
    // While the portal enforces ZoneIdentity, a user's withdrawal request goes only to a Tempo
    // recipient ZoneIdentity lets its sender withdraw the token to, names a fallback recipient
    // other than the sender only if ZoneIdentity lets the sender pay it the token in the zone, and
    // commits the sender's org exactly when it asks to reveal it with a callback; every other
    // request, including each one while enforcement is off, commits org 0. An unread enforcement
    // flag leaves the request unjudged; with the sender's ZoneIdentity state unread, only that a
    // nonzero committed org was revealed with a callback is judged.
    // <https://github.com/tempoxyz/tempo/blob/7b0522ee19692f6b14a1d32274d97fc7e446bbf0/tips/tip-1180.md#L93>
    // <https://github.com/tempoxyz/tempo/blob/7b0522ee19692f6b14a1d32274d97fc7e446bbf0/tips/tip-1180.md#L104>
    // <https://github.com/tempoxyz/tempo/blob/7b0522ee19692f6b14a1d32274d97fc7e446bbf0/tips/tip-1180.md#L300>
    // <https://github.com/tempoxyz/tempo/blob/6239eb73649ff3388fe0e1b920c9e693a207190b/zones/specs/spec.md#L738>
    check! {
        id: "TEMPO-ZONE-WITHDRAWAL-IDENTITY",
        doc: "While ZoneIdentity is enforced, a user's withdrawal request goes only to a Tempo recipient its sender may withdraw the token to, names a fallback recipient other than the sender only if the sender may pay it the token in the zone, and commits the sender's org exactly when it asks to reveal it with a callback; every other request commits org 0.",
        tip: "TIP-1180",
        covers: ["TIP-1180-1", "TIP-1180-7"],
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
    // <https://github.com/tempoxyz/tempo/blob/6239eb73649ff3388fe0e1b920c9e693a207190b/tips/tip-1160.md#L257-L258>
    // <https://github.com/tempoxyz/tempo/blob/6239eb73649ff3388fe0e1b920c9e693a207190b/tips/tip-1094.md#L638>
    check! {
        id: "TEMPO-ZONE-RESERVED-NO-CREDIT",
        doc: "No zone transfer or mint credits ReceivePolicyGuard, a virtual address or a deposit address.",
        tip: "TIP-1160",
        covers: ["TIP-1160-5", "TIP-1160-6", "TIP-1094-2"],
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
    // <https://github.com/tempoxyz/tempo/blob/6239eb73649ff3388fe0e1b920c9e693a207190b/tips/tip-1160.md#L155-L160>
    // <https://github.com/tempoxyz/tempo/blob/6239eb73649ff3388fe0e1b920c9e693a207190b/tips/tip-1160.md#L256>
    check! {
        id: "TEMPO-ZONE-T15-PREDEPLOYS",
        doc: "From T15 no zone step ends with code at the Permit2 or Multicall3 predeploys.",
        tip: "TIP-1160",
        covers: ["TIP-1160-4"],
        since: TempoHardfork::T15,
        over: |m: &Executed| m.removed.keys(),
        judge: |m, address| ensure!(!m.removed[*address], "left code at {address}"),
    },
    // Before T15 a zone admits no transfer-family call on its tokens: each reverts with
    // `Unauthorized`.
    // <https://github.com/tempoxyz/tempo/blob/6239eb73649ff3388fe0e1b920c9e693a207190b/tips/tip-1160.md#L251>
    check! {
        id: "TEMPO-ZONE-TRANSFER-LOCKED",
        doc: "Before T15 every transfer-family call on a zone token reverts with Unauthorized.",
        tip: "TIP-1160",
        covers: ["TIP-1160-1"],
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
    // <https://github.com/tempoxyz/tempo/blob/6239eb73649ff3388fe0e1b920c9e693a207190b/tips/tip-1160.md#L252-L253>
    check! {
        id: "TEMPO-ZONE-TRANSFER-CALLS",
        doc: "From T15 no transfer-family call on a zone token returns unless ZoneIdentity is enforced at the anchor.",
        tip: "TIP-1160",
        covers: ["TIP-1160-2"],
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
    // <https://github.com/tempoxyz/tempo/blob/6239eb73649ff3388fe0e1b920c9e693a207190b/tips/tip-1160.md#L259>
    check! {
        id: "TEMPO-ZONE-PAUSE-MIRROR",
        doc: "From T15 a zone token answers paused() with Tempo's flag for the token at the anchor.",
        tip: "TIP-1160",
        covers: ["TIP-1160-7"],
        since: TempoHardfork::T15,
        over: |m: &Executed| m.paused.iter(),
        judge: |_, read| {
            let tempo = read.tempo?;
            ensure!(read.zone == tempo, "{read} answered {}, Tempo's flag is {tempo}", read.zone)
        },
    },
    // A zone never persists a write to state it mirrors from Tempo: a TIP-20 `paused` slot or the
    // TIP-403 registry.
    // <https://github.com/tempoxyz/tempo/blob/6239eb73649ff3388fe0e1b920c9e693a207190b/tips/tip-1160.md#L259-L261>
    check! {
        id: "TEMPO-ZONE-MIRRORED-NO-WRITE",
        doc: "A zone step never writes a TIP-20 paused slot or the TIP-403 registry, which the zone mirrors from Tempo.",
        tip: "TIP-1160",
        covers: ["TIP-1160-7"],
        over: |m: &Executed| m.mirrored_writes.iter(),
        judge: |_, write| Some(Verdict::Broken(format!(
            "wrote {write}, which the zone mirrors from Tempo"
        ))),
    },
    // An initialized deposit-address key never changes. Keys are initialized in version order,
    // starting at version 1, at most one per step, and a step emits `VirtualAddressKeyInitialized`
    // exactly for the version it initializes. An event naming a version the step did not read
    // leaves that match unjudged.
    // <https://github.com/tempoxyz/tempo/blob/6239eb73649ff3388fe0e1b920c9e693a207190b/tips/tip-1094.md#L637>
    // <https://github.com/tempoxyz/tempo/blob/6239eb73649ff3388fe0e1b920c9e693a207190b/tips/tip-1094.md#L165-L171>
    check! {
        id: "TEMPO-ZONE-DEPOSIT-KEYS",
        doc: "An initialized deposit-address key never changes, keys are initialized in version order from version 1, at most one per step, and a step emits VirtualAddressKeyInitialized exactly for the version it initializes.",
        tip: "TIP-1094",
        covers: ["TIP-1094-1"],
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
    // From T15 an `advanceTempo` moves the inbox's processed deposit number by exactly the entries
    // it imports, and leaves it between the portal's settled deposit number and its deposit count
    // at the anchor.
    // <https://github.com/tempoxyz/tempo/blob/6239eb73649ff3388fe0e1b920c9e693a207190b/tips/tip-1171.md#L441>
    // <https://github.com/tempoxyz/tempo/blob/6239eb73649ff3388fe0e1b920c9e693a207190b/tips/tip-1171.md#L445>
    check! {
        id: "TEMPO-ZONE-DEPOSIT-QUEUE",
        doc: "From T15 an advanceTempo moves the processed deposit number by exactly the entries it imports, and leaves it between the portal's settled number and its deposit count at the anchor.",
        tip: "TIP-1171",
        covers: ["TIP-1171-1", "TIP-1171-5"],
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
    // A getter that reads accounts the zone keeps private, called in a user transaction, returns to
    // a caller that is one of those accounts or, from T15, one ZoneIdentity lets read one of them,
    // and refuses every other caller with `Unauthorized`. A call that fails for another reason is
    // not judged, nor is one from another caller whose ZoneIdentity access is unread.
    // <https://github.com/tempoxyz/tempo/blob/7b0522ee19692f6b14a1d32274d97fc7e446bbf0/tips/tip-1180.md#L298>
    // <https://github.com/tempoxyz/tempo/blob/6239eb73649ff3388fe0e1b920c9e693a207190b/zones/specs/spec.md#L142>
    check! {
        id: "TEMPO-ZONE-READ-SCOPE",
        doc: "An account-scoped getter a user transaction calls, unless it fails for another reason, returns to a caller that is one of the accounts it reads or, from T15, that ZoneIdentity lets read one of them, and refuses every other caller with Unauthorized.",
        tip: "TIP-1180",
        covers: ["TIP-1180-5"],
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
];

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
        AddressKeys, IdentityCall, MirroredWrite, PausedRead, QueueEntry, Route, ScopedRead,
        Settlement, TransferCall, Withdrawal, WithdrawalCap, WithdrawalIdentity,
    };
    use tempo_contracts::zones::IZoneOutbox::WithdrawalRequested;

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
    fn executed() -> Executed {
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
        }
    }

    fn entry(kind: EntryKind, byte: u8, amount: u128, settled: Settled) -> QueueEntry {
        QueueEntry {
            kind,
            hash: B256::repeat_byte(byte),
            token: TOKEN,
            amount,
            refund_to: (kind != EntryKind::BounceBack).then_some(ALICE),
            to: (kind == EntryKind::BounceBack).then_some(BOB),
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
                        },
                    ),
                    entry(
                        EntryKind::Virtual { rejected: false },
                        2,
                        30,
                        Settled::Refused {
                            to: Some(BOB),
                            refusable: Some(true),
                        },
                    ),
                    entry(EntryKind::BounceBack, 3, 20, Settled::Parked { to: BOB }),
                ],
                unmatched: vec![],
                positions: Some(QueuePositions {
                    processed: (7, 10),
                    settled: 5,
                    count: 12,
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
        }];
        m.transfers.push(moved(Address::ZERO, BOB, 30));
        m.withdrawals.clear();
        assert_eq!(broken(&m), ["TEMPO-ZONE-DEPOSIT-SETTLEMENT"]);
    }

    #[test]
    fn an_unrefusable_refund_breaks_settlement() {
        let mut m = advanced();
        m.settlement.as_mut().unwrap().entries[1].settled = vec![Settled::Refused {
            to: Some(BOB),
            refusable: Some(false),
        }];
        assert_eq!(broken(&m), ["TEMPO-ZONE-DEPOSIT-SETTLEMENT"]);
    }

    #[test]
    fn a_deposit_settled_twice_or_parked_breaks_settlement() {
        let mut m = advanced();
        let entries = &mut m.settlement.as_mut().unwrap().entries;
        entries[0].settled.push(Settled::Refused {
            to: None,
            refusable: None,
        });
        assert_eq!(broken(&m), ["TEMPO-ZONE-DEPOSIT-SETTLEMENT"]);
        let mut m = advanced();
        m.settlement.as_mut().unwrap().entries[0].settled = vec![Settled::Parked { to: BOB }];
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

    fn bounce_unread(m: &mut Executed) {
        for entry in &mut m.settlement.as_mut().unwrap().entries {
            entry.to = None;
        }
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
}
