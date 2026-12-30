//! Zone org registry (TIP-1180): orgs, their members, per-token edges between orgs, and each org's
//! Tempo deposit and withdrawal rules. Org 0 holds every address in no org and has no admin; it
//! can't send, receive or be deposited to within the zone, only withdraw to Tempo.

mod dispatch;

mod reads;
#[cfg(feature = "std")]
pub use reads::audit_reads;
pub use reads::{DelegatedRead, ReadScope};

use alloy_primitives::Address;
use tempo_contracts::zones::{IZoneIdentity, ZoneIdentityError};
use tempo_precompiles::{
    error::TempoPrecompileError,
    storage::{Handler, Mapping},
};
use tempo_precompiles_macros::{Storable, contract};
use tempo_primitives::TempoAddressExt as _;
use zone_primitives::constants::ZONE_IDENTITY_ADDRESS;

use crate::{
    error::ZoneResult,
    storage::{L1State, L1StorageReader},
};

/// Field order is the storage layout; append new fields only.
#[contract(addr = ZONE_IDENTITY_ADDRESS)]
pub struct ZoneIdentity {
    /// Highest org ID created. Org IDs start at 1.
    pub org_count: u64,
    /// Each org's configuration, keyed by org ID.
    pub orgs: Mapping<u64, Org>,
    /// The org each Zone address belongs to; 0 for an address in no org.
    pub members: Mapping<Address, u64>,
}

impl ZoneIdentity {
    /// The portal's `identityEnforced` flag; false before T15.
    pub fn enforced<P: L1StorageReader>(l1: &L1State<P>) -> tempo_precompiles::Result<bool> {
        if !tempo_precompiles::storage::StorageCtx.spec().is_t15() {
            return Ok(false);
        }
        l1.read_portal(|portal| &portal.identity_enforced)
    }

    /// Whether the org rules let `token` move from `from` to `to`. Callers check enforcement.
    pub fn allows(
        &self,
        token: Address,
        from: Address,
        to: Address,
        kind: TransferKind,
    ) -> tempo_precompiles::Result<bool> {
        // TODO: Resolve virtual addresses through `AddressRegistry` precompile once it activates.
        // Same cold reads for every outcome, so gas reveals nothing.
        self.storage.with_cold_pricing(|| match kind {
            TransferKind::InZone => {
                let sender = self.effective_org(from)?;
                let recipient = self.effective_org(to)?;
                let edge = self.orgs[sender].edges[recipient][token].read()?;
                Ok(edge.allows_between(sender, recipient))
            }
            TransferKind::Deposit => {
                let recipient = self.effective_org(to)?;
                let (policy, target) = self.l1_rules(recipient, token, from)?;
                Ok(recipient != 0 && (policy.open_deposit || target.deposit_from))
            }
            TransferKind::Withdrawal => {
                let sender = self.effective_org(from)?;
                let (policy, target) = self.l1_rules(sender, token, to)?;
                Ok(sender == 0 || policy.open_withdrawal || target.withdraw_to)
            }
        })
    }

    /// The org `account` is in, priced as cold.
    pub fn member_org(&self, account: Address) -> tempo_precompiles::Result<u64> {
        self.storage
            .with_cold_pricing(|| self.effective_org(account))
    }

    /// The org that applies to `account`: always org 0 for a zone precompile. `add_members` refuses
    /// precompiles, but only from the fork that adds them.
    fn effective_org(&self, account: Address) -> tempo_precompiles::Result<u64> {
        let org = self.members[account].read()?;
        let precompile = crate::is_zone_precompile(account, self.storage.spec());
        Ok(if precompile { 0 } else { org })
    }

    /// Reverts with `OrgPolicyForbids` unless `token` may move from `from` to `to`.
    pub fn ensure_transfer(
        &self,
        token: Address,
        from: Address,
        to: Address,
        kind: TransferKind,
    ) -> ZoneResult<()> {
        if !self.allows(token, from, to, kind)? {
            return Err(ZoneIdentityError::org_policy_forbids(token, from, to).into());
        }
        Ok(())
    }

    /// Creates an org administered by `admin` and returns its ID.
    pub fn create_org(
        &mut self,
        caller: Address,
        registrar: Address,
        admin: Address,
    ) -> ZoneResult<u64> {
        ensure_caller(caller, registrar)?;
        if admin.is_zero() {
            return Err(ZoneIdentityError::invalid_address().into());
        }
        let org = self
            .org_count
            .read()?
            .checked_add(1)
            .ok_or_else(TempoPrecompileError::under_overflow)?;
        self.org_count.write(org)?;
        self.orgs[org].admin.write(admin)?;
        self.emit_event(IZoneIdentity::OrgCreated { orgId: org, admin })?;
        Ok(org)
    }

    /// Replaces an org's admin. Org 0 has no admin.
    pub fn set_org_admin(
        &mut self,
        caller: Address,
        registrar: Address,
        org: u64,
        admin: Address,
    ) -> ZoneResult<()> {
        ensure_caller(caller, registrar)?;
        self.ensure_org(org)?;
        if org == 0 || admin.is_zero() {
            return Err(ZoneIdentityError::invalid_address().into());
        }
        self.orgs[org].admin.write(admin)?;
        Ok(self.emit_event(IZoneIdentity::OrgAdminUpdated { orgId: org, admin })?)
    }

    /// Adds `accounts` to `org`, all or none.
    pub fn add_members(
        &mut self,
        caller: Address,
        org: u64,
        accounts: &[Address],
    ) -> ZoneResult<()> {
        self.ensure_org_admin(caller, org)?;
        let spec = tempo_precompiles::storage::StorageCtx.spec();
        for &account in accounts {
            if account.is_zero() || account.is_virtual() || crate::is_zone_precompile(account, spec)
            {
                return Err(ZoneIdentityError::invalid_address().into());
            }
            if self.members[account].read()? != 0 {
                return Err(ZoneIdentityError::already_member(account).into());
            }
        }
        for &account in accounts {
            self.members[account].write(org)?;
            self.emit_event(IZoneIdentity::MemberAdded {
                account,
                orgId: org,
            })?;
        }
        Ok(())
    }

    /// Moves `account` back to org 0.
    pub fn remove_member(&mut self, caller: Address, account: Address) -> ZoneResult<()> {
        let org = self.ensure_member_admin(caller, account)?;
        self.members[account].write(0)?;
        Ok(self.emit_event(IZoneIdentity::MemberRemoved {
            account,
            orgId: org,
        })?)
    }

    /// Sets the halves of the edge from `from` to `to` the caller administers, per token. Org 0
    /// has no edges.
    pub fn set_edge(
        &mut self,
        caller: Address,
        from: u64,
        to: u64,
        tokens: &[Address],
        allowed: bool,
    ) -> ZoneResult<()> {
        // Checked first so only an admin of one end learns whether the other exists.
        let sending = self.is_edge_admin(caller, from)?;
        let receiving = self.is_edge_admin(caller, to)?;
        if !sending && !receiving {
            return Err(ZoneIdentityError::unauthorized().into());
        }
        self.ensure_config_reader(caller, &[from, to])?;
        self.ensure_org(from)?;
        self.ensure_org(to)?;
        if from == 0 || to == 0 {
            return Err(ZoneIdentityError::unauthorized().into());
        }
        for &token in tokens {
            let slot = &mut self.orgs[from].edges[to][token];
            let mut edge = slot.read()?;
            if sending {
                edge.from_ok = allowed;
            }
            if receiving {
                edge.to_ok = allowed;
            }
            slot.write(edge)?;
            self.emit_event(IZoneIdentity::EdgeUpdated {
                fromOrg: from,
                toOrg: to,
                token,
                fromOk: edge.from_ok,
                toOk: edge.to_ok,
            })?;
        }
        Ok(())
    }

    /// Sets what `org`'s members may do with Tempo address `target`, per token.
    pub fn set_l1_target(
        &mut self,
        caller: Address,
        org: u64,
        target: Address,
        tokens: &[Address],
        rules: L1Target,
    ) -> ZoneResult<()> {
        self.ensure_org_admin(caller, org)?;
        if target.is_zero() {
            return Err(ZoneIdentityError::invalid_address().into());
        }
        for &token in tokens {
            self.orgs[org].l1[token].targets[target].write(rules)?;
            self.emit_event(IZoneIdentity::L1TargetUpdated {
                orgId: org,
                target,
                token,
                depositFrom: rules.deposit_from,
                withdrawTo: rules.withdraw_to,
            })?;
        }
        Ok(())
    }

    /// Sets `org`'s Tempo policy, per token.
    pub fn set_l1_policy(
        &mut self,
        caller: Address,
        org: u64,
        tokens: &[Address],
        policy: L1Policy,
    ) -> ZoneResult<()> {
        self.ensure_org_admin(caller, org)?;
        for &token in tokens {
            self.orgs[org].l1[token].policy.write(policy)?;
            self.emit_event(IZoneIdentity::L1PolicyUpdated {
                orgId: org,
                token,
                policy: policy.into(),
            })?;
        }
        Ok(())
    }

    /// Admin of `org`, for its admin or readers.
    pub fn org_admin(&self, caller: Address, org: u64) -> ZoneResult<Address> {
        self.ensure_config_reader(caller, &[org])?;
        Ok(self.orgs[org].admin.read()?)
    }

    /// Whether `reader` is `account` or its org's admin or reader, outside org 0, unless audited.
    pub fn can_read(&self, reader: Address, account: Address) -> crate::Result<bool> {
        self.can_read_any(reader, &[account])
    }

    /// Whether `reader` is one of `accounts` or may read one of them, unless audited. It reads
    /// them all, so gas doesn't show which one it may read, and an audit records one read that any
    /// of them allows, since which one does may differ at latest.
    pub fn can_read_any(&self, reader: Address, accounts: &[Address]) -> crate::Result<bool> {
        if accounts.contains(&reader) {
            return Ok(true);
        }
        let mut may_read = false;
        for &account in accounts {
            may_read |= self.read_member(reader, account)?.1;
        }
        Ok(reads::admit(may_read, || DelegatedRead {
            reader,
            scope: ReadScope::Accounts(accounts.to_vec()),
        }))
    }

    /// Whether `read` is allowed, unless audited: how a read recorded at an earlier block is
    /// rechecked at latest.
    pub fn allows_read(&self, read: &DelegatedRead) -> crate::Result<bool> {
        match &read.scope {
            ReadScope::Accounts(accounts) => self.can_read_any(read.reader, accounts),
            ReadScope::Orgs(orgs) => self.can_read_any_org(read.reader, orgs),
        }
    }

    /// `account`'s org, and whether `reader` may read it; gas is the same whatever the answer.
    fn read_member(&self, reader: Address, account: Address) -> crate::Result<(u64, bool)> {
        self.storage.with_cold_pricing(|| {
            let org = self.effective_org(account)?;
            Ok((org, self.can_read_org(reader, org)?))
        })
    }

    /// Whether `reader` may read any of `orgs`, such as an edge's ends, unless audited. It reads
    /// them all, so gas doesn't show which one admits `reader`.
    fn can_read_any_org(&self, reader: Address, orgs: &[u64]) -> tempo_precompiles::Result<bool> {
        let mut may_read = false;
        for &org in orgs {
            may_read |= self.can_read_org(reader, org)?;
        }
        Ok(reads::admit(may_read, || DelegatedRead {
            reader,
            scope: ReadScope::Orgs(orgs.to_vec()),
        }))
    }

    /// Whether `reader` is `org`'s admin or reader, never for org 0, at the same cost either way.
    fn can_read_org(&self, reader: Address, org: u64) -> tempo_precompiles::Result<bool> {
        let config = &self.orgs[org];
        let admin = config.admin.read()?;
        let listed = config.readers[reader].read()?;
        Ok(org != 0 && (reader == admin || listed))
    }

    /// Allows or stops `reader` reading the members of `org`. `org`'s admin only.
    pub fn set_reader(
        &mut self,
        caller: Address,
        org: u64,
        readers: &[Address],
        allowed: bool,
    ) -> ZoneResult<()> {
        self.ensure_org_admin(caller, org)?;
        if readers.iter().any(|reader| reader.is_zero()) {
            return Err(ZoneIdentityError::invalid_address().into());
        }
        for &reader in readers {
            self.orgs[org].readers[reader].write(allowed)?;
            self.emit_event(IZoneIdentity::ReaderUpdated {
                orgId: org,
                reader,
                allowed,
            })?;
        }
        Ok(())
    }

    /// The org `account` is in, for a caller that may read it.
    pub fn org_of(&self, caller: Address, account: Address) -> ZoneResult<u64> {
        // Checked first so an audit never records an account's read of itself as delegated.
        if caller == account {
            return Ok(self.member_org(account)?);
        }
        let (org, may_read) = self.read_member(caller, account)?;
        let read = || DelegatedRead {
            reader: caller,
            scope: ReadScope::Accounts(alloc::vec![account]),
        };
        if !reads::admit(may_read, read) {
            return Err(ZoneIdentityError::unauthorized().into());
        }
        Ok(org)
    }

    /// Whether the edge allows `token`, for either org's admin or readers.
    pub fn edge(&self, caller: Address, from: u64, to: u64, token: Address) -> ZoneResult<bool> {
        self.ensure_config_reader(caller, &[from, to])?;
        Ok(self.orgs[from].edges[to][token]
            .read()?
            .allows_between(from, to))
    }

    /// `org`'s rule for `target` and `token`, for its admin or readers.
    pub fn l1_target(
        &self,
        caller: Address,
        org: u64,
        target: Address,
        token: Address,
    ) -> ZoneResult<L1Target> {
        self.ensure_config_reader(caller, &[org])?;
        Ok(self.orgs[org].l1[token].targets[target].read()?)
    }

    /// `org`'s policy for `token`, for its admin or readers.
    pub fn l1_policy(&self, caller: Address, org: u64, token: Address) -> ZoneResult<L1Policy> {
        self.ensure_config_reader(caller, &[org])?;
        Ok(self.orgs[org].l1[token].policy.read()?)
    }

    /// Reads both of `org`'s Tempo rule slots for `token` and `l1`.
    fn l1_rules(
        &self,
        org: u64,
        token: Address,
        l1: Address,
    ) -> tempo_precompiles::Result<(L1Policy, L1Target)> {
        let rules = &self.orgs[org].l1[token];
        Ok((rules.policy.read()?, rules.targets[l1].read()?))
    }

    /// Whether `caller` administers `org`; never for org 0.
    fn is_edge_admin(&self, caller: Address, org: u64) -> ZoneResult<bool> {
        Ok(org != 0 && !caller.is_zero() && caller == self.orgs[org].admin.read()?)
    }

    /// `account`'s org if the caller administers it, at the same cost and error for any account.
    fn ensure_member_admin(&self, caller: Address, account: Address) -> ZoneResult<u64> {
        let (org, admin) = self.storage.with_cold_pricing(|| -> ZoneResult<_> {
            let org = self.members[account].read()?;
            Ok((org, self.orgs[org].admin.read()?))
        })?;
        // Before comparing the admin, so running out of gas here doesn't depend on the account.
        self.ensure_config_reader(caller, &[org])?;
        if org == 0 || admin.is_zero() || caller != admin {
            return Err(ZoneIdentityError::unauthorized().into());
        }
        Ok(org)
    }

    fn ensure_org(&self, org: u64) -> ZoneResult<()> {
        if org > self.org_count.read()? {
            return Err(ZoneIdentityError::unknown_org(org).into());
        }
        Ok(())
    }

    /// Rejects a caller that isn't `org`'s admin.
    fn ensure_org_admin(&self, caller: Address, org: u64) -> ZoneResult<()> {
        // An org not yet created has no admin, so it fails like any org the caller doesn't run.
        ensure_caller(caller, self.orgs[org].admin.read()?)?;
        // A setter's result and gas show the config it writes, so it is checked as a read too.
        self.ensure_config_reader(caller, &[org])
    }

    /// Rejects a caller that isn't an admin or reader of any of `orgs`.
    fn ensure_config_reader(&self, caller: Address, orgs: &[u64]) -> ZoneResult<()> {
        if !self.can_read_any_org(caller, orgs)? {
            return Err(ZoneIdentityError::unauthorized().into());
        }
        Ok(())
    }
}

/// One org's configuration.
#[derive(Debug, Clone, Storable, Default)]
pub struct Org {
    /// Manages the org's members, edge halves and Tempo rules.
    pub admin: Address,
    /// Edges to other orgs, by receiving org and token.
    pub edges: Mapping<u64, Mapping<Address, Edge>>,
    /// Tempo rules, by token.
    pub l1: Mapping<Address, L1Rules>,
    /// Others that may read members' account-scoped state; they outlive admin replacements.
    pub readers: Mapping<Address, bool>,
}

/// One org's Tempo rules for one token.
#[derive(Debug, Clone, Storable, Default)]
pub struct L1Rules {
    /// Applies to Tempo addresses without a target.
    pub policy: L1Policy,
    /// Per Tempo address.
    pub targets: Mapping<Address, L1Target>,
}

/// Both halves of an edge for one token.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Storable)]
pub struct Edge {
    /// Set by the sending org's admin.
    pub from_ok: bool,
    /// Set by the receiving org's admin.
    pub to_ok: bool,
}

impl Edge {
    /// Whether both halves allow it; never to, from or within org 0.
    fn allows_between(self, from: u64, to: u64) -> bool {
        from != 0 && to != 0 && self.from_ok && self.to_ok
    }
}

/// An org's rule for one Tempo address and token.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Storable)]
pub struct L1Target {
    /// Members accept deposits from the address.
    pub deposit_from: bool,
    /// Members may withdraw to the address.
    pub withdraw_to: bool,
}

/// An org's rule for Tempo addresses without a target, for one token.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Storable)]
pub struct L1Policy {
    /// Members accept deposits from any Tempo address.
    pub open_deposit: bool,
    /// Members may withdraw to any Tempo address.
    pub open_withdrawal: bool,
}

impl From<IZoneIdentity::L1Policy> for L1Policy {
    fn from(policy: IZoneIdentity::L1Policy) -> Self {
        Self {
            open_deposit: policy.openDeposit,
            open_withdrawal: policy.openWithdrawal,
        }
    }
}

impl From<L1Policy> for IZoneIdentity::L1Policy {
    fn from(policy: L1Policy) -> Self {
        Self {
            openDeposit: policy.open_deposit,
            openWithdrawal: policy.open_withdrawal,
        }
    }
}

/// How funds move between `from` and `to`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransferKind {
    /// A TIP-20 transfer inside the zone.
    InZone,
    /// An L1 deposit from `from` on Tempo to `to` on the zone.
    Deposit,
    /// A withdrawal from `from` on the zone to `to` on Tempo.
    Withdrawal,
}

/// Rejects a call unless `caller` is the nonzero `expected` address.
fn ensure_caller(caller: Address, expected: Address) -> ZoneResult<()> {
    if expected.is_zero() || caller != expected {
        return Err(ZoneIdentityError::unauthorized().into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use alloy_primitives::{Address, map::HashSet};
    use alloy_sol_types::SolCall;
    use tempo_chainspec::hardfork::TempoHardfork;
    use tempo_contracts::zones::{ZONE_ISSUER_ACTIONS_ADDRESS, ZoneIdentityError};
    use tempo_precompiles::{
        address_registry::AddressRegistry,
        storage::{StorageCtx, hashmap::HashMapStorageProvider},
        test_util::{VIRTUAL_MASTER, register_virtual_master},
    };
    use test_case::test_case;

    use super::*;

    use crate::error::ZonePrecompileError;

    const ALICE: Address = Address::repeat_byte(0x11);
    const BOB: Address = Address::repeat_byte(0x22);
    const OFFRAMP: Address = Address::repeat_byte(0x33);
    const DEPOSITOR: Address = Address::repeat_byte(0x34);
    const STRANGER: Address = Address::repeat_byte(0x44);

    fn with_identity<R>(f: impl FnOnce(&mut ZoneIdentity, Address) -> R) -> R {
        let mut storage = HashMapStorageProvider::new_with_spec(1, TempoHardfork::T15);
        StorageCtx::enter(&mut storage, || {
            let registrar = Address::repeat_byte(0xbb);
            f(&mut ZoneIdentity::new(), registrar)
        })
    }

    fn token(id: u64) -> Address {
        Address::new_tip20(id)
    }

    fn identity_error(error: ZoneIdentityError) -> ZonePrecompileError {
        error.into()
    }

    /// Whether the org rules allow the move.
    fn allows(token: Address, from: Address, to: Address, kind: TransferKind) -> bool {
        ZoneIdentity::new().allows(token, from, to, kind).unwrap()
    }

    /// One org administered by the returned admin, with Alice and Bob as members and `usd` allowed
    fn org_with_members(
        identity: &mut ZoneIdentity,
        registrar: Address,
        usd: Address,
    ) -> (Address, u64) {
        let admin = Address::repeat_byte(1);
        let org = identity.create_org(registrar, registrar, admin).unwrap();
        identity.set_edge(admin, org, org, &[usd], true).unwrap();
        identity.add_members(admin, org, &[ALICE, BOB]).unwrap();
        (admin, org)
    }

    #[test]
    fn edges_need_both_admins() {
        with_identity(|identity, registrar| {
            let (admin_a, admin_b) = (Address::repeat_byte(1), Address::repeat_byte(2));
            let a = identity.create_org(registrar, registrar, admin_a).unwrap();
            let b = identity.create_org(registrar, registrar, admin_b).unwrap();
            let usd = token(1);
            let edge = |identity: &ZoneIdentity| identity.edge(admin_a, a, b, usd).unwrap();
            identity.set_edge(admin_a, a, b, &[usd], true).unwrap();
            assert!(!edge(identity));
            identity.set_edge(admin_b, a, b, &[usd], true).unwrap();
            assert!(edge(identity));
            // Either admin closes it alone; nobody else can touch it.
            identity.set_edge(admin_b, a, b, &[usd], false).unwrap();
            assert!(!edge(identity));
            assert_eq!(
                identity.set_edge(Address::repeat_byte(9), a, b, &[usd], true),
                Err(identity_error(ZoneIdentityError::unauthorized()))
            );
            // Only an admin of one end learns whether the other exists.
            assert_eq!(
                identity.set_edge(admin_a, a, 9, &[usd], true),
                Err(identity_error(ZoneIdentityError::unknown_org(9)))
            );
            assert_eq!(
                identity.set_edge(Address::repeat_byte(9), 9, 9, &[usd], true),
                Err(identity_error(ZoneIdentityError::unauthorized()))
            );
        });
    }

    #[test]
    fn org_zero_cannot_transfer_in_the_zone() {
        with_identity(|identity, registrar| {
            let usd = token(1);
            let (admin, org) = org_with_members(identity, registrar, usd);
            let (carol, dave) = (Address::repeat_byte(0x55), Address::repeat_byte(0x66));
            // Not between addresses in org 0, nor to or from an org.
            assert!(!allows(usd, carol, dave, TransferKind::InZone));
            assert!(!allows(usd, ALICE, carol, TransferKind::InZone));
            assert!(!allows(usd, carol, ALICE, TransferKind::InZone));
            // Nobody opens an edge touching org 0, not even the org's admin or the registrar.
            for caller in [registrar, admin] {
                for (from, to) in [(0, 0), (org, 0), (0, org)] {
                    assert_eq!(
                        identity.set_edge(caller, from, to, &[usd], true),
                        Err(identity_error(ZoneIdentityError::unauthorized()))
                    );
                }
            }
            assert!(!identity.edge(admin, org, 0, usd).unwrap());
            assert!(!identity.edge(admin, 0, org, usd).unwrap());
        });
    }

    #[test]
    fn edges_are_per_token() {
        with_identity(|identity, registrar| {
            let (usd, share, other) = (token(1), token(2), token(3));
            org_with_members(identity, registrar, usd);
            assert!(allows(usd, ALICE, BOB, TransferKind::InZone));
            assert!(!allows(share, ALICE, BOB, TransferKind::InZone));
            assert!(!allows(other, ALICE, BOB, TransferKind::InZone));
        });
    }

    #[test]
    fn removed_members_lose_every_edge() {
        with_identity(|identity, registrar| {
            let usd = token(1);
            let (admin, org) = org_with_members(identity, registrar, usd);
            identity
                .set_l1_target(
                    admin,
                    org,
                    OFFRAMP,
                    &[usd],
                    L1Target {
                        deposit_from: false,
                        withdraw_to: true,
                    },
                )
                .unwrap();
            // Members cannot remove themselves.
            assert_eq!(
                identity.remove_member(BOB, BOB),
                Err(identity_error(ZoneIdentityError::unauthorized()))
            );
            // Outsiders get the same answer for a member and for an address in no org.
            let outsider = Address::repeat_byte(9);
            for account in [BOB, Address::repeat_byte(0x55)] {
                assert_eq!(
                    identity.remove_member(outsider, account),
                    Err(identity_error(ZoneIdentityError::unauthorized()))
                );
            }
            assert!(allows(usd, BOB, OFFRAMP, TransferKind::Withdrawal));
            identity.clear_emitted_events();
            identity.remove_member(admin, BOB).unwrap();
            // The event names the org BOB left.
            identity.assert_emitted_events(vec![IZoneIdentity::MemberRemoved {
                account: BOB,
                orgId: org,
            }]);
            assert!(!allows(usd, ALICE, BOB, TransferKind::InZone));
            // The org's edges and targets no longer apply; org 0 can't transfer, only withdraw.
            assert!(!allows(usd, BOB, ALICE, TransferKind::InZone));
            assert!(allows(usd, BOB, OFFRAMP, TransferKind::Withdrawal));
            assert!(allows(usd, BOB, STRANGER, TransferKind::Withdrawal));
        });
    }

    #[test]
    fn an_address_belongs_to_one_org() {
        with_identity(|identity, registrar| {
            let (admin_a, admin_b) = (Address::repeat_byte(1), Address::repeat_byte(2));
            let a = identity.create_org(registrar, registrar, admin_a).unwrap();
            let b = identity.create_org(registrar, registrar, admin_b).unwrap();
            identity.add_members(admin_a, a, &[ALICE]).unwrap();
            // The whole batch is refused, so BOB is not added either.
            assert_eq!(
                identity.add_members(admin_b, b, &[BOB, ALICE]),
                Err(identity_error(ZoneIdentityError::already_member(ALICE)))
            );
            assert_eq!(identity.members[BOB].read().unwrap(), 0);
        });
    }

    #[test]
    fn l1_targets_bind_only_their_org() {
        with_identity(|identity, registrar| {
            let (usd, share) = (token(1), token(2));
            let (admin, org) = org_with_members(identity, registrar, usd);
            let set_target =
                |identity: &mut ZoneIdentity, admin, org, target, deposit_from, withdraw_to| {
                    identity
                        .set_l1_target(
                            admin,
                            org,
                            target,
                            &[usd],
                            L1Target {
                                deposit_from,
                                withdraw_to,
                            },
                        )
                        .unwrap()
                };
            set_target(identity, admin, org, DEPOSITOR, true, false);
            set_target(identity, admin, org, OFFRAMP, false, true);

            // Each direction is separate, and a target is not a Zone recipient.
            assert!(allows(usd, DEPOSITOR, ALICE, TransferKind::Deposit));
            assert!(!allows(usd, ALICE, DEPOSITOR, TransferKind::Withdrawal));
            assert!(allows(usd, ALICE, OFFRAMP, TransferKind::Withdrawal));
            assert!(!allows(usd, OFFRAMP, ALICE, TransferKind::Deposit));
            assert!(!allows(usd, ALICE, OFFRAMP, TransferKind::InZone));
            assert!(!allows(usd, STRANGER, ALICE, TransferKind::Deposit));
            // Targets are per token.
            assert!(!allows(share, ALICE, OFFRAMP, TransferKind::Withdrawal));

            // Another org lists the same off-ramp on its own, without any consent from it or from
            let carol = Address::repeat_byte(0x55);
            let admin_b = Address::repeat_byte(2);
            let b = identity.create_org(registrar, registrar, admin_b).unwrap();
            identity.add_members(admin_b, b, &[carol]).unwrap();
            assert!(!allows(usd, carol, OFFRAMP, TransferKind::Withdrawal));
            set_target(identity, admin_b, b, OFFRAMP, false, true);
            assert!(allows(usd, carol, OFFRAMP, TransferKind::Withdrawal));
            assert!(allows(usd, ALICE, OFFRAMP, TransferKind::Withdrawal));
        });
    }

    /// Alice deposits from and withdraws to a Tempo address the org doesn't list.
    #[test_case(L1Policy::default() => [false, false])]
    #[test_case(L1Policy { open_deposit: true, ..Default::default() } => [true, false])]
    #[test_case(L1Policy { open_withdrawal: true, ..Default::default() } => [false, true])]
    fn l1_policy_opens_any_address(policy: L1Policy) -> [bool; 2] {
        with_identity(|identity, registrar| {
            let usd = token(1);
            let (admin, org) = org_with_members(identity, registrar, usd);
            identity.set_l1_policy(admin, org, &[usd], policy).unwrap();
            assert_eq!(identity.l1_policy(admin, org, usd), Ok(policy));
            [
                allows(usd, STRANGER, ALICE, TransferKind::Deposit),
                allows(usd, ALICE, STRANGER, TransferKind::Withdrawal),
            ]
        })
    }

    #[test]
    fn org_zero_never_accepts_deposits_and_always_withdraws() {
        with_identity(|identity, registrar| {
            let usd = token(1);
            org_with_members(identity, registrar, usd);
            assert!(!allows(usd, OFFRAMP, STRANGER, TransferKind::Deposit));
            assert!(!allows(usd, STRANGER, STRANGER, TransferKind::Deposit));
            assert!(allows(usd, STRANGER, OFFRAMP, TransferKind::Withdrawal));
            // Org 0 has no Tempo rules to set, not even for the registrar.
            let target = L1Target {
                deposit_from: true,
                withdraw_to: true,
            };
            let open = L1Policy {
                open_deposit: true,
                open_withdrawal: true,
            };
            assert_eq!(
                identity.set_l1_target(registrar, 0, OFFRAMP, &[usd], target),
                Err(identity_error(ZoneIdentityError::unauthorized()))
            );
            assert_eq!(
                identity.set_l1_policy(registrar, 0, &[usd], open),
                Err(identity_error(ZoneIdentityError::unauthorized()))
            );
            assert_eq!(
                identity.add_members(registrar, 0, &[STRANGER]),
                Err(identity_error(ZoneIdentityError::unauthorized()))
            );
            assert_eq!(
                identity.org_admin(registrar, 0),
                Err(identity_error(ZoneIdentityError::unauthorized()))
            );
        });
    }

    #[test]
    fn only_the_org_admin_sets_and_reads_l1_rules() {
        with_identity(|identity, registrar| {
            let usd = token(1);
            let (admin, org) = org_with_members(identity, registrar, usd);
            let outsider = Address::repeat_byte(9);
            let rules = L1Target {
                deposit_from: true,
                withdraw_to: true,
            };
            assert_eq!(
                identity.set_l1_target(outsider, org, OFFRAMP, &[usd], rules),
                Err(identity_error(ZoneIdentityError::unauthorized()))
            );
            assert_eq!(
                identity.set_l1_target(admin, 9, OFFRAMP, &[usd], rules),
                Err(identity_error(ZoneIdentityError::unauthorized()))
            );
            assert_eq!(
                identity.set_l1_policy(outsider, org, &[usd], L1Policy::default()),
                Err(identity_error(ZoneIdentityError::unauthorized()))
            );
            assert_eq!(
                identity.set_l1_target(admin, org, Address::ZERO, &[usd], rules),
                Err(identity_error(ZoneIdentityError::invalid_address()))
            );
            identity
                .set_l1_target(admin, org, OFFRAMP, &[usd], rules)
                .unwrap();
            assert_eq!(identity.l1_target(admin, org, OFFRAMP, usd), Ok(rules));
            assert_eq!(identity.org_admin(admin, org), Ok(admin));
            for reader in [outsider, registrar] {
                assert_eq!(
                    identity.l1_target(reader, org, OFFRAMP, usd),
                    Err(identity_error(ZoneIdentityError::unauthorized()))
                );
                assert_eq!(
                    identity.l1_policy(reader, org, usd),
                    Err(identity_error(ZoneIdentityError::unauthorized()))
                );
                assert_eq!(
                    identity.org_admin(reader, org),
                    Err(identity_error(ZoneIdentityError::unauthorized()))
                );
            }
        });
    }

    #[test]
    fn virtual_recipients_are_checked_as_given() {
        with_identity(|identity, registrar| {
            let usd = token(1);
            let (admin, org) = org_with_members(identity, registrar, usd);
            // Even with the master registered locally, nothing resolves it.
            let (_, virtual_addr) = register_virtual_master(&mut AddressRegistry::new()).unwrap();
            identity.add_members(admin, org, &[VIRTUAL_MASTER]).unwrap();
            assert!(!allows(usd, ALICE, virtual_addr, TransferKind::InZone));
            let withdraw_to = L1Target {
                deposit_from: false,
                withdraw_to: true,
            };
            identity
                .set_l1_target(admin, org, VIRTUAL_MASTER, &[usd], withdraw_to)
                .unwrap();
            assert!(!allows(usd, ALICE, virtual_addr, TransferKind::Withdrawal));

            // A virtual Tempo deposit address listed as itself is a target like any other.
            identity
                .set_l1_target(admin, org, virtual_addr, &[usd], withdraw_to)
                .unwrap();
            assert!(allows(usd, ALICE, virtual_addr, TransferKind::Withdrawal));
            // An open withdrawal policy covers unlisted virtual addresses too.
            let unlisted = Address::new_virtual(
                tempo_primitives::MasterId::repeat_byte(0xee),
                alloy_primitives::FixedBytes::repeat_byte(1),
            );
            assert!(!allows(usd, ALICE, unlisted, TransferKind::Withdrawal));
            identity
                .set_l1_policy(
                    admin,
                    org,
                    &[usd],
                    L1Policy {
                        open_withdrawal: true,
                        ..Default::default()
                    },
                )
                .unwrap();
            assert!(allows(usd, ALICE, unlisted, TransferKind::Withdrawal));

            // Virtual addresses themselves cannot be members.
            assert_eq!(
                identity.add_members(admin, org, &[virtual_addr]),
                Err(identity_error(ZoneIdentityError::invalid_address()))
            );
            // Nor can precompiles, including the outbox and ZoneIdentity itself.
            for precompile in [
                tempo_contracts::zones::ZONE_OUTBOX_ADDRESS,
                zone_primitives::constants::ZONE_INBOX_ADDRESS,
                ZONE_IDENTITY_ADDRESS,
                usd,
            ] {
                assert_eq!(
                    identity.add_members(admin, org, &[precompile]),
                    Err(identity_error(ZoneIdentityError::invalid_address()))
                );
            }
        });
    }

    #[test]
    fn org_zero_admin_is_refused() {
        with_identity(|identity, registrar| {
            assert_eq!(
                identity.set_org_admin(registrar, registrar, 0, Address::repeat_byte(1)),
                Err(identity_error(ZoneIdentityError::invalid_address()))
            );
        });
    }

    #[test]
    fn a_reader_of_any_party_reads() {
        with_identity(|identity, registrar| {
            let usd = token(1);
            let (admin, _) = org_with_members(identity, registrar, usd);
            let outsider = Address::repeat_byte(0x55);
            let stray = Address::repeat_byte(0x66);
            // ALICE and BOB are in ~B~admin~B~'s org; ~B~outsider~B~ is in none.
            for (reader, accounts, readable) in [
                (admin, &[outsider, ALICE][..], true),
                (admin, &[outsider, stray, BOB][..], true),
                (admin, &[outsider, stray][..], false),
                (outsider, &[ALICE, outsider][..], true),
                (stray, &[ALICE, outsider][..], false),
                (stray, &[][..], false),
            ] {
                assert_eq!(
                    identity.can_read_any(reader, accounts).unwrap(),
                    readable,
                    "{reader} reads any of {accounts:?}"
                );
            }
            // Audited, every party is read and one read records them all, whichever admits.
            let ((), reads) = audit_reads(|| {
                assert!(identity.can_read_any(admin, &[outsider, ALICE]).unwrap());
                assert!(identity.can_read_any(stray, &[outsider, stray]).unwrap());
                assert!(
                    identity
                        .can_read_any(stray, &[ALICE, outsider, BOB])
                        .unwrap()
                );
            });
            assert_eq!(
                reads,
                HashSet::from_iter([
                    DelegatedRead {
                        reader: admin,
                        scope: ReadScope::Accounts(vec![outsider, ALICE])
                    },
                    DelegatedRead {
                        reader: stray,
                        scope: ReadScope::Accounts(vec![ALICE, outsider, BOB])
                    },
                ])
            );
        });
    }

    #[test]
    fn readers_stay_until_removed() {
        with_identity(|identity, registrar| {
            let usd = token(1);
            let (admin, org) = org_with_members(identity, registrar, usd);
            let auditor = Address::repeat_byte(0x77);
            let stray = Address::repeat_byte(0x55);
            let other_admin = Address::repeat_byte(2);
            identity
                .create_org(registrar, registrar, other_admin)
                .unwrap();
            identity.set_reader(admin, org, &[auditor], true).unwrap();
            for (reader, account, readable) in [
                (ALICE, ALICE, true),
                (stray, stray, true),
                (admin, ALICE, true),
                (auditor, ALICE, true),
                (BOB, ALICE, false),
                (other_admin, ALICE, false),
                (admin, stray, false),
                (registrar, stray, false),
            ] {
                assert_eq!(
                    identity.can_read(reader, account).unwrap(),
                    readable,
                    "{reader} reads {account}"
                );
            }
            // Audits allow and record delegated reads, even via `orgOf`, but not self.
            let read = |reader| DelegatedRead {
                reader,
                scope: ReadScope::Accounts(vec![ALICE]),
            };
            let ((), reads) = audit_reads(|| {
                assert!(identity.can_read(ALICE, ALICE).unwrap());
                assert!(identity.can_read(admin, ALICE).unwrap());
                assert!(identity.can_read(stray, ALICE).unwrap());
                assert_eq!(identity.org_of(ALICE, ALICE), Ok(org));
                assert_eq!(identity.org_of(registrar, ALICE), Ok(org));
                assert_eq!(identity.org_of(BOB, ALICE), Ok(org));
            });
            assert_eq!(
                reads,
                HashSet::from_iter([read(admin), read(stray), read(registrar), read(BOB)])
            );
            assert!(!identity.can_read(stray, ALICE).unwrap());

            identity.set_reader(admin, org, &[auditor], false).unwrap();
            assert!(!identity.can_read(auditor, ALICE).unwrap());

            // A new admin keeps the readers until it removes them; the old admin loses access.
            identity.set_reader(admin, org, &[auditor], true).unwrap();
            let new_admin = Address::repeat_byte(3);
            identity
                .set_org_admin(registrar, registrar, org, new_admin)
                .unwrap();
            assert!(identity.can_read(auditor, ALICE).unwrap());
            assert!(!identity.can_read(admin, ALICE).unwrap());
            assert!(identity.can_read(new_admin, ALICE).unwrap());
            for (reader, org_id, readable) in [
                (new_admin, org, true),
                (auditor, org, true),
                (admin, org, false),
                (auditor, org + 1, false),
                (Address::ZERO, 0, false),
            ] {
                assert_eq!(
                    identity.can_read_org(reader, org_id).unwrap(),
                    readable,
                    "{reader} reads org {org_id}"
                );
            }
            identity
                .set_reader(new_admin, org, &[auditor], false)
                .unwrap();
            assert!(!identity.can_read(auditor, ALICE).unwrap());

            // A zero reader fails the whole call, naming none of the others.
            for (caller, org_id, readers, error) in [
                (admin, org, vec![auditor], ZoneIdentityError::unauthorized()),
                (
                    registrar,
                    0,
                    vec![auditor],
                    ZoneIdentityError::unauthorized(),
                ),
                (
                    new_admin,
                    org,
                    vec![auditor, Address::ZERO],
                    ZoneIdentityError::invalid_address(),
                ),
            ] {
                assert_eq!(
                    identity.set_reader(caller, org_id, &readers, true),
                    Err(identity_error(error))
                );
            }
            assert!(!identity.can_read(auditor, ALICE).unwrap());
        });
    }

    #[test]
    fn org_config_is_readable_by_its_readers() {
        with_identity(|identity, registrar| {
            let usd = token(1);
            let (admin_a, admin_b) = (Address::repeat_byte(1), Address::repeat_byte(2));
            let a = identity.create_org(registrar, registrar, admin_a).unwrap();
            let b = identity.create_org(registrar, registrar, admin_b).unwrap();
            let auditor = Address::repeat_byte(0x77);
            let outsider = Address::repeat_byte(0x99);
            let rules = L1Target {
                deposit_from: true,
                withdraw_to: false,
            };
            identity.set_edge(admin_a, a, b, &[usd], true).unwrap();
            identity.set_edge(admin_b, a, b, &[usd], true).unwrap();
            identity
                .set_l1_target(admin_b, b, OFFRAMP, &[usd], rules)
                .unwrap();
            identity.set_reader(admin_b, b, &[auditor], true).unwrap();

            // A reader of either end reads the edge, but only its own org's Tempo rules.
            for caller in [admin_a, admin_b, auditor] {
                assert_eq!(identity.edge(caller, a, b, usd), Ok(true));
                assert_eq!(identity.edge(caller, b, a, usd), Ok(false));
            }
            for caller in [admin_b, auditor] {
                assert_eq!(identity.l1_target(caller, b, OFFRAMP, usd), Ok(rules));
                assert_eq!(identity.l1_policy(caller, b, usd), Ok(L1Policy::default()));
            }
            for (caller, org) in [(auditor, a), (outsider, b), (admin_a, b), (registrar, b)] {
                assert_eq!(
                    identity.l1_target(caller, org, OFFRAMP, usd),
                    Err(identity_error(ZoneIdentityError::unauthorized()))
                );
                assert_eq!(
                    identity.l1_policy(caller, org, usd),
                    Err(identity_error(ZoneIdentityError::unauthorized()))
                );
            }
            for caller in [outsider, registrar] {
                assert_eq!(
                    identity.edge(caller, a, b, usd),
                    Err(identity_error(ZoneIdentityError::unauthorized()))
                );
            }

            // Audits allow and record each read as one condition over its orgs.
            let ((), reads) = audit_reads(|| {
                assert_eq!(identity.edge(outsider, a, b, usd), Ok(true));
                assert_eq!(identity.l1_policy(auditor, b, usd), Ok(L1Policy::default()));
            });
            assert_eq!(
                reads,
                HashSet::from_iter([
                    DelegatedRead {
                        reader: outsider,
                        scope: ReadScope::Orgs(vec![a, b])
                    },
                    DelegatedRead {
                        reader: auditor,
                        scope: ReadScope::Orgs(vec![b])
                    },
                ])
            );

            // Every setter records a read of its orgs, but still takes an admin.
            type Setter<'a> = &'a dyn Fn(&mut ZoneIdentity, Address) -> ZoneResult<()>;
            let member = Address::repeat_byte(0x55);
            let setters: [(Setter<'_>, Vec<u64>); 6] = [
                (&|id, by| id.add_members(by, b, &[member]), vec![b]),
                (&|id, by| id.remove_member(by, member), vec![b]),
                (&|id, by| id.set_edge(by, a, b, &[usd], true), vec![a, b]),
                (
                    &|id, by| id.set_l1_target(by, b, OFFRAMP, &[usd], rules),
                    vec![b],
                ),
                (
                    &|id, by| id.set_l1_policy(by, b, &[usd], L1Policy::default()),
                    vec![b],
                ),
                (&|id, by| id.set_reader(by, b, &[member], true), vec![b]),
            ];
            for (set, orgs) in setters {
                let (refused, _) = audit_reads(|| set(identity, outsider));
                assert_eq!(
                    refused,
                    Err(identity_error(ZoneIdentityError::unauthorized()))
                );
                let ((), reads) = audit_reads(|| set(identity, admin_b).unwrap());
                assert_eq!(
                    reads,
                    HashSet::from_iter([DelegatedRead {
                        reader: admin_b,
                        scope: ReadScope::Orgs(orgs)
                    }])
                );
            }

            identity.set_reader(admin_b, b, &[auditor], false).unwrap();
            assert_eq!(
                identity.edge(auditor, a, b, usd),
                Err(identity_error(ZoneIdentityError::unauthorized()))
            );
            assert_eq!(
                identity.l1_policy(auditor, b, usd),
                Err(identity_error(ZoneIdentityError::unauthorized()))
            );
        });
    }

    /// Every org check charges the same gas whatever the orgs, edges, targets and
    #[test]
    fn org_checks_cost_the_same_whatever_the_state() {
        use crate::test_utils::{MockL1Reader, test_context_with_hardfork, test_storage_provider};
        use alloy_primitives::Bytes;
        use alloy_sol_types::SolInterface;

        let mut ctx = test_context_with_hardfork(TempoHardfork::T15);
        let registrar = Address::repeat_byte(0xbb);
        let usd = token(1);
        let (carol, dave) = (Address::repeat_byte(0x55), Address::repeat_byte(0x66));
        let (org, other) = {
            let mut storage = test_storage_provider(&mut ctx, u64::MAX, false);
            StorageCtx::enter(&mut storage, || {
                let mut identity = ZoneIdentity::new();
                let (admin, org) = org_with_members(&mut identity, registrar, usd);
                let other = identity
                    .create_org(registrar, registrar, registrar)
                    .unwrap();
                identity.add_members(registrar, other, &[carol]).unwrap();
                identity.add_members(admin, org, &[dave]).unwrap();
                identity
                    .set_l1_target(
                        admin,
                        org,
                        OFFRAMP,
                        &[usd],
                        L1Target {
                            deposit_from: true,
                            withdraw_to: true,
                        },
                    )
                    .unwrap();
                identity
                    .set_l1_policy(
                        registrar,
                        other,
                        &[usd],
                        L1Policy {
                            open_withdrawal: true,
                            ..Default::default()
                        },
                    )
                    .unwrap();
                (org, other)
            })
        };

        let scenarios = [
            // Allowed in an org, denied within org 0, across orgs and from org 0.
            (
                TransferKind::InZone,
                vec![
                    (ALICE, BOB),
                    (OFFRAMP, STRANGER),
                    (ALICE, carol),
                    (STRANGER, ALICE),
                ],
            ),
            // Allowed by target, by policy and from org 0, and denied.
            (
                TransferKind::Withdrawal,
                vec![
                    (ALICE, OFFRAMP),
                    (carol, STRANGER),
                    (STRANGER, OFFRAMP),
                    (dave, carol),
                ],
            ),
            // Allowed by target, denied, and denied into org 0.
            (
                TransferKind::Deposit,
                vec![(OFFRAMP, ALICE), (STRANGER, ALICE), (OFFRAMP, STRANGER)],
            ),
        ];
        for (kind, moves) in scenarios {
            let mut storage = test_storage_provider(&mut ctx, u64::MAX, false);
            let costs = StorageCtx::enter(&mut storage, || {
                let identity = ZoneIdentity::new();
                let mut costs = Vec::new();
                // Each move twice: the second time every slot it reads is warm.
                for &(from, to) in moves.iter().chain(moves.iter()) {
                    let before = identity.storage.gas_used();
                    identity.allows(usd, from, to, kind).unwrap();
                    costs.push(identity.storage.gas_used() - before);
                }
                costs
            });
            assert!(costs[0] > 0, "{kind:?} charged no gas");
            assert!(
                costs.iter().all(|cost| *cost == costs[0]),
                "{kind:?}: {costs:?}"
            );
        }

        // orgOf by an outsider costs the same for members of either org and for an
        let mut storage = test_storage_provider(&mut ctx, u64::MAX, false);
        let costs = StorageCtx::enter(&mut storage, || {
            let identity = ZoneIdentity::new();
            let outsider = Address::repeat_byte(0x99);
            let accounts = [ALICE, BOB, carol, dave, STRANGER];
            let mut costs = Vec::new();
            for &account in accounts.iter().chain(accounts.iter()) {
                let before = identity.storage.gas_used();
                let _ = identity.org_of(outsider, account);
                costs.push(identity.storage.gas_used() - before);
            }
            costs
        });
        assert!(
            costs.iter().all(|cost| *cost == costs[0]),
            "orgOf: {costs:?}"
        );

        // canRead costs the same whatever the org and answer; the registrar is carol's org admin.
        for reader in [Address::repeat_byte(0x99), registrar] {
            let mut storage = test_storage_provider(&mut ctx, u64::MAX, false);
            let costs = StorageCtx::enter(&mut storage, || {
                let identity = ZoneIdentity::new();
                let accounts = [ALICE, BOB, carol, dave, STRANGER];
                let mut costs = Vec::new();
                for &account in accounts.iter().chain(accounts.iter()) {
                    let before = identity.storage.gas_used();
                    assert_eq!(
                        identity.can_read(reader, account).unwrap(),
                        reader == registrar && account == carol
                    );
                    costs.push(identity.storage.gas_used() - before);
                }
                costs
            });
            assert!(
                costs.iter().all(|cost| *cost == costs[0]),
                "canRead by {reader}: {costs:?}"
            );
        }

        // After an outsider's orgOf(Alice) warms her org's admin slot, orgAdmin costs the same for
        ctx.evm().state_mut().commit_transaction();
        let l1 = L1State::new(MockL1Reader::default(), Address::ZERO);
        let mut storage = test_storage_provider(&mut ctx, u64::MAX, false);
        let costs = StorageCtx::enter(&mut storage, || {
            let mut identity = ZoneIdentity::new();
            let outsider = Address::repeat_byte(0x99);
            assert_eq!(
                identity.org_of(outsider, ALICE),
                Err(identity_error(ZoneIdentityError::unauthorized()))
            );
            let unauthorized = Bytes::from(ZoneIdentityError::unauthorized().abi_encode());
            let mut cost = |org_id| {
                let before = identity.storage.gas_used();
                let call = IZoneIdentity::orgAdminCall { orgId: org_id }.abi_encode();
                assert!(matches!(
                    identity.call(&l1, &call, outsider),
                    Err(evm2::precompiles::PrecompileError::Revert(output)) if output == unauthorized
                ));
                identity.storage.gas_used() - before
            };
            [cost(other), cost(org)]
        });
        assert_eq!(costs[0], costs[1], "orgAdmin: {costs:?}");
    }

    /// At any gas limit, an audited `removeMember` records a read for members and non-members alike,
    /// or fails the same way for both.
    #[test]
    fn remove_member_records_its_read_at_the_same_gas_for_any_account() {
        use crate::test_utils::{test_context_with_hardfork, test_storage_provider};

        let mut ctx = test_context_with_hardfork(TempoHardfork::T15);
        let admin = {
            let mut storage = test_storage_provider(&mut ctx, u64::MAX, false);
            StorageCtx::enter(&mut storage, || {
                org_with_members(
                    &mut ZoneIdentity::new(),
                    Address::repeat_byte(0xbb),
                    token(1),
                )
                .0
            })
        };
        let recorded = (0..20_000).step_by(100).any(|gas| {
            let [member, other] = [ALICE, STRANGER].map(|account| {
                let mut storage = test_storage_provider(&mut ctx, gas, false);
                StorageCtx::enter(&mut storage, || {
                    // Priced as cold, as in dispatch.
                    StorageCtx::default().with_cold_pricing(|| {
                        audit_reads(|| ZoneIdentity::new().remove_member(admin, account))
                    })
                })
            });
            assert_eq!(member.1.is_empty(), other.1.is_empty(), "gas {gas}");
            if member.1.is_empty() {
                assert_eq!(member.0, other.0, "gas {gas}");
            }
            !member.1.is_empty()
        });
        assert!(recorded);
    }

    /// Once the portal's `AccessPolicy` abdication takes effect, the registrar can no longer create
    #[test]
    fn registrar_loses_its_powers_once_access_policy_is_abdicated() {
        use crate::test_utils::MockL1Reader;
        use alloy_primitives::{Bytes, U256};
        use alloy_sol_types::SolInterface;
        use tempo_contracts::precompiles::ZonePortalCapability;
        use tempo_precompiles::zone_factory::ZonePortalStorage;

        let reader = MockL1Reader::default();
        let l1 = L1State::new(reader.clone(), Address::ZERO);
        let registrar = Address::repeat_byte(0xbb);
        let abdicate_at = |at: u64| {
            reader
                .with_storage(0, || {
                    let mut portal = ZonePortalStorage::new(Address::ZERO);
                    portal.identity_registrar.write(registrar)?;
                    let slot = portal
                        .abdication_effective_at(ZonePortalCapability::AccessPolicy)
                        .slot();
                    StorageCtx::default().sstore(Address::ZERO, slot, U256::from(at))
                })
                .unwrap()
        };
        let mut storage = HashMapStorageProvider::new_with_spec(1, TempoHardfork::T15);
        storage.set_timestamp(U256::from(1_000));
        StorageCtx::enter(&mut storage, || {
            let mut identity = ZoneIdentity::new();
            let mut call = |data: Vec<u8>| identity.call(&l1, &data, registrar);
            let create = || IZoneIdentity::createOrgCall { admin: registrar }.abi_encode();
            let set_admin = || {
                IZoneIdentity::setOrgAdminCall {
                    orgId: 1,
                    admin: ALICE,
                }
                .abi_encode()
            };

            // Scheduled for later: the registrar still acts.
            abdicate_at(1_001);
            assert!(call(create()).is_ok());
            assert!(call(set_admin()).is_ok());

            // In effect: every registrar path is refused.
            abdicate_at(1_000);
            let unauthorized = Bytes::from(ZoneIdentityError::unauthorized().abi_encode());
            for data in [create(), set_admin()] {
                assert!(matches!(
                    call(data),
                    Err(evm2::precompiles::PrecompileError::Revert(output)) if output == unauthorized
                ));
            }
        });
    }

    /// An org admin can add the address of the issuer ledger until T17 puts the ledger there. From
    /// then on every claim is a transfer from that address, which no org may read, and members
    /// must not send tokens to it.
    #[test]
    fn the_issuer_ledger_is_in_no_org() {
        let mut storage = HashMapStorageProvider::new_with_spec(1, TempoHardfork::T16);
        StorageCtx::enter(&mut storage, || {
            let registrar = Address::repeat_byte(0xbb);
            let mut identity = ZoneIdentity::new();
            let (admin, org) = org_with_members(&mut identity, registrar, token(1));
            identity
                .add_members(admin, org, &[ZONE_ISSUER_ACTIONS_ADDRESS])
                .unwrap();
            assert!(
                identity
                    .can_read(admin, ZONE_ISSUER_ACTIONS_ADDRESS)
                    .unwrap()
            );
            let member_sends = || {
                allows(
                    token(1),
                    ALICE,
                    ZONE_ISSUER_ACTIONS_ADDRESS,
                    TransferKind::InZone,
                )
            };
            assert!(member_sends());

            StorageCtx.set_spec(TempoHardfork::T17);
            assert!(!member_sends());
            assert_eq!(identity.member_org(ZONE_ISSUER_ACTIONS_ADDRESS).unwrap(), 0);
            assert!(
                !identity
                    .can_read(admin, ZONE_ISSUER_ACTIONS_ADDRESS)
                    .unwrap()
            );
            assert!(identity.can_read(admin, ALICE).unwrap());

            identity
                .remove_member(admin, ZONE_ISSUER_ACTIONS_ADDRESS)
                .unwrap();
            assert_eq!(
                identity.members[ZONE_ISSUER_ACTIONS_ADDRESS]
                    .read()
                    .unwrap(),
                0
            );
        });
    }
}
