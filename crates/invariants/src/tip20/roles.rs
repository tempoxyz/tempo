//! The roles that gate a token's privileged calls, read for the accounts that made them.

use std::fmt;

use alloy_primitives::{Address, B256};
use alloy_sol_types::{SolCall, SolEvent};
use invariants_core::{Effects, Frame, check, ensure};
use tempo_contracts::precompiles::IRolesAuth::RoleMembershipUpdated;
use tempo_precompiles::tip20::{
    BURN_AT_ROLE, BURN_BLOCKED_ROLE, ISSUER_ROLE, PAUSE_ROLE, TIP20Token, UNPAUSE_ROLE,
    roles::DEFAULT_ADMIN_ROLE,
};

use super::ITIP20;
use crate::{
    Check, Checked, TempoHardfork,
    model::Reader,
    storage::{Changed, Diff},
};

pub const ROLE_AUTHZ: &str = "TEMPO-TIP20-ROLE-AUTHZ";

/// Checks that the committed role-gated calls into `token` in `diff`'s step were made by role
/// holders, reading each caller's role as stored before the step.
pub(crate) fn check<R: Reader>(reader: &mut R, token: Address, diff: &Diff) {
    let roles = &TIP20Token::from_address_unchecked(token).roles;
    let calls = role_calls(diff, token, |caller, role| {
        let slot = &roles[caller][role];
        slot.changed(diff)
            .map(|held| held.before)
            .or_else(|| reader.read(slot))
    });
    if !calls.is_empty() {
        reader.run(CHECKS, &Roles { token, calls });
    }
}

/// A token's committed role-gated calls in a step.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Roles {
    pub token: Address,
    calls: Vec<RoleCall>,
}

impl fmt::Display for Roles {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "token={}", self.token)
    }
}

/// A committed call that only a role holder may make.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct RoleCall {
    /// Who called.
    caller: Address,
    /// The gated function it called.
    function: &'static str,
    /// The role the function needs.
    role: B256,
    /// Whether the caller held the role when it called, `None` when the state lacks it.
    held: Option<bool>,
}

impl fmt::Display for RoleCall {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} called {}", self.caller, self.function)
    }
}

/// The role a call to `frame` requires, from the TIP-20 spec, which names each role by the hash
/// of its name.
fn required_role(frame: &Frame) -> Option<(&'static str, B256)> {
    let selector: [u8; 4] = frame.input.get(..4)?.try_into().ok()?;
    Some(match selector {
        ITIP20::mintCall::SELECTOR => ("mint", ISSUER_ROLE),
        ITIP20::mintWithMemoCall::SELECTOR => ("mintWithMemo", ISSUER_ROLE),
        ITIP20::burnCall::SELECTOR => ("burn", ISSUER_ROLE),
        ITIP20::burnWithMemoCall::SELECTOR => ("burnWithMemo", ISSUER_ROLE),
        ITIP20::pauseCall::SELECTOR => ("pause", PAUSE_ROLE),
        ITIP20::unpauseCall::SELECTOR => ("unpause", UNPAUSE_ROLE),
        ITIP20::burnBlockedCall::SELECTOR => ("burnBlocked", BURN_BLOCKED_ROLE),
        ITIP20::burnAtCall::SELECTOR => ("burnAt", BURN_AT_ROLE),
        ITIP20::changeTransferPolicyIdCall::SELECTOR => {
            ("changeTransferPolicyId", DEFAULT_ADMIN_ROLE)
        }
        ITIP20::setSupplyCapCall::SELECTOR => ("setSupplyCap", DEFAULT_ADMIN_ROLE),
        ITIP20::setNextQuoteTokenCall::SELECTOR => ("setNextQuoteToken", DEFAULT_ADMIN_ROLE),
        ITIP20::completeQuoteTokenUpdateCall::SELECTOR => {
            ("completeQuoteTokenUpdate", DEFAULT_ADMIN_ROLE)
        }
        ITIP20::setLogoURICall::SELECTOR => ("setLogoURI", DEFAULT_ADMIN_ROLE),
        _ => return None,
    })
}

/// The committed role-gated calls into `token` in `effects`, in order, each with whether its caller
/// held the role then: as `held_before` tells before the step, updated by the role changes the
/// step's logs announce before the call.
fn role_calls<T>(
    effects: &Effects<T>,
    token: Address,
    mut held_before: impl FnMut(Address, B256) -> Option<bool>,
) -> Vec<RoleCall> {
    effects
        .calls_to(token)
        .filter(|frame| frame.committed)
        .filter_map(|frame| {
            let (function, role) = required_role(frame)?;
            let caller = frame.caller;
            let before = effects.logs.get(..frame.logs.start).unwrap_or_default();
            let held = before
                .iter()
                .filter(|log| log.address == token)
                .filter_map(|log| RoleMembershipUpdated::decode_log_data(&log.data).ok())
                .filter(|update| (update.account, update.role) == (caller, role))
                .last()
                .map(|update| update.hasRole)
                .or_else(|| held_before(caller, role));
            Some(RoleCall {
                caller,
                function,
                role,
                held,
            })
        })
        .collect()
}

/// A token's role-gated calls.
pub const CHECKS: &[Check<Roles>] = &[check! {
    id: ROLE_AUTHZ,
    doc: "Only an account holding a token's role calls the token directly for what the role gates: mint, burn, pause, unpause, burnBlocked, burnAt, setSupplyCap, setLogoURI, changeTransferPolicyId and quote token updates.",
    covers: ["TEMPO-TIP26", "TEMPO-TIP27", "TEMPO-TIP28", "TEMPO-TIP29"],
    over: |roles: &Roles| &roles.calls,
    judge: |_, call| ensure!(call.held?, "without the role {}", call.role),
}];

impl Checked<TempoHardfork> for Roles {
    const CHECKS: &'static [Check<Self>] = CHECKS;
}

#[cfg(test)]
mod tests {
    use super::*;

    use alloy_primitives::{Bytes, address};
    use invariants_core::{Outcome, Report};

    use crate::Ran;

    const TOKEN: Address = address!("0x20C0000000000000000000000000000000000001");
    const MINTER: Address = address!("0x0000000000000000000000000000000000000a11");

    fn issuer() -> B256 {
        ISSUER_ROLE
    }

    fn mint(effects: Effects<Ran>, outcome: Outcome) -> Effects<Ran> {
        let mint = ITIP20::mintCall {
            to: MINTER,
            amount: alloy_primitives::U256::from(1),
        };
        effects.call(MINTER, TOKEN, &mint, outcome)
    }

    fn judge(held: bool, effects: Effects<Ran>) -> (u64, u64, u64) {
        let mut report = Report::default();
        let roles = Roles {
            token: TOKEN,
            calls: role_calls(&effects, TOKEN, |caller, role| {
                Some(held && (caller, role) == (MINTER, issuer()))
            }),
        };
        report.run(CHECKS, &roles, None);
        let counts = report.counts[ROLE_AUTHZ];
        (counts.evaluated, counts.armed, counts.fired)
    }

    #[test]
    fn a_committed_call_needs_the_role_it_gates_as_of_the_call() {
        let returned = || Outcome::Return(Bytes::new());
        let empty = || Effects {
            changes: Vec::new(),
            logs: Vec::new(),
            calls: None,
            ran: Ran::PreBlock,
        };
        assert_eq!(judge(true, mint(empty(), returned())), (1, 1, 0));
        assert_eq!(judge(false, mint(empty(), returned())), (1, 1, 1));
        assert_eq!(
            judge(false, mint(empty(), Outcome::Revert(Bytes::new()))),
            (0, 0, 0),
            "a reverted call is not judged"
        );

        let grant = RoleMembershipUpdated {
            role: issuer(),
            account: MINTER,
            sender: Address::ZERO,
            hasRole: true,
        };
        let granted = empty().event(TOKEN, &grant);
        assert_eq!(judge(false, mint(granted, returned())), (1, 1, 0));
        let revoked = empty().event(
            TOKEN,
            &RoleMembershipUpdated {
                hasRole: false,
                ..grant
            },
        );
        assert_eq!(judge(true, mint(revoked, returned())), (1, 1, 1));
    }
}
