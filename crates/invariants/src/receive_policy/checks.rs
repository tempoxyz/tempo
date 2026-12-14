//! The receive policy invariants.

use invariants_core::check;

use super::{Claim, Signer};
use crate::{Check, Checked, TempoHardfork, Verdict};

pub const CLAIM_AUTHORITY: &str = "TEMPO-RECEIVE-POLICY-CLAIM-AUTHORITY";

pub const CHECKS: &[Check<Claim>] = &[check! {
    id: CLAIM_AUTHORITY,
    doc: "Blocked value claimed to a third party is claimed under a recovery authority the receiver's root, or before T14 an admin key, set.",
    judge: |c: &Claim| {
        let claim = &c.claim;
        let (receiver, authority) = (claim.receiver, claim.recoveryAuthority);
        if [receiver, claim.recipient, claim.originator].contains(&claim.to) || authority == receiver {
            return None;
        }
        let set = c.set.filter(|s| s.authority == authority)?;
        Some(match set.signer {
            Signer::Access(key) => Verdict::Broken(format!(
                "addressed to {receiver}, claimed by {authority}, an authority set by \
                 {receiver}'s access key {key}, not its root or an admin key"
            )),
            Signer::Admin if set.t14 => Verdict::Broken(format!(
                "addressed to {receiver}, claimed by {authority}, an authority set by an admin \
                 key at T14 or later, when admin keys act as regular access keys"
            )),
            Signer::Root | Signer::Admin => Verdict::Holds,
        })
    },
}];

impl Checked<TempoHardfork> for Claim {
    const CHECKS: &'static [Check<Self>] = CHECKS;
}

#[cfg(test)]
mod tests {
    use alloy_primitives::{Address, U256};
    use invariants_core::Report;
    use test_case::test_case;

    use super::*;
    use crate::receive_policy::{AuthoritySet, ReceiptClaimed};

    const AUTHORITY: Address = Address::repeat_byte(0xa0);
    const KEY: Address = Address::repeat_byte(0xa1);

    /// Fired count of a third-party claim under an authority `signer` set, at T14 or later when
    /// `t14`.
    #[test_case(Signer::Root, false => 0)]
    #[test_case(Signer::Root, true => 0)]
    #[test_case(Signer::Admin, false => 0)]
    #[test_case(Signer::Admin, true => 1)]
    #[test_case(Signer::Access(KEY), false => 1)]
    #[test_case(Signer::Access(KEY), true => 1)]
    fn a_claim_is_judged_on_who_set_its_authority(signer: Signer, t14: bool) -> u64 {
        let claim = Claim {
            claim: ReceiptClaimed {
                token: Address::repeat_byte(5),
                receiver: Address::repeat_byte(1),
                blockedNonce: 1,
                blockedAt: 1,
                receiptVersion: 1,
                originator: Address::repeat_byte(3),
                recipient: Address::repeat_byte(2),
                recoveryAuthority: AUTHORITY,
                caller: AUTHORITY,
                to: Address::repeat_byte(4),
                amount: U256::from(7),
            },
            set: Some(AuthoritySet {
                authority: AUTHORITY,
                signer,
                t14,
            }),
        };
        let mut report = Report::default();
        report.run(CHECKS, &claim, Some(&TempoHardfork::T14));
        report.counts[CLAIM_AUTHORITY].fired
    }
}
