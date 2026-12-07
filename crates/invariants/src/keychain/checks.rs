//! The account keychain invariants.

use alloy_primitives::U256;
use invariants_core::ensure;

use super::{AccessKeySpend, Keys, Spend, SpendingLimitUpdated, Spent};
use crate::{Check, Checked, Ran, Step, StepChecked, TempoHardfork};

/// The keychain views the spend checks read answer. Counted by runners, not judged here.
pub const VIEW: &str = "TEMPO-KEYCHAIN-VIEW";
pub const REVOKED: &str = "TEMPO-KEYCHAIN-REVOKED-KEY-SPENDS";
pub const EXPIRED: &str = "TEMPO-KEYCHAIN-EXPIRED-KEY-SPENDS";
pub const SPEND_LIMIT: &str = "TEMPO-KEYCHAIN-SPEND-LIMIT";

type KeyStep = Step<Keys, Ran>;

pub const CHECKS: &[Check<KeyStep>] = &[
    invariants_core::check! {
        id: REVOKED,
        doc: "A revoked access key never spends.",
        over: |step: &KeyStep| spends(step),
        judge: |_, s: &Spend| ensure!(!s.key.info.isRevoked, "the key was revoked at the parent state"),
    },
    invariants_core::check! {
        id: EXPIRED,
        doc: "An access key never spends at or past its expiry.",
        over: |step: &KeyStep| spends(step),
        judge: |_, s: &Spend| {
            let info = &s.key.info;
            if info.isRevoked || info.keyId.is_zero() {
                return None;
            }
            ensure!(
                s.timestamp < info.expiry,
                "block timestamp {} is at or past the key's expiry {}",
                s.timestamp,
                info.expiry
            )
        },
    },
    invariants_core::check! {
        id: SPEND_LIMIT,
        doc: "An access key with enforced limits never spends more than its remaining limit.",
        over: |step: &KeyStep| spends(step),
        judge: |_, s: &Spend| {
            let (info, limit) = (&s.key.info, &s.key.limit);
            let refilled = limit.periodEnd != 0 && s.timestamp >= limit.periodEnd;
            if info.keyId.is_zero() || !info.enforceLimits || s.limit_updated || refilled {
                return None;
            }
            ensure!(
                s.amount <= limit.remaining,
                "the key's transactions moved {}, its remaining limit was {}",
                s.amount,
                limit.remaining
            )
        },
    },
];

/// Each key's spends of each token in the step, against the key before it.
fn spends(step: &KeyStep) -> Vec<Spend> {
    let keychain = step.post.keychain;
    let mut amounts: Vec<(Spent, U256)> = Vec::new();
    for event in step.events::<AccessKeySpend>(keychain) {
        let spent = Spent {
            account: event.account,
            key: event.publicKey,
            token: event.token,
        };
        match amounts.iter_mut().find(|(s, _)| *s == spent) {
            Some((_, amount)) => *amount = amount.saturating_add(event.amount),
            None => amounts.push((spent, event.amount)),
        }
    }
    let updates = step.events::<SpendingLimitUpdated>(keychain);
    amounts
        .into_iter()
        .filter_map(|(spent, amount)| {
            let key = step.pre.of.get(&spent)?;
            // The keychain reads a key it never authorized as neither live nor revoked.
            if key.info.keyId.is_zero() && !key.info.isRevoked {
                return None;
            }
            Some(Spend {
                spent,
                key: key.clone(),
                timestamp: step.post.timestamp,
                limit_updated: updates.iter().any(|u| {
                    u.account == spent.account && u.publicKey == spent.key && u.token == spent.token
                }),
                amount,
            })
        })
        .collect()
}

/// Keys are judged only across a step.
impl Checked<TempoHardfork> for Keys {
    const CHECKS: &'static [Check<Self>] = &[];
}

impl StepChecked<Ran, TempoHardfork> for Keys {
    const STEP_CHECKS: &'static [Check<KeyStep>] = CHECKS;
}

#[cfg(test)]
mod tests {
    use alloy_primitives::{Address, U256};
    use invariants_core::{Effects, Report};
    use tempo_contracts::precompiles::{ACCOUNT_KEYCHAIN_ADDRESS, IAccountKeychain::SignatureType};

    use super::*;
    use crate::keychain::{Key, KeyInfo, getRemainingLimitWithPeriodReturn};

    const ACCOUNT: Address = Address::repeat_byte(0xaa);
    const KEY: Address = Address::repeat_byte(0x4b);
    const TOKEN: Address = Address::repeat_byte(0x20);
    const NOW: u64 = 1_000;
    const SPENT: Spent = Spent {
        account: ACCOUNT,
        key: KEY,
        token: TOKEN,
    };

    fn key(revoked: bool, expiry: u64, remaining: u64, period_end: u64) -> Key {
        Key {
            info: KeyInfo {
                signatureType: SignatureType::Secp256k1,
                // `getKey` zeroes a revoked key's id.
                keyId: if revoked { Address::ZERO } else { KEY },
                expiry,
                enforceLimits: true,
                isRevoked: revoked,
            },
            limit: getRemainingLimitWithPeriodReturn {
                remaining: U256::from(remaining),
                periodEnd: period_end,
            },
        }
    }

    fn keys(key: Option<Key>) -> Keys {
        Keys {
            keychain: ACCOUNT_KEYCHAIN_ADDRESS,
            timestamp: NOW,
            of: key.into_iter().map(|key| (SPENT, key)).collect(),
        }
    }

    fn spend(amount: u64) -> AccessKeySpend {
        AccessKeySpend {
            account: ACCOUNT,
            publicKey: KEY,
            token: TOKEN,
            amount: U256::from(amount),
            remainingLimit: U256::ZERO,
        }
    }

    /// The (evaluated, fired) counts of each keychain check on a step whose events are `effects`'
    /// and whose key was `pre` before it.
    fn judge(pre: Option<Key>, effects: Effects<Ran>) -> [(u64, u64); 3] {
        let mut report = Report::default();
        let step = KeyStep::new(keys(pre), keys(None), effects);
        report.run(CHECKS, &step, Some(&TempoHardfork::T14));
        [REVOKED, EXPIRED, SPEND_LIMIT].map(|id| {
            report
                .counts
                .get(id)
                .map_or((0, 0), |c| (c.evaluated, c.fired))
        })
    }

    fn effects() -> Effects<Ran> {
        Effects {
            changes: Vec::new(),
            logs: Vec::new(),
            calls: None,
            ran: Ran::PreBlock,
        }
    }

    fn spent(amounts: &[u64]) -> Effects<Ran> {
        amounts.iter().fold(effects(), |effects, &amount| {
            effects.event(ACCOUNT_KEYCHAIN_ADDRESS, &spend(amount))
        })
    }

    #[test]
    fn a_live_key_spending_within_its_limit_holds() {
        let held = [(1, 0); 3];
        assert_eq!(
            judge(Some(key(false, NOW + 1, 10, 0)), spent(&[4, 6])),
            held
        );
    }

    #[test]
    fn a_step_spending_past_the_limit_its_key_had_before_it_breaks_spend_limit() {
        assert_eq!(
            judge(Some(key(false, NOW + 1, 10, 0)), spent(&[4, 7])),
            [(1, 0), (1, 0), (1, 1)]
        );
    }

    #[test]
    fn a_revoked_or_expired_key_spending_breaks_its_check() {
        assert_eq!(
            judge(Some(key(true, NOW + 1, 10, 0)), spent(&[1]))[0],
            (1, 1)
        );
        assert_eq!(judge(Some(key(false, NOW, 10, 0)), spent(&[1]))[1], (1, 1));
    }

    #[test]
    fn a_limit_the_step_refilled_or_updated_or_a_key_unknown_before_it_is_not_judged() {
        let past = judge(Some(key(false, NOW + 1, 0, NOW)), spent(&[5]));
        assert_eq!(past[2], (1, 0), "a period that ended refills the limit");
        let updated = spent(&[5]).event(
            ACCOUNT_KEYCHAIN_ADDRESS,
            &SpendingLimitUpdated {
                account: ACCOUNT,
                publicKey: KEY,
                token: TOKEN,
                newLimit: U256::from(5),
            },
        );
        assert_eq!(judge(Some(key(false, NOW + 1, 0, 0)), updated)[2], (1, 0));
        assert_eq!(judge(None, spent(&[5])), [(0, 0); 3]);
    }
}
