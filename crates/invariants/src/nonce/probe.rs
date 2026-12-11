//! Read-only view probes against the nonce manager precompile on the state after a step.

use std::fmt;

use alloy_primitives::{Address, U256};
use invariants_core::{Outcome, Probe, Simulate, check, ensure, ensure_eq};
use tempo_contracts::precompiles::INonce::{INonceErrors, getNonceCall};
use tempo_primitives::transaction::TEMPO_EXPIRING_NONCE_KEY;

use super::NONCE_PRECOMPILE_ADDRESS;
use crate::{Batch, Check, Checked, ObserveError, TempoHardfork, Verdict};

pub const GET: &str = "TEMPO-NONCE-GET";
pub const PROTOCOL_KEY: &str = "TEMPO-NONCE-PROTOCOL-KEY";
pub const EXPIRING_KEY: &str = "TEMPO-NONCE-EXPIRING-KEY";

pub(super) const PROBE_ACCOUNT: Address = Address::repeat_byte(0x5c);

/// Probe inputs: sampled 2D nonce lanes plus an account to check reserved keys 0 and `U256::MAX`.
#[derive(Debug, Clone)]
pub struct At {
    pub(super) probe_account: Address,
    pub(super) expiring_stored: Option<u64>,
    pub(super) lanes: Vec<TargetLane>,
}

#[derive(Debug, Clone, Copy)]
pub(super) struct TargetLane {
    pub(super) account: Address,
    pub(super) nonce_key: U256,
    pub(super) stored: Option<u64>,
}

/// Observations from `INonce.getNonce` calls against the nonce manager precompile.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct NonceProbe {
    probe_account: Address,
    protocol_key: Option<Outcome>,
    expiring_stored: Option<u64>,
    expiring_key: Option<Outcome>,
    lanes: Vec<ProbedLane>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ProbedLane {
    account: Address,
    nonce_key: U256,
    stored: Option<u64>,
    view: Option<Outcome>,
}

impl Probe for NonceProbe {
    type At<'a> = &'a At;

    fn probe<V: Simulate>(views: &mut V, at: &At) -> Result<Self, ObserveError<V::Error>> {
        let mut batch = Batch::default();
        let h_protocol = batch.push(
            None,
            NONCE_PRECOMPILE_ADDRESS,
            &getNonceCall {
                account: at.probe_account,
                nonceKey: U256::ZERO,
            },
        );
        let h_expiring = batch.push(
            None,
            NONCE_PRECOMPILE_ADDRESS,
            &getNonceCall {
                account: at.probe_account,
                nonceKey: TEMPO_EXPIRING_NONCE_KEY,
            },
        );
        let lane_handles: Vec<_> = at
            .lanes
            .iter()
            .map(|lane| {
                let h = batch.push(
                    None,
                    NONCE_PRECOMPILE_ADDRESS,
                    &getNonceCall {
                        account: lane.account,
                        nonceKey: lane.nonce_key,
                    },
                );
                (*lane, h)
            })
            .collect();

        let answers = batch.run(views)?;
        let lanes = lane_handles
            .into_iter()
            .map(|(lane, h)| ProbedLane {
                account: lane.account,
                nonce_key: lane.nonce_key,
                stored: lane.stored,
                view: answers.outcome(&h).cloned(),
            })
            .collect();

        Ok(Self {
            probe_account: at.probe_account,
            protocol_key: answers.outcome(&h_protocol).cloned(),
            expiring_stored: at.expiring_stored,
            expiring_key: answers.outcome(&h_expiring).cloned(),
            lanes,
        })
    }
}

/// Checks over the nonce manager's read-only `getNonce` view responses.
pub const CHECKS: &[Check<NonceProbe>] = &[
    check! {
        id: GET,
        doc: "`getNonce(account, nonceKey)` returns the stored 2D nonce for touched lanes and large nonce keys.",
        covers: ["TEMPO-NON2", "TEMPO-NON3", "TEMPO-NON7"],
        over: |p: &NonceProbe| p.lanes.iter(),
        judge: |_, lane| {
            let (stored, view) = (lane.stored?, lane.view.as_ref()?);
            let Some(got) = view.returns::<getNonceCall>() else {
                return Some(Verdict::Broken(format!(
                    "getNonce reverted unexpectedly: {view:?}"
                )));
            };
            ensure_eq!(got, stored, "getNonce disagrees with stored nonce")
        },
    },
    check! {
        id: PROTOCOL_KEY,
        doc: "`getNonce(account, 0)` reverts with `ProtocolNonceNotSupported`.",
        covers: ["TEMPO-NON4"],
        judge: |p: &NonceProbe| {
            let outcome = p.protocol_key.as_ref()?;
            ensure!(
                matches!(
                    outcome.revert::<INonceErrors>(),
                    Some(INonceErrors::ProtocolNonceNotSupported(_))
                ),
                "getNonce({}, 0) did not revert with ProtocolNonceNotSupported: {outcome:?}",
                p.probe_account
            )
        },
    },
    check! {
        id: EXPIRING_KEY,
        doc: "`getNonce(account, U256::MAX)` succeeds and returns the stored value (0 when uninitialized).",
        covers: ["TEMPO-NON11"],
        judge: |p: &NonceProbe| {
            let (stored, outcome) = (p.expiring_stored?, p.expiring_key.as_ref()?);
            let Some(got) = outcome.returns::<getNonceCall>() else {
                return Some(Verdict::Broken(format!(
                    "getNonce({}, U256::MAX) reverted unexpectedly: {outcome:?}",
                    p.probe_account
                )));
            };
            ensure_eq!(
                got,
                stored,
                "getNonce({}, U256::MAX) disagrees with stored value",
                p.probe_account
            )
        },
    },
];

impl fmt::Display for NonceProbe {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "nonce manager")
    }
}

impl fmt::Display for ProbedLane {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "nonce[{}, {}]", self.account, self.nonce_key)
    }
}

impl Checked<TempoHardfork> for NonceProbe {
    const CHECKS: &'static [Check<Self>] = CHECKS;
}
