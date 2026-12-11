//! Storage-diff and event invariants for the 2D nonce manager and expiring nonces.

use std::fmt;

use invariants_core::{check, ensure};
use tempo_primitives::transaction::TEMPO_EXPIRING_NONCE_KEY;

use super::{ExpiringSeenFlow, Flows, LaneFlow};
use crate::{Check, Checked, TempoHardfork, Verdict};

pub const MONOTONIC: &str = "TEMPO-NONCE-MONOTONIC";
pub const RESERVED_KEYS: &str = "TEMPO-NONCE-RESERVED-KEYS";
pub const EXPIRING_WINDOW: &str = "TEMPO-NONCE-EXPIRING-WINDOW";
pub const EXPIRING_RING: &str = "TEMPO-NONCE-EXPIRING-RING";

/// Checks over a step's writes and events on the nonce manager precompile.
pub const CHECKS: &[Check<Flows>] = &[
    check! {
        id: MONOTONIC,
        doc: "Every 2D nonce increases monotonically without wrapping, and on transaction steps matches its `NonceIncremented` events one increment at a time.",
        covers: [
            "TEMPO-NON1",
            "TEMPO-NON2",
            "TEMPO-NON5",
            "TEMPO-NON6",
            "TEMPO-NON7",
            "TEMPO-NON8",
            "TEMPO-NON9",
        ],
        over: |f: &Flows| f.lanes.iter(),
        judge: |f, lane| {
            let change = lane.nonce?;
            if change.before == change.after && lane.events.is_empty() {
                return None;
            }
            if change.after < change.before {
                return Some(Verdict::Broken(format!(
                    "nonce decreased: {} -> {}",
                    change.before, change.after
                )));
            }
            if !f.is_tx {
                return Some(Verdict::Holds);
            }
            let delta = change.after - change.before;
            // A reverted transaction drops execution logs even when the pre-execution nonce bump commits.
            if !f.tx_success && lane.events.is_empty() && delta == 1 {
                return Some(Verdict::Holds);
            }
            if delta == 0 {
                return Some(Verdict::Broken(format!(
                    "nonce {} unchanged but emitted NonceIncremented events {:?}",
                    change.before, lane.events
                )));
            }
            let expected = (change.before + 1)..=change.after;
            ensure!(
                lane.events.len() as u64 == delta && lane.events.iter().copied().eq(expected),
                "nonce {} -> {} expects {delta} sequential NonceIncremented events from {}, got {:?}",
                change.before,
                change.after,
                change.before + 1,
                lane.events
            )
        },
    },
    check! {
        id: RESERVED_KEYS,
        doc: "Protocol nonce key 0 (and from T1, the expiring nonce key `U256::MAX`) are never stored or incremented in `NonceManager.nonces`.",
        covers: ["TEMPO-NON10", "TEMPO-NON11"],
        over: |f: &Flows| f.lanes.iter(),
        judge: |f, lane| {
            let touched =
                lane.nonce.is_some_and(|c| c.before != c.after) || !lane.events.is_empty();
            if !touched {
                return None;
            }
            if lane.nonce_key.is_zero() {
                return Some(Verdict::Broken(
                    "protocol nonce key 0 was written or emitted in NonceManager".to_string(),
                ));
            }
            if f.spec.is_t1() && lane.nonce_key == TEMPO_EXPIRING_NONCE_KEY {
                return Some(Verdict::Broken(
                    "expiring nonce key (U256::MAX) was written or emitted in NonceManager.nonces"
                        .to_string(),
                ));
            }
            Some(Verdict::Holds)
        },
    },
    check! {
        id: EXPIRING_WINDOW,
        doc: "Each expiring nonce entry written to `expiring_nonce_seen` replaces only an absent or expired entry and expires within `(now, now + expiring_nonce_max_expiry_secs]`, and any cleared entry was already expired.",
        since: TempoHardfork::T1,
        over: |f: &Flows| f.expiring_seen.iter(),
        judge: |f, entry| {
            let c = entry.expiry;
            if c.before == c.after {
                return None;
            }
            if c.after == 0 {
                return ensure!(
                    c.before <= f.timestamp,
                    "evicted unexpired expiring nonce (valid_before {}, now {})",
                    c.before,
                    f.timestamp
                );
            }
            if c.before != 0 && c.before > f.timestamp {
                return Some(Verdict::Broken(format!(
                    "replayed unexpired expiring nonce (existing valid_before {}, new {}, now {})",
                    c.before, c.after, f.timestamp
                )));
            }
            let max_expiry = f
                .timestamp
                .saturating_add(f.spec.expiring_nonce_max_expiry_secs());
            ensure!(
                c.after > f.timestamp && c.after <= max_expiry,
                "expiring nonce valid_before {} outside ({}, {}]",
                c.after,
                f.timestamp,
                max_expiry
            )
        },
    },
    check! {
        id: EXPIRING_RING,
        doc: "The expiring nonce ring buffer pointer stays strictly below the active fork's ring capacity.",
        since: TempoHardfork::T1,
        judge: |f: &Flows| {
            let ptr = f.ring_ptr?;
            let capacity = f.spec.expiring_nonce_set_capacity();
            ensure!(
                ptr.after < capacity,
                "expiring_nonce_ring_ptr {} >= capacity {capacity}",
                ptr.after
            )
        },
    },
];

impl fmt::Display for Flows {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "nonce manager")
    }
}

impl fmt::Display for LaneFlow {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "nonce[{}, {}]", self.account, self.nonce_key)
    }
}

impl fmt::Display for ExpiringSeenFlow {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "expiring nonce {}", self.hash)
    }
}

impl Checked<TempoHardfork> for Flows {
    const CHECKS: &'static [Check<Self>] = CHECKS;
}
