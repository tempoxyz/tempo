//! 2D nonce manager and expiring nonce invariants: per-lane monotonicity and event matching,
//! reserved protocol (0) and expiring (`U256::MAX`) key rules, expiring nonce window and ring
//! buffer bounds, and `getNonce` view consistency.

use std::collections::{BTreeMap, BTreeSet};

use alloy_primitives::{Address, B256, U256};
use tempo_contracts::precompiles::{INonce::NonceIncremented, NONCE_PRECOMPILE_ADDRESS};
use tempo_precompiles::nonce::NonceManager;
use tempo_primitives::transaction::TEMPO_EXPIRING_NONCE_KEY;

use crate::{
    Change, TempoHardfork,
    model::{Reader, Scope, around},
    storage::{Changed, Diff},
};

mod checks;
pub mod probe;

pub use checks::{CHECKS, EXPIRING_RING, EXPIRING_WINDOW, MONOTONIC, RESERVED_KEYS};

/// Counter of nonce manager view or probe reads that failed unexpectedly.
pub const VIEW: &str = "TEMPO-NONCE-VIEW";

const MAX_PROBED_LANES: usize = 16;

/// Large non-reserved 2D nonce key probed on every snapshot and step (`U256::MAX - 1`).
const LARGE_NONCE_KEY: U256 = U256::from_limbs([u64::MAX - 1, u64::MAX, u64::MAX, u64::MAX]);

/// Checks nonce manager storage diffs, events, and `getNonce` view probes.
pub(crate) fn check<R: Reader>(reader: &mut R, scope: &Scope<'_>) {
    if let Some(diff) = scope.diff {
        let timestamp = scope.block.timestamp;
        if let Some(flows) = Flows::read(reader, diff, timestamp) {
            let at = probe_at(reader, &flows.lanes);
            reader.run(CHECKS, &flows);
            reader.probe::<probe::NonceProbe>(&at, NONCE_PRECOMPILE_ADDRESS, VIEW);
        }
        return;
    }

    if !(scope.selected)(&NONCE_PRECOMPILE_ADDRESS) {
        return;
    }
    let at = probe_at(reader, &[]);
    reader.probe::<probe::NonceProbe>(&at, NONCE_PRECOMPILE_ADDRESS, VIEW);
}

/// What a step changed in the nonce manager's 2D lanes, expiring nonce set, and events.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Flows {
    is_tx: bool,
    tx_success: bool,
    timestamp: u64,
    spec: TempoHardfork,
    lanes: Vec<LaneFlow>,
    expiring_seen: Vec<ExpiringSeenFlow>,
    ring_ptr: Option<Change<u32>>,
}

impl Flows {
    /// Reads the nonce manager's storage diff and `NonceIncremented` logs, returning `None` when
    /// the step did not touch the precompile.
    fn read<R: Reader>(reader: &mut R, diff: &Diff, timestamp: u64) -> Option<Self> {
        let has_writes = diff.contracts().any(|c| c == NONCE_PRECOMPILE_ADDRESS);
        let has_logs = diff.logs_from(NONCE_PRECOMPILE_ADDRESS).next().is_some();
        if !has_writes && !has_logs {
            return None;
        }

        let manager = NonceManager::new();
        let mut lane_changes: BTreeMap<(Address, U256), Change<u64>> = BTreeMap::new();
        for (account, keys) in manager.nonces.changed(diff) {
            for (nonce_key, slot) in keys.changed(diff) {
                if let Some(change) = slot.changed(diff) {
                    lane_changes.insert((account, nonce_key), change);
                }
            }
        }

        let mut lane_events: BTreeMap<(Address, U256), Vec<u64>> = BTreeMap::new();
        for e in diff.events::<NonceIncremented>(NONCE_PRECOMPILE_ADDRESS) {
            lane_events
                .entry((e.account, e.nonceKey))
                .or_default()
                .push(e.newNonce);
        }

        let expiring_seen: Vec<ExpiringSeenFlow> = manager
            .expiring_nonce_seen
            .changed(diff)
            .into_iter()
            .filter_map(|(hash, slot)| {
                slot.changed(diff)
                    .map(|expiry| ExpiringSeenFlow { hash, expiry })
            })
            .collect();

        let ring_ptr = manager.expiring_nonce_ring_ptr.changed(diff);

        if lane_changes.is_empty()
            && lane_events.is_empty()
            && expiring_seen.is_empty()
            && ring_ptr.is_none()
        {
            return None;
        }

        let all_keys: BTreeSet<(Address, U256)> = lane_changes
            .keys()
            .copied()
            .chain(lane_events.keys().copied())
            .collect();
        let lanes = all_keys
            .into_iter()
            .map(|(account, nonce_key)| LaneFlow {
                account,
                nonce_key,
                nonce: lane_changes
                    .remove(&(account, nonce_key))
                    .or_else(|| around(reader, diff, &manager.nonces[account][nonce_key])),
                events: lane_events
                    .remove(&(account, nonce_key))
                    .unwrap_or_default(),
            })
            .collect();

        let tx = diff.ran.tx();
        Some(Self {
            is_tx: tx.is_some(),
            tx_success: tx.is_some_and(|t| t.success()),
            timestamp,
            spec: reader.spec(),
            lanes,
            expiring_seen,
            ring_ptr,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct LaneFlow {
    account: Address,
    nonce_key: U256,
    nonce: Option<Change<u64>>,
    events: Vec<u64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ExpiringSeenFlow {
    hash: B256,
    expiry: Change<u64>,
}

/// Picks the non-reserved lanes a step changed plus a large key on their first account, and the
/// account's reserved keys, so every probe runs at least once.
fn probe_at<R: Reader>(reader: &mut R, lane_flows: &[LaneFlow]) -> probe::At {
    let manager = NonceManager::new();
    let mut lanes: Vec<_> = lane_flows
        .iter()
        .filter(|lane| !lane.nonce_key.is_zero() && lane.nonce_key != TEMPO_EXPIRING_NONCE_KEY)
        .take(MAX_PROBED_LANES)
        .map(|lane| probe::TargetLane {
            account: lane.account,
            nonce_key: lane.nonce_key,
            stored: lane
                .nonce
                .map(|c| c.after)
                .or_else(|| reader.read(&manager.nonces[lane.account][lane.nonce_key])),
        })
        .collect();

    let probe_account = lane_flows
        .first()
        .map_or(probe::PROBE_ACCOUNT, |lane| lane.account);
    if lanes.len() < MAX_PROBED_LANES
        && !lanes
            .iter()
            .any(|lane| (lane.account, lane.nonce_key) == (probe_account, LARGE_NONCE_KEY))
    {
        lanes.push(probe::TargetLane {
            account: probe_account,
            nonce_key: LARGE_NONCE_KEY,
            stored: reader.read(&manager.nonces[probe_account][LARGE_NONCE_KEY]),
        });
    }

    probe::At {
        probe_account,
        expiring_stored: reader.read(&manager.nonces[probe_account][TEMPO_EXPIRING_NONCE_KEY]),
        lanes,
    }
}

#[cfg(test)]
mod tests {
    use test_case::test_case;

    use super::*;
    use crate::{MIN_INV_HARDFORK, Report};

    fn fired(flows: &Flows) -> Vec<String> {
        let mut report = Report::default();
        report.run(CHECKS, flows, Some(&flows.spec));
        report
            .violations
            .into_iter()
            .map(|v| v.id.into_owned())
            .collect()
    }

    fn flows() -> Flows {
        Flows {
            is_tx: true,
            tx_success: true,
            timestamp: 1_000,
            spec: MIN_INV_HARDFORK,
            lanes: Vec::new(),
            expiring_seen: Vec::new(),
            ring_ptr: None,
        }
    }

    #[test_case(U256::from(7), 2, 4, vec![3, 4], vec![] ; "sequential_increment_holds")]
    #[test_case(U256::from(7), 5, 4, vec![4], vec![MONOTONIC] ; "decrease_breaks")]
    #[test_case(U256::from(7), u64::MAX, 0, vec![0], vec![MONOTONIC] ; "wrap_breaks")]
    #[test_case(U256::from(7), 0, 1, vec![], vec![MONOTONIC] ; "missing_event_breaks")]
    #[test_case(U256::from(7), u64::MAX, u64::MAX, vec![0], vec![MONOTONIC] ; "spurious_event_at_max_breaks")]
    #[test_case(U256::ZERO, 0, 1, vec![1], vec![RESERVED_KEYS] ; "protocol_key_breaks")]
    #[test_case(TEMPO_EXPIRING_NONCE_KEY, 0, 1, vec![1], vec![RESERVED_KEYS] ; "expiring_key_breaks")]
    fn lane_writes_are_monotonic_and_avoid_reserved_keys(
        nonce_key: U256,
        before: u64,
        after: u64,
        events: Vec<u64>,
        expected: Vec<&str>,
    ) {
        let flows = Flows {
            lanes: vec![LaneFlow {
                account: Address::repeat_byte(0x11),
                nonce_key,
                nonce: Some(Change { before, after }),
                events,
            }],
            ..flows()
        };
        assert_eq!(fired(&flows), expected);
    }

    #[test_case(0, 1_300, vec![] ; "valid_window_holds")]
    #[test_case(1_100, 1_200, vec![EXPIRING_WINDOW] ; "replay_unexpired_breaks")]
    #[test_case(0, 1_301, vec![EXPIRING_WINDOW] ; "expiry_past_max_window_breaks")]
    #[test_case(1_050, 0, vec![EXPIRING_WINDOW] ; "evict_unexpired_breaks")]
    fn expiring_window_enforces_bounds(before: u64, after: u64, expected: Vec<&str>) {
        let flows = Flows {
            expiring_seen: vec![ExpiringSeenFlow {
                hash: B256::repeat_byte(0xAA),
                expiry: Change { before, after },
            }],
            ring_ptr: Some(Change {
                before: 0,
                after: 1,
            }),
            ..flows()
        };
        assert_eq!(fired(&flows), expected);
    }

    #[test_case(1, vec![] ; "in_bounds_ring_ptr_holds")]
    #[test_case(MIN_INV_HARDFORK.expiring_nonce_set_capacity(), vec![EXPIRING_RING] ; "ring_ptr_at_capacity_breaks")]
    fn expiring_ring_enforces_capacity(after: u32, expected: Vec<&str>) {
        let flows = Flows {
            ring_ptr: Some(Change { before: 0, after }),
            ..flows()
        };
        assert_eq!(fired(&flows), expected);
    }
}
