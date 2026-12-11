//! 2D nonce manager and expiring nonce invariants: per-lane monotonicity and event matching,
//! reserved protocol (0) and expiring (`U256::MAX`) key rules, expiring nonce window and ring
//! buffer bounds, and `getNonce` view consistency.

use std::collections::{BTreeMap, BTreeSet};

use alloy_primitives::{Address, B256, Log, U256};
use alloy_sol_types::SolEventInterface;
use tempo_precompiles::nonce::NonceManager;
use tempo_primitives::transaction::TEMPO_EXPIRING_NONCE_KEY;

pub use tempo_contracts::precompiles::{
    INonce::{self, INonceEvents},
    NONCE_PRECOMPILE_ADDRESS,
};

use crate::{
    TempoHardfork,
    model::{Reader, Scope, around},
    storage::{Change, Changed, Diff},
};

mod checks;
pub mod probe;

pub use checks::{CHECKS, EXPIRING_RING, EXPIRING_WINDOW, MONOTONIC, RESERVED_KEYS};

/// Counter of nonce manager view or probe reads that failed unexpectedly.
pub const VIEW: &str = "TEMPO-NONCE-VIEW";

const MAX_PROBED_LANES: usize = 16;

/// Large non-reserved 2D nonce key probed on every snapshot and step (`U256::MAX - 1`).
pub(crate) const LARGE_NONCE_KEY: U256 =
    U256::from_limbs([u64::MAX - 1, u64::MAX, u64::MAX, u64::MAX]);

/// Checks nonce manager storage diffs, events, and `getNonce` view probes.
pub(crate) fn check<R: Reader>(reader: &mut R, scope: &Scope<'_>) {
    if let Some(diff) = scope.diff {
        let timestamp = scope.timestamp.saturating_to::<u64>();
        if let Some(flows) = Flows::read(reader, diff, timestamp) {
            let at = probe_at_step(reader, &flows);
            reader.run(CHECKS, &flows);
            reader.probe::<probe::NonceProbe>(&at, NONCE_PRECOMPILE_ADDRESS, VIEW);
        }
        return;
    }

    if !(scope.selected)(&NONCE_PRECOMPILE_ADDRESS) {
        return;
    }
    let at = probe_at_snapshot(reader);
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
        for event in nonce_events(diff.logs_from(NONCE_PRECOMPILE_ADDRESS)) {
            match event {
                INonceEvents::NonceIncremented(e) => {
                    lane_events
                        .entry((e.account, e.nonceKey))
                        .or_default()
                        .push(e.newNonce);
                }
            }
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
        let mut lanes = Vec::with_capacity(all_keys.len());
        for (account, nonce_key) in all_keys {
            let nonce = lane_changes
                .remove(&(account, nonce_key))
                .or_else(|| around(reader, diff, &manager.nonces[account][nonce_key]));
            let events = lane_events
                .remove(&(account, nonce_key))
                .unwrap_or_default();
            lanes.push(LaneFlow {
                account,
                nonce_key,
                nonce,
                events,
            });
        }

        let tx = diff.ran.tx();
        Some(Self {
            is_tx: tx.is_some(),
            tx_success: tx.is_some_and(|t| t.success),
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

fn nonce_events<'a>(
    logs: impl Iterator<Item = &'a Log> + 'a,
) -> impl Iterator<Item = INonceEvents> + 'a {
    logs.filter_map(|log| INonceEvents::decode_log(log).ok().map(|e| e.data))
}

fn probe_at_step<R: Reader>(reader: &mut R, flows: &Flows) -> probe::At {
    let manager = NonceManager::new();
    let mut seen = BTreeSet::new();
    let mut lanes = Vec::new();

    for lane in &flows.lanes {
        if lanes.len() >= MAX_PROBED_LANES {
            break;
        }
        if lane.nonce_key.is_zero() || lane.nonce_key == TEMPO_EXPIRING_NONCE_KEY {
            continue;
        }
        if seen.insert((lane.account, lane.nonce_key)) {
            let stored = lane
                .nonce
                .map(|c| c.after)
                .or_else(|| reader.read(&manager.nonces[lane.account][lane.nonce_key]));
            lanes.push(probe::TargetLane {
                account: lane.account,
                nonce_key: lane.nonce_key,
                stored,
            });
        }
    }

    let probe_account = flows
        .lanes
        .first()
        .map_or(probe::PROBE_ACCOUNT, |lane| lane.account);
    if lanes.len() < MAX_PROBED_LANES && seen.insert((probe_account, LARGE_NONCE_KEY)) {
        let stored = reader.read(&manager.nonces[probe_account][LARGE_NONCE_KEY]);
        lanes.push(probe::TargetLane {
            account: probe_account,
            nonce_key: LARGE_NONCE_KEY,
            stored,
        });
    }

    let expiring_stored = reader.read(&manager.nonces[probe_account][TEMPO_EXPIRING_NONCE_KEY]);
    probe::At {
        probe_account,
        expiring_stored,
        lanes,
    }
}

fn probe_at_snapshot<R: Reader>(reader: &mut R) -> probe::At {
    let manager = NonceManager::new();
    let probe_account = probe::PROBE_ACCOUNT;
    let large_stored = reader.read(&manager.nonces[probe_account][LARGE_NONCE_KEY]);
    let expiring_stored = reader.read(&manager.nonces[probe_account][TEMPO_EXPIRING_NONCE_KEY]);
    probe::At {
        probe_account,
        expiring_stored,
        lanes: vec![probe::TargetLane {
            account: probe_account,
            nonce_key: LARGE_NONCE_KEY,
            stored: large_stored,
        }],
    }
}

#[cfg(test)]
mod tests {
    use test_case::test_case;

    use super::*;
    use crate::Report;

    fn fired(flows: &Flows, hardfork: TempoHardfork) -> Vec<String> {
        let mut report = Report::default();
        report.run(CHECKS, flows, Some(&hardfork));
        report
            .violations
            .into_iter()
            .map(|v| v.id.into_owned())
            .collect()
    }

    fn flow_with_lanes(spec: TempoHardfork, lanes: Vec<LaneFlow>) -> Flows {
        Flows {
            is_tx: true,
            tx_success: true,
            timestamp: 1_000,
            spec,
            lanes,
            expiring_seen: Vec::new(),
            ring_ptr: None,
        }
    }

    #[test_case(2, 4, vec![3, 4], vec![] ; "sequential_increment_holds")]
    #[test_case(5, 4, vec![4], vec![MONOTONIC] ; "decrease_breaks")]
    #[test_case(u64::MAX, 0, vec![0], vec![MONOTONIC] ; "wrap_breaks")]
    #[test_case(0, 1, vec![], vec![MONOTONIC] ; "missing_event_breaks")]
    #[test_case(u64::MAX, u64::MAX, vec![0], vec![MONOTONIC] ; "spurious_event_at_max_breaks")]
    fn monotonic_enforces_sequential_increments(
        before: u64,
        after: u64,
        events: Vec<u64>,
        expected: Vec<&str>,
    ) {
        let flow = flow_with_lanes(
            TempoHardfork::T14,
            vec![LaneFlow {
                account: Address::repeat_byte(0x11),
                nonce_key: U256::from(7),
                nonce: Some(Change { before, after }),
                events,
            }],
        );
        assert_eq!(fired(&flow, TempoHardfork::T14), expected);
    }

    #[test_case(TempoHardfork::Genesis, U256::ZERO, vec![RESERVED_KEYS] ; "genesis_protocol_key")]
    #[test_case(TempoHardfork::Genesis, TEMPO_EXPIRING_NONCE_KEY, vec![] ; "genesis_max_key_is_regular_2d_lane")]
    #[test_case(TempoHardfork::T0, TEMPO_EXPIRING_NONCE_KEY, vec![] ; "t0_max_key_is_regular_2d_lane")]
    #[test_case(TempoHardfork::T1, TEMPO_EXPIRING_NONCE_KEY, vec![RESERVED_KEYS] ; "t1_expiring_key_reserved")]
    #[test_case(TempoHardfork::T14, U256::ZERO, vec![RESERVED_KEYS] ; "t14_protocol_key")]
    #[test_case(TempoHardfork::T14, TEMPO_EXPIRING_NONCE_KEY, vec![RESERVED_KEYS] ; "t14_expiring_key_reserved")]
    fn reserved_keys_respects_fork_gate(spec: TempoHardfork, key: U256, expected: Vec<&str>) {
        let flow = flow_with_lanes(
            spec,
            vec![LaneFlow {
                account: Address::repeat_byte(0x22),
                nonce_key: key,
                nonce: Some(Change {
                    before: 0,
                    after: 1,
                }),
                events: vec![1],
            }],
        );
        assert_eq!(fired(&flow, spec), expected);
    }

    #[test_case(0, 1_300, vec![] ; "valid_window_holds")]
    #[test_case(1_100, 1_200, vec![EXPIRING_WINDOW] ; "replay_unexpired_breaks")]
    #[test_case(0, 1_301, vec![EXPIRING_WINDOW] ; "expiry_past_max_window_breaks")]
    #[test_case(1_050, 0, vec![EXPIRING_WINDOW] ; "evict_unexpired_breaks")]
    fn expiring_window_enforces_bounds(before: u64, after: u64, expected: Vec<&str>) {
        let flow = Flows {
            is_tx: true,
            tx_success: true,
            timestamp: 1_000,
            spec: TempoHardfork::T14,
            lanes: Vec::new(),
            expiring_seen: vec![ExpiringSeenFlow {
                hash: B256::repeat_byte(0xAA),
                expiry: Change { before, after },
            }],
            ring_ptr: Some(Change {
                before: 0,
                after: 1,
            }),
        };
        assert_eq!(fired(&flow, TempoHardfork::T14), expected);
    }

    #[test_case(1, vec![] ; "in_bounds_ring_ptr_holds")]
    #[test_case(TempoHardfork::T14.expiring_nonce_set_capacity(), vec![EXPIRING_RING] ; "ring_ptr_at_capacity_breaks")]
    fn expiring_ring_enforces_capacity(after: u32, expected: Vec<&str>) {
        let flow = Flows {
            is_tx: true,
            tx_success: true,
            timestamp: 1_000,
            spec: TempoHardfork::T14,
            lanes: Vec::new(),
            expiring_seen: Vec::new(),
            ring_ptr: Some(Change { before: 0, after }),
        };
        assert_eq!(fired(&flow, TempoHardfork::T14), expected);
    }
}
