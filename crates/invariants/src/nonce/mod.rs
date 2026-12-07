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

    fn flow_with_lanes(lanes: Vec<LaneFlow>) -> Flows {
        Flows {
            is_tx: true,
            tx_success: true,
            timestamp: 1_000,
            spec: TempoHardfork::T14,
            lanes,
            expiring_seen: Vec::new(),
            ring_ptr: None,
        }
    }

    #[test]
    fn monotonic_accepts_sequential_increments_and_rejects_decreases_or_mismatches() {
        let account = Address::repeat_byte(0x11);
        let key = U256::from(7);

        let ok = flow_with_lanes(vec![LaneFlow {
            account,
            nonce_key: key,
            nonce: Some(Change {
                before: 2,
                after: 4,
            }),
            events: vec![3, 4],
        }]);
        assert!(fired(&ok, TempoHardfork::T14).is_empty());

        let decreased = flow_with_lanes(vec![LaneFlow {
            account,
            nonce_key: key,
            nonce: Some(Change {
                before: 5,
                after: 4,
            }),
            events: vec![4],
        }]);
        assert!(
            fired(&decreased, TempoHardfork::T14)
                .iter()
                .any(|id| id == MONOTONIC)
        );

        let wrapped = flow_with_lanes(vec![LaneFlow {
            account,
            nonce_key: key,
            nonce: Some(Change {
                before: u64::MAX,
                after: 0,
            }),
            events: vec![0],
        }]);
        assert!(
            fired(&wrapped, TempoHardfork::T14)
                .iter()
                .any(|id| id == MONOTONIC)
        );

        let stray_write = flow_with_lanes(vec![LaneFlow {
            account,
            nonce_key: key,
            nonce: Some(Change {
                before: 0,
                after: 1,
            }),
            events: Vec::new(),
        }]);
        assert!(
            fired(&stray_write, TempoHardfork::T14)
                .iter()
                .any(|id| id == MONOTONIC)
        );
    }

    #[test]
    fn reserved_keys_rejects_protocol_and_expiring_keys() {
        let account = Address::repeat_byte(0x22);
        for key in [U256::ZERO, TEMPO_EXPIRING_NONCE_KEY] {
            let bad = flow_with_lanes(vec![LaneFlow {
                account,
                nonce_key: key,
                nonce: Some(Change {
                    before: 0,
                    after: 1,
                }),
                events: vec![1],
            }]);
            assert!(
                fired(&bad, TempoHardfork::T14)
                    .iter()
                    .any(|id| id == RESERVED_KEYS),
                "expected {RESERVED_KEYS} to fail for key {key}"
            );
        }
    }

    #[test]
    fn expiring_window_and_ring_enforce_bounds() {
        let hash = B256::repeat_byte(0xAA);
        let good = Flows {
            is_tx: true,
            tx_success: true,
            timestamp: 1_000,
            spec: TempoHardfork::T14,
            lanes: Vec::new(),
            expiring_seen: vec![ExpiringSeenFlow {
                hash,
                expiry: Change {
                    before: 0,
                    after: 1_300,
                },
            }],
            ring_ptr: Some(Change {
                before: 0,
                after: 1,
            }),
        };
        assert!(fired(&good, TempoHardfork::T14).is_empty());

        let replay = Flows {
            expiring_seen: vec![ExpiringSeenFlow {
                hash,
                expiry: Change {
                    before: 1_100,
                    after: 1_200,
                },
            }],
            ..good.clone()
        };
        assert!(
            fired(&replay, TempoHardfork::T14)
                .iter()
                .any(|id| id == EXPIRING_WINDOW)
        );

        let too_far = Flows {
            expiring_seen: vec![ExpiringSeenFlow {
                hash,
                expiry: Change {
                    before: 0,
                    after: 1_301,
                },
            }],
            ..good.clone()
        };
        assert!(
            fired(&too_far, TempoHardfork::T14)
                .iter()
                .any(|id| id == EXPIRING_WINDOW)
        );

        let bad_evict = Flows {
            expiring_seen: vec![ExpiringSeenFlow {
                hash,
                expiry: Change {
                    before: 1_050,
                    after: 0,
                },
            }],
            ..good.clone()
        };
        assert!(
            fired(&bad_evict, TempoHardfork::T14)
                .iter()
                .any(|id| id == EXPIRING_WINDOW)
        );

        let bad_ptr = Flows {
            expiring_seen: Vec::new(),
            ring_ptr: Some(Change {
                before: 0,
                after: TempoHardfork::T14.expiring_nonce_set_capacity(),
            }),
            ..good
        };
        assert!(
            fired(&bad_ptr, TempoHardfork::T14)
                .iter()
                .any(|id| id == EXPIRING_RING)
        );
    }
}
