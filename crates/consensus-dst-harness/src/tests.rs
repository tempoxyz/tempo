use std::fmt::Write as _;

use tempo_consensus::dst::executor;

/// Pseudo-random inputs of varying length; the same `seed` always yields the same input.
fn input(seed: u64) -> Vec<u8> {
    let mut state = seed.wrapping_mul(0x9e37_79b9_7f4a_7c15);
    let mut next = move || {
        state = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut word = state;
        word = (word ^ (word >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        word = (word ^ (word >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        word ^ (word >> 31)
    };
    let len = 16 + usize::try_from(next() % 496).unwrap();
    (0..len).map(|_| next().to_le_bytes()[0]).collect()
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().fold(String::new(), |mut out, byte| {
        write!(out, "{byte:02x}").unwrap();
        out
    })
}

#[test]
fn reports_are_deterministic() {
    for seed in 0..50 {
        let input = input(seed);
        let first = executor::run(&input);
        assert!(!first.auditor_digest.is_empty(), "input {}", hex(&input));
        assert_eq!(first, executor::run(&input), "input {}", hex(&input));
    }
}

#[test]
fn random_scenarios_keep_every_guarantee() {
    let failures: Vec<String> = (1_000..1_300)
        .filter_map(|seed| {
            let input = input(seed);
            let report = executor::run(&input);
            (!report.violations.is_empty())
                .then(|| format!("{}: {:?}", hex(&input), report.violations))
        })
        .collect();
    assert!(failures.is_empty(), "{failures:#?}");
}

#[test]
fn empty_input_runs_an_idle_scenario() {
    let report = executor::run(&[]);
    assert_eq!(report.violations, vec![]);
    assert_eq!(report.ops_decoded, 0);
    assert_eq!(report.heights.last_reported, Some(0));
}

#[test]
fn readiness_retries_reaffirm_execution_finality_above_the_floor() {
    // Three SYNCING responses followed by readiness, then two re-deliveries.
    let report = executor::run(&[4, 4, 4, 0, 2, 5, 48, 0]);
    assert_eq!(report.violations, vec![]);
    assert_eq!(report.features.forkchoice_updates, 5);
    assert_eq!(report.heights.last_reported, Some(4));
}

#[test]
fn idle_actor_reaches_the_rejecting_forkchoice_on_its_heartbeat() {
    // Let readiness succeed first so the rejection requires a new call.
    let report = executor::run(&[0, 0, 0, 0, 0, 1, 0, 2, 2, 63, 0xfa]);
    assert_eq!(report.violations, vec![]);
    assert_eq!(report.features.forkchoice_updates, 2);
    assert!(report.features.actor_exited);
}

#[test]
fn rejecting_an_already_held_forkchoice_stops_the_actor() {
    let report = executor::run(&[0, 0, 0, 0, 0, 5, 0, 3, 52, 1, 3, 63, 0xfa]);
    assert_eq!(report.violations, vec![]);
    assert!(report.features.actor_exited);
    assert!(report.features.fatal_fault_injected);
    assert_eq!(report.features.forkchoice_updates, 1);
}

#[test]
fn a_failed_fetch_closes_both_joined_requests_but_not_a_later_retry() {
    // Drop the fetch for block one, then verify the same child again.
    let report = executor::run(&[
        0, 0, 0, 0, 0, 5, 1, 8, 8, 8, 30, 1, 30, 1, 3, 51, 255, 3, 30, 1,
    ]);
    assert_eq!(report.violations, vec![]);
    assert_eq!(report.features.dropped_verifications, 2);
    assert_eq!(report.features.accepted_verifications, 1);
}

#[test]
fn finality_releases_a_held_verification_but_not_its_child() {
    // Finish the startup forkchoice before holding the engine.
    let report = executor::run(&[
        0, 0, 0, 0, 0, 5, 1, 9, 3, 8, 8, 52, 1, 30, 0, 30, 1, 3, 20, 0, 3,
    ]);
    assert_eq!(report.violations, vec![]);
    assert_eq!(report.features.dropped_verifications, 1);
    assert_eq!(report.features.accepted_verifications, 1);
}
