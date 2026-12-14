use std::fmt::Write as _;

use super::*;
use test_case::test_case;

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
fn stopped_head_is_reprobed_when_selected_again() {
    // Extend, arm ACCEPTED, select and serve the head, let the walk stop, then reselect.
    let report = executor::run(&[
        0, 0, 0, 0, 0, 5, 0, 8, 8, 0xbf, 0x30, 38, 1, 3, 48, 0, 3, 62, 3,
    ]);
    assert_eq!(report.violations, vec![]);
    assert_eq!(report.features.new_payloads, 2);
    assert_eq!(report.heights.execution_head, 1);
}

#[test]
fn accepted_without_execution_ends_only_the_current_verification() {
    let report = executor::run(&[0, 0, 0, 0, 0, 5, 0, 5, 8, 0xbf, 0x30, 31, 0, 3, 31, 0]);
    assert_eq!(report.violations, vec![]);
    assert_eq!(report.features.dropped_verifications, 1);
    assert_eq!(report.features.accepted_verifications, 1);
}

#[test]
fn convergence_retries_the_dropped_parent_subscription() {
    // Restart before healing can reselect the target and retry on the actor's behalf.
    let report = executor::run(&[
        0, 0, 0, 0, 0, 5, 1, 11, 8, 8, 38, 2, 3, 48, 0, 3, 0xbf, 0x34, 3, 48, 0, 3, 0xbf, 0x38,
    ]);
    assert_eq!(report.violations, vec![]);
    assert_eq!(report.features.ancestor_drops, 1);
    assert_eq!(report.features.marshal_fetches, 3);
    assert_eq!(report.heights.execution_head, 2);
}

#[test_case(0x35)]
#[test_case(0x36)]
#[test_case(0x37)]
fn restored_floor_must_be_canonical_before_skipping_an_update(fault: u8) {
    let report = executor::run(&[5, 5, 5, 0, 1, 0, 1, 1, 0xbf, fault]);
    assert_eq!(report.violations, vec![]);
    assert!(report.features.actor_exited);
    assert_eq!(report.features.forkchoice_updates, 1);
    assert_eq!(report.heights.last_reported, Some(1));
}

#[test]
fn malformed_build_is_not_a_source_for_delivery() {
    let report = executor::run(&[0, 0, 0, 0, 0, 5, 1, 4, 41, 0, 3, 0xbf, 0x32, 5]);
    assert_eq!(report.violations, vec![]);
    assert_eq!(report.features.malformed_builds, 1);
    assert_eq!(report.features.marshal_fetches, 1);
    assert_eq!(report.features.new_payloads, 1);
}

#[test]
fn historical_head_cannot_replace_finality() {
    let report = executor::run(&[
        0, 0, 0, 0, 0, 5, 1, 7, 8, 20, 0, 24, 3, 3, 0xbf, 0x31, 3, 48, 0,
    ]);
    assert_eq!(report.violations, vec![]);
    assert_eq!(report.features.orphaned_blocks, 1);
    assert_eq!(report.features.new_payloads, 1);
    assert_eq!(report.heights.execution_finalized, 1);
}

#[test]
fn replayed_floor_does_not_regress_execution_finality() {
    let report = executor::run(&[6, 6, 5, 0, 2, 5, 0, 5, 3, 0xbf, 0x33, 3, 24, 3, 3]);
    assert_eq!(report.violations, vec![]);
    assert_eq!(report.features.new_payloads, 4);
    assert_eq!(report.features.forkchoice_updates, 2);
    assert_eq!(report.heights.last_reported, Some(5));
}

#[test]
fn restart_replays_only_the_unacknowledged_suffix() {
    // Persist the first four, hold persistence for the next four, then restart.
    let report = executor::run(&[
        8, 0, 0, 8, 0, 5, 1, 8, 24, 3, 3, 56, 1, 24, 3, 3, 0xbf, 0x38, 56, 0, 3,
    ]);
    assert_eq!(report.violations, vec![]);
    assert_eq!(report.features.restarts, 1);
    assert_eq!(report.features.replay_backlog, 4);
    assert_eq!(report.heights.floor, 4);
    assert_eq!(report.heights.last_reported, Some(8));
    assert_eq!(report.features.new_payloads, 12);
}

#[test]
fn restart_from_an_older_cursor_skips_stale_forkchoice() {
    let report = executor::run(&[8, 8, 5, 0, 1, 5, 0, 6, 24, 3, 3, 0xbf, 0x39, 3, 24, 3, 3]);
    assert_eq!(report.violations, vec![]);
    assert_eq!(report.features.replay_backlog, 4);
    assert_eq!(report.heights.floor, 1);
    assert_eq!(report.features.new_payloads, 8);
    assert_eq!(report.heights.last_reported, Some(5));
}

#[test]
fn restart_cancels_inflight_work_before_reusing_the_engine() {
    let report = executor::run(&[
        0, 0, 0, 0, 0, 5, 1, 7, 41, 0, 3, 0xbf, 0x38, 41, 0, 3, 44, 3,
    ]);
    assert_eq!(report.violations, vec![]);
    assert_eq!(report.features.restarts, 1);
    assert_eq!(report.features.restart_cancellations, 1);
    assert_eq!(report.features.failed_builds, 1);
    assert_eq!(report.features.delivered_builds, 1);
    assert_eq!(report.features.finalized_reports, 2);
}

#[test]
fn a_completed_payload_is_not_a_restart_cancellation() {
    let report = executor::run(&[0, 0, 0, 0, 0, 5, 1, 5, 41, 0, 3, 44, 3, 0xbf, 0x38]);
    assert_eq!(report.violations, vec![]);
    assert_eq!(report.features.restarts, 1);
    assert_eq!(report.features.delivered_builds, 1);
    assert_eq!(report.features.restart_cancellations, 0);
}

#[test]
fn restart_cancels_the_old_walk_and_recovers_from_marshal() {
    let input = [
        0, 0, 0, 0, 0, 5, 1, 10, 8, 8, 30, 1, 3, 0xbf, 0x38, 38, 2, 3, 48, 0, 3, 3,
    ];
    let report = executor::run(&input);
    assert_eq!(report.violations, vec![]);
    assert_eq!(report.features.dropped_verifications, 1);
    assert_eq!(report.features.marshal_fetches, 3);
    assert_eq!(report.heights.execution_head, 2);
    assert_eq!(report, executor::run(&input));
}

#[test]
fn new_epoch_builds_extend_the_boundary_and_its_unfinalized_child() {
    // The first build names the finalized boundary as parent view zero.
    // The second names its child at (1, 1). Its digest differs from the tip,
    // so it only passes the stale-build check if (1, 1) sorts after (0, 3).
    let input = [
        0, 0, 0, 0, 0, 5, 1, 13, 0xbf, 64, 24, 3, 3, 41, 0, 3, 44, 3, 41, 1, 3, 44, 3, 38, 1, 3,
    ];
    let report = executor::run(&input);
    assert_eq!(report.violations, vec![]);
    assert_eq!(report.features.epochs, 1);
    assert_eq!(report.features.delivered_builds, 2);
    assert_eq!(report.heights.execution_head, 4);
    assert_eq!(report.heights.execution_finalized, 3);
    assert_eq!(report, executor::run(&input));
}

#[test]
fn boundary_build_waits_for_the_ceremony_before_crossing() {
    let input = [
        0, 0, 0, 0, 0, 5, 1, 18, 0xbf, 65, 24, 3, 3, 0xbf, 68, 3, 0xbf, 70, 3, 44, 3, 20, 0, 24, 3,
        3, 41, 0, 3, 44, 3, 38, 1, 3,
    ];
    let report = executor::run(&input);
    assert_eq!(report.violations, vec![]);
    assert_eq!(report.features.epochs, 1);
    assert_eq!(report.features.boundary_builds, 1);
    assert_eq!(report.features.ceremonies, 1);
    assert_eq!(report.features.delivered_builds, 2);
    assert_eq!(report.heights.execution_head, 4);
    assert_eq!(report, executor::run(&input));
}

#[test]
fn failed_ceremony_drops_only_its_build() {
    let input = [
        0, 0, 0, 0, 0, 5, 1, 10, 0xbf, 65, 24, 3, 3, 0xbf, 68, 3, 0xbf, 71, 3, 0xbf, 64, 24, 3, 3,
    ];
    let report = executor::run(&input);
    assert_eq!(report.violations, vec![]);
    assert_eq!(report.features.epochs, 1);
    assert_eq!(report.features.ceremony_failures, 1);
    assert_eq!(report.features.failed_builds, 1);
    assert_eq!(report.features.delivered_builds, 0);
    assert_eq!(report.heights.execution_finalized, 3);
    assert_eq!(report, executor::run(&input));
}

#[test]
fn canceling_a_deferred_build_releases_the_slot() {
    let input = [
        // Do not answer either ceremony. The second request must reach the DKG
        // manager before the restart drops both, then a fresh build can finish.
        0, 0, 0, 0, 0, 5, 1, 17, 0xbf, 65, 24, 3, 3, 0xbf, 68, 3, 47, 0, 3, 0xbf, 68, 3, 0xbf, 56,
        3, 0xbf, 68, 3, 0xbf, 70, 3, 44, 3,
    ];
    let report = executor::run(&input);
    assert_eq!(report.violations, vec![]);
    assert_eq!(report.features.boundary_builds, 3);
    assert_eq!(report.features.ceremonies, 3);
    assert_eq!(report.features.delivered_builds, 1);
    assert_eq!(report, executor::run(&input));
}

#[test]
fn restart_discards_only_the_interrupted_ceremony() {
    let input = [
        0, 0, 0, 0, 0, 5, 1, 16, 0xbf, 65, 24, 3, 3, 0xbf, 68, 3, 0xbf, 56, 3, 0xbf, 68, 3, 0xbf,
        70, 3, 44, 3, 20, 0, 24, 3, 3,
    ];
    let report = executor::run(&input);
    assert_eq!(report.violations, vec![]);
    assert_eq!(report.features.restarts, 1);
    assert_eq!(report.features.epochs, 1);
    assert_eq!(report.features.ceremonies, 2);
    assert_eq!(report.features.failed_builds, 1);
    assert_eq!(report.features.delivered_builds, 1);
    assert_eq!(report, executor::run(&input));
}

#[test]
fn restart_replays_old_epoch_before_new_context() {
    let input = [
        0, 0, 0, 0, 0, 5, 1, 17, 0xbf, 64, 24, 3, 3, 0xbf, 57, 3, 24, 3, 3, 0xbf, 64, 24, 3, 3,
        0xbf, 56, 3, 8, 38, 1, 3, 48, 0, 3,
    ];
    let report = executor::run(&input);
    assert_eq!(report.violations, vec![]);
    assert_eq!(report.features.epochs, 2);
    assert_eq!(report.features.restarts, 2);
    assert_eq!(report.features.replay_backlog, 3);
    assert_eq!(report.heights.execution_head, 8);
    assert_eq!(report.heights.execution_finalized, 7);
    assert_eq!(report, executor::run(&input));
}

#[test]
fn a_historical_sibling_cannot_nullify_a_pending_child() {
    // Finalize 1, propose 2, deliver a late sibling of 1 and then finalize 2.
    let report = executor::run(&[
        0, 0, 0, 0, 0, 5, 1, 10, 8, 20, 0, 24, 3, 3, 8, 0xbf, 49, 3, 20, 0, 24, 3, 3,
    ]);
    assert_eq!(report.violations, vec![]);
    assert_eq!(report.heights.network_tip, 2);
    assert_eq!(report.heights.execution_finalized, 2);
}

#[test]
fn announced_finality_disqualifies_a_sibling_before_delivery() {
    // The engine still has genesis as its marker when the sibling is offered.
    let report = executor::run(&[0, 0, 0, 0, 0, 5, 1, 6, 3, 8, 20, 0, 3, 0xbf, 0x31, 3]);
    assert_eq!(report.violations, vec![]);
    assert_eq!(report.features.orphaned_blocks, 1);
    assert_eq!(report.features.new_payloads, 1);
    assert_eq!(report.heights.execution_finalized, 1);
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

/// An input for the Commonware marshal uses the same operation encoding.
fn with_marshal(tape: &[u8]) -> executor::Report {
    let input = [executor::MARSHAL_PREFIX, tape].concat();
    let report = executor::run(&input);
    assert_eq!(report.violations, vec![]);
    assert_eq!(report, executor::run(&input));
    assert_eq!(
        report.features.marshal_processed,
        report.heights.network_tip
    );
    assert_eq!(
        report.heights.last_reported,
        Some(report.heights.network_tip)
    );
    report
}

#[test]
fn marshal_repairs_the_missing_parent_of_its_first_certificate() {
    // Announce 2 and interrupt marshal after storing 2, before fetching 1.
    // The last byte selects the interleaving; there are just two commands.
    let report = with_marshal(&[0, 0, 0, 0, 0, 0, 0, 2, 20, 1, 0xbf, 0x38, 255]);
    assert_eq!(report.features.restarts, 1);
    assert_eq!(report.features.prefix_repairs, 1);
    assert_eq!(report.features.marshal_blocks, 4); // genesis and blocks 1 through 3
    assert_eq!(report.heights.execution_finalized, 3);
}

#[test_case(0, 1)]
#[test_case(3, 3)]
fn marshal_replays_the_unpersisted_window_after_restart(window: u8, backlog: u64) {
    let report = with_marshal(&[
        7, 5, 3, 7, window, 5, 3, 10, 56, 1, 5, 20, 3, 5, 0xbf, 0x38, 3, 56, 0, 5, 20, 3, 3,
    ]);
    assert_eq!(report.features.replay_backlog, backlog);
    assert_eq!(report.features.marshal_blocks, 11 + backlog);
    assert_eq!(report.features.epochs, 2);
    assert_eq!(report.heights.execution_finalized, 10);
}

#[test]
fn marshal_retries_after_a_peer_outage_spanning_a_restart() {
    let report = with_marshal(&[
        4, 0, 0, 5, 0, 5, 1, 9, 51, 255, 20, 3, 5, 0xbf, 0x38, 5, 48, 255, 5, 20, 3, 5,
    ]);
    assert!(report.features.marshal_fetches > report.features.marshal_blocks);
    assert_eq!(report.features.restarts, 1);
    assert_eq!(report.features.marshal_processed, 7);
}

#[test]
fn marshal_caches_verified_blocks_in_two_epochs() {
    let report = with_marshal(&[
        4, 0, 0, 5, 0, 5, 1, 8, 30, 2, 5, 20, 2, 5, 0xbf, 0x38, 3, 30, 3, 3,
    ]);
    assert_eq!(report.features.accepted_verifications, 2);
    assert_eq!(report.features.epochs, 2);
    assert_eq!(report.features.marshal_blocks, 8);
}

#[test]
fn marshal_serves_the_parent_of_a_build_after_an_aborted_job() {
    let report = with_marshal(&[4, 0, 0, 5, 0, 5, 1, 8, 41, 0, 3, 46, 0, 5, 41, 0, 3, 44, 3]);
    assert_eq!(report.features.delivered_builds, 1);
    assert_eq!(report.features.failed_builds, 1);
    assert_eq!(report.features.marshal_processed, 7);
}

#[test]
fn marshal_restarts_after_canceling_an_engine_request() {
    let report = with_marshal(&[
        4, 0, 0, 5, 0, 5, 1, 13, 52, 1, 41, 0, 3, 47, 0, 30, 1, 3, 47, 0, 52, 0, 5, 0xbf, 0x38, 3,
        20, 3, 5,
    ]);
    assert_eq!(report.features.accepted_verifications, 0);
    assert_eq!(report.features.delivered_builds, 0);
    assert_eq!(report.features.restarts, 1);
}

#[test]
fn marshal_discards_a_truncated_peer_reply_and_retries() {
    let report = with_marshal(&[4, 0, 0, 5, 0, 5, 1, 5, 61, 1, 20, 2, 5, 3, 24, 3]);
    assert_eq!(report.features.truncated_replies, 1);
    assert_eq!(report.features.marshal_processed, 7);
}

#[test_case(0x38, 4, 0)]
#[test_case(0x39, 0, 4)]
fn a_valid_ancestor_fcu_can_leave_the_engine_marker_behind(restart: u8, floor: u64, replayed: u64) {
    // Execution knows 1..=6. Marshal delivers through 4 and then reopens.
    let input = [
        6, 6, 0, 4, 0, 5, 1, 6, 0xbf, 0x4a, 24, 3, 3, 0xbf, restart, 24, 3, 3,
    ];
    let report = executor::run(&input);
    assert_eq!(report, executor::run(&input));
    assert_eq!(report.violations, vec![]);
    assert_eq!(report.heights.floor, floor);
    assert_eq!(report.features.replay_backlog, replayed);
    assert!(report.features.ancestor_updates >= 4);
    assert_eq!(report.heights.execution_head, 6);
    assert_eq!(report.heights.execution_finalized, 0);
    assert_eq!(report.heights.last_reported, Some(4));
}

#[test]
fn the_next_update_at_the_actual_head_moves_the_finalized_marker() {
    let report = executor::run(&[6, 6, 0, 4, 0, 5, 1, 5, 0xbf, 0x4a, 24, 3, 3, 38, 2, 3]);
    assert_eq!(report.violations, vec![]);
    assert!(report.features.ancestor_updates > 0);
    assert_eq!(report.heights.execution_head, 6);
    assert_eq!(report.heights.execution_finalized, 4);
}

#[test_case(0x4b)]
#[test_case(0x4c)]
#[test_case(0x4d)]
fn an_unusable_checkpoint_does_not_start_the_actor(fault: u8) {
    let report = executor::run(&[6, 5, 5, 0, 2, 5, 1, 1, 0xbf, fault]);
    assert_eq!(report.violations, vec![]);
    assert!(report.features.rejected_start);
    assert_eq!(report.features.forkchoice_updates, 0);
    assert_eq!(report.features.new_payloads, 0);
}

#[test]
fn a_replayed_floor_requires_a_canonical_lookup() {
    let report = executor::run(&[6, 5, 5, 0, 2, 0, 49, 1, 0xbf, 0x4e]);
    assert_eq!(report.violations, vec![]);
    assert!(report.features.actor_exited);
    assert_eq!(report.features.forkchoice_updates, 4);
    assert_eq!(report.features.new_payloads, 1);
}

#[test]
fn a_failed_durability_read_on_notification_stops_the_actor() {
    let report = executor::run(&[4, 0, 0, 4, 0, 5, 1, 1, 0xbf, 0x4f]);
    assert_eq!(report.violations, vec![]);
    assert!(report.features.actor_exited);
    assert_eq!(report.features.forkchoice_updates, 2);
    assert_eq!(report.heights.last_reported, Some(1));
}
