use std::fmt::Write as _;

use tempo_consensus::dst::executor;

use super::{DST_ACCEPT, DST_REJECT, tempo_consensus_dst_execute_v1};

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
fn report_is_written_once_the_buffer_fits() {
    let input = input(7);
    let mut written = 0;
    let status = unsafe {
        tempo_consensus_dst_execute_v1(
            input.as_ptr(),
            input.len(),
            core::ptr::null_mut(),
            0,
            &mut written,
        )
    };
    assert_eq!(status, DST_REJECT);

    let mut output = vec![0; written];
    let status = unsafe {
        tempo_consensus_dst_execute_v1(
            input.as_ptr(),
            input.len(),
            output.as_mut_ptr(),
            output.len(),
            &mut written,
        )
    };
    assert_eq!(status, DST_ACCEPT);
    assert_eq!(written, output.len());
    let report: serde_json::Value = serde_json::from_slice(&output).unwrap();
    assert_eq!(
        report["auditor_digest"].as_str(),
        Some(executor::run(&input).auditor_digest.as_str())
    );
}
