//! Runs pseudo-random scenarios for a while and prints how fast the simulation goes, and the first
//! input (hex) that broke each guarantee.
//!
//! ```bash
//! cargo run --release -p tempo-consensus-dst-harness --features dst --example throughput -- [seconds]
//! ```

use std::{
    collections::BTreeMap,
    time::{Duration, Instant},
};

use tempo_consensus::dst::executor;

fn main() {
    let seconds = std::env::args().nth(1).map_or(30, |seconds| {
        seconds.parse().expect("seconds must be an integer")
    });
    let budget = Duration::from_secs(seconds);
    let cores = std::thread::available_parallelism().map_or(1, |cores| cores.get());

    let started = Instant::now();
    let (mut executions, mut simulated_ms, mut ops) = (0_u64, 0_u64, 0_u64);
    let mut violations = BTreeMap::<&'static str, (u64, String)>::new();
    let mut totals = executor::Features::default();
    let mut state = 0x243f_6a88_85a3_08d3_u64;
    while started.elapsed() < budget {
        let mut input = Vec::with_capacity(512);
        let len = 16 + next(&mut state) % 496;
        for _ in 0..len {
            input.push(next(&mut state).to_le_bytes()[0]);
        }
        let report = executor::run(&input);
        executions += 1;
        simulated_ms += report.simulated_ms;
        ops += u64::try_from(report.ops_executed).expect("op counts are small");
        let features = report.features;
        totals.reorgs += features.reorgs;
        totals.max_reorg_depth = totals.max_reorg_depth.max(features.max_reorg_depth);
        totals.orphaned_blocks += features.orphaned_blocks;
        totals.accepted_verifications += features.accepted_verifications;
        totals.rejected_verifications += features.rejected_verifications;
        totals.dropped_verifications += features.dropped_verifications;
        totals.delivered_builds += features.delivered_builds;
        totals.failed_builds += features.failed_builds;
        totals.marshal_fetches += features.marshal_fetches;
        totals.finalized_reports += features.finalized_reports;
        for violation in report.violations {
            violations
                .entry(violation.signature)
                .or_insert_with(|| (0, input.iter().map(|byte| format!("{byte:02x}")).collect()))
                .0 += 1;
        }
    }
    let wall = started.elapsed();
    println!("cores available:        {cores} (one thread used)");
    println!(
        "executions:             {executions} in {:.1}s",
        wall.as_secs_f64()
    );
    println!(
        "executions per second:  {:.1}",
        executions as f64 / wall.as_secs_f64()
    );
    println!(
        "mean wall per exec:     {:.3} ms",
        wall.as_secs_f64() * 1_000.0 / executions as f64
    );
    println!(
        "mean simulated per exec: {:.1} s",
        simulated_ms as f64 / 1_000.0 / executions as f64
    );
    println!(
        "mean ops per exec:      {:.1}",
        ops as f64 / executions as f64
    );
    println!("feature totals:         {totals:?}");
    for (signature, (count, input)) in violations {
        println!("{signature}: {count}, first input {input}");
    }
}

/// SplitMix64.
fn next(state: &mut u64) -> u64 {
    *state = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
    let mut word = *state;
    word = (word ^ (word >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    word = (word ^ (word >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    word ^ (word >> 31)
}
