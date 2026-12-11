//! The executor actor's deterministic simulation scenario, loaded as a cdylib by a coverage-guided
//! fuzzer.
//!
//! An input is any byte string; [`tempo_consensus::dst::executor::run`] decodes it into a
//! scenario, runs it in the deterministic runtime, and reports which of the actor's guarantees
//! broke. This crate exports that as a C ABI returning the report as JSON. The runtime's
//! `external` feature stays off, so the simulation skips idle time instead of sleeping.

use core::ffi::c_int;
use std::panic::catch_unwind;

use serde_json::{Value, json};
use tempo_consensus::dst::executor::{self, Report};

#[cfg(test)]
mod tests;

/// The report was written.
pub const DST_ACCEPT: c_int = 1;
/// An argument was null, or the output buffer was too small. The output buffer is unchanged.
pub const DST_REJECT: c_int = 0;
/// The harness panicked outside the simulation. The output buffer is unchanged.
pub const DST_PANICKED: c_int = -1;

/// Runs the scenario in `in_ptr` and writes its JSON report to `out_ptr`.
///
/// Returns [`DST_ACCEPT`] once the report is written. Returns [`DST_REJECT`] when `out_written`
/// is null, `in_ptr` is null with a nonzero `in_len`, or `out_len` is too small; in the last
/// case `*out_written` holds the size needed, and calling again runs the scenario again. Returns
/// [`DST_PANICKED`] if the harness itself panicked; panics inside the simulation are reported as
/// violations instead.
///
/// # Safety
///
/// `in_ptr` must be readable for `in_len` bytes, `out_ptr` writable for `out_len` bytes, and
/// `out_written` writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tempo_consensus_dst_execute_v1(
    in_ptr: *const u8,
    in_len: usize,
    out_ptr: *mut u8,
    out_len: usize,
    out_written: *mut usize,
) -> c_int {
    if out_written.is_null() || (in_ptr.is_null() && in_len != 0) {
        return DST_REJECT;
    }
    let input = if in_len == 0 {
        &[]
    } else {
        unsafe { core::slice::from_raw_parts(in_ptr, in_len) }
    };
    let Ok(report) = catch_unwind(|| {
        serde_json::to_vec(&report_json(&executor::run(input)))
            .expect("a JSON value always serializes")
    }) else {
        return DST_PANICKED;
    };
    unsafe { *out_written = report.len() };
    if out_ptr.is_null() || out_len < report.len() {
        return DST_REJECT;
    }
    unsafe { core::ptr::copy_nonoverlapping(report.as_ptr(), out_ptr, report.len()) };
    DST_ACCEPT
}

/// The JSON form of a report, as [`tempo_consensus_dst_execute_v1`] writes it.
pub fn report_json(report: &Report) -> Value {
    let Report {
        violations,
        ops_decoded,
        ops_executed,
        heights,
        features,
        auditor_digest,
        simulated_ms,
    } = report;
    json!({
        "violations": violations
            .iter()
            .map(|violation| json!({
                "signature": violation.signature,
                "details": violation.details,
            }))
            .collect::<Vec<_>>(),
        "ops_decoded": ops_decoded,
        "ops_executed": ops_executed,
        "heights": {
            "floor": heights.floor,
            "network_tip": heights.network_tip,
            "delivered_finalized": heights.delivered_finalized,
            "execution_finalized": heights.execution_finalized,
            "execution_head": heights.execution_head,
            "last_reported": heights.last_reported,
            "max_block": heights.max_block,
        },
        "features": {
            "forkchoice_updates": features.forkchoice_updates,
            "new_payloads": features.new_payloads,
            "reorgs": features.reorgs,
            "max_reorg_depth": features.max_reorg_depth,
            "orphaned_blocks": features.orphaned_blocks,
            "accepted_verifications": features.accepted_verifications,
            "rejected_verifications": features.rejected_verifications,
            "dropped_verifications": features.dropped_verifications,
            "delivered_builds": features.delivered_builds,
            "failed_builds": features.failed_builds,
            "marshal_fetches": features.marshal_fetches,
            "finalized_reports": features.finalized_reports,
            "fatal_fault_injected": features.fatal_fault_injected,
            "actor_exited": features.actor_exited,
        },
        "auditor_digest": auditor_digest,
        "simulated_ms": simulated_ms,
    })
}
