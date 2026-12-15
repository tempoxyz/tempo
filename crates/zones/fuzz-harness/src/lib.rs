//! Tempo Zone's stateless block executor for fuzzing and replay, loaded as a cdylib.
//!
//! The same harness as `tempo-fuzz-harness`, on a zone: an input is a [`ZoneHarnessInput`], a
//! [`tempo_fuzz_types::TempoHarnessInput`] with the Tempo L1 state the zone reads. Its blocks
//! execute with the zone node's EVM, block executor and consensus on an in-memory state; a block
//! whose header the harness builds opens and closes with the system transactions the sequencer
//! adds. The outcome is a [`tempo_fuzz_types::TempoHarnessOutcome`] with Tempo's protocol
//! invariants checked after every step. It exports the Tempo harness's C ABI, so the same loader
//! runs either.

mod engine;

use core::ffi::c_int;

use tempo_fuzz_engine::{Rejection, ffi};
use tempo_fuzz_types::TempoHarnessOutcome;

pub use engine::{L1, Zone};
pub use tempo_fuzz_types::zone::{L1RecordedInput, L1StateInput, ZoneHarnessInput};
pub use zone_evm::ZoneConsensus;

/// Executes `input` on a zone that reads its L1 state. Returns the outcome and, unless its error
/// is `None`, why it stopped short.
pub fn run<T: Into<L1>>(input: ZoneHarnessInput<T>) -> (TempoHarnessOutcome, Option<Rejection>) {
    tempo_fuzz_engine::run(&Zone::new(input.l1), input.input)
}

/// Executes a bincode-encoded [`ZoneHarnessInput`] and writes the bincode-encoded
/// [`TempoHarnessOutcome`] to `out_ptr`, with the Tempo harness's return values.
///
/// # Safety
///
/// `in_ptr` must be readable for `in_len` bytes, `out_ptr` writable for `out_len` bytes, and
/// `out_written` writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tempo_fuzz_execute_with_result_v1(
    out_ptr: *mut u8,
    out_len: usize,
    out_written: *mut usize,
    in_ptr: *const u8,
    in_len: usize,
) -> c_int {
    if in_ptr.is_null() {
        return ffi::reject_null();
    }
    let input = unsafe { core::slice::from_raw_parts(in_ptr, in_len) };
    unsafe { ffi::execute(out_ptr, out_len, out_written, input, run::<L1StateInput>) }
}

/// Writes the bincode-encoded [`tempo_fuzz_types::TempoHarnessCapabilities`] to `out_ptr`.
///
/// # Safety
///
/// `out_ptr` must be writable for `out_len` bytes, and `out_written` writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tempo_fuzz_capabilities_v1(
    out_ptr: *mut u8,
    out_len: usize,
    out_written: *mut usize,
) -> c_int {
    unsafe { ffi::capabilities::<Zone>(out_ptr, out_len, out_written) }
}

/// Makes every check also accept mock signatures, if no input ran yet, as the Tempo harness does.
/// Returns the mock format's version, or 0 when mocks stay off.
#[unsafe(no_mangle)]
pub extern "C" fn tempo_fuzz_enable_mock_crypto_v1() -> u32 {
    ffi::enable_mock_crypto()
}

/// Writes why the last input this thread executed stopped short, as the Tempo harness does.
///
/// # Safety
///
/// `out_ptr` must be writable for `out_len` bytes, and `out_written` writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tempo_fuzz_last_rejection_v1(
    out_ptr: *mut u8,
    out_len: usize,
    out_written: *mut usize,
) -> c_int {
    unsafe { ffi::last_rejection(out_ptr, out_len, out_written) }
}

#[cfg(test)]
mod tests;
