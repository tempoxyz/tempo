//! Tempo Zone's stateless block executor for fuzzing and replay, loaded as a cdylib.
//!
//! The same harness as `tempo-fuzz-harness`, on a zone: an input is a [`ZoneHarnessInput`], a
//! [`tempo_fuzz_types::TempoHarnessInput`] with the Tempo L1 state the zone reads. Its blocks
//! execute with the zone node's EVM, block executor and consensus on an in-memory state; a block
//! whose header the harness builds opens and closes with the system transactions the sequencer
//! adds. The outcome is a [`tempo_fuzz_types::TempoHarnessOutcome`] with Tempo's protocol
//! invariants checked after every step. It exports the Tempo harness's C ABI, so the same loader
//! runs either.

mod accounts;
mod chain;
mod engine;
mod memo;
mod protocol;
mod types;

use core::ffi::c_int;
use std::collections::BTreeMap;

use alloy_eips::Decodable2718 as _;
use alloy_primitives::Address;
use reth_primitives_traits::transaction::signed::SignedTransaction as _;
use tempo_fuzz_engine::{Rejection, ffi};
use tempo_fuzz_types::{BlockHeaderInput, PreState, TempoHarnessInput, TempoHarnessOutcome};
use tempo_primitives::TempoTxEnvelope;
use zone_primitives::constants::MAX_TEMPO_HEADERS_PER_ZONE_BLOCK;

pub use accounts::Last;
pub use engine::{L1, L1Chain, SEQUENCER_ENCRYPTION_KEY, Zone};
pub use types::{
    AdvanceFault, CheckpointOnly, ForgedAdvance, L1Input, L1RecordedInput, L1StateInput,
    ZoneHarnessInput,
};

/// Executes `input` on a zone that reads its L1 state. Returns the outcome and, unless its error
/// is `None`, why it stopped short.
pub fn run(input: ZoneHarnessInput) -> (TempoHarnessOutcome, Option<Rejection>) {
    let checkpoints = checkpoints(&input.input, &input.checkpoints);
    match input.l1 {
        L1Input::State(l1) => {
            let (senders, named) = watched(&input.input);
            let zone = Zone::new(L1::state(l1), senders, named)
                .forging(input.forged)
                .checkpointing(checkpoints);
            tempo_fuzz_engine::run(&zone, input.input)
        }
        L1Input::Chain(tempo) => chain::run(&tempo, input.input, input.forged, checkpoints),
        L1Input::Recorded(l1) => {
            let (senders, named) = watched(&input.input);
            let zone = Zone::new(L1::recorded(l1), senders, named)
                .forging(input.forged)
                .checkpointing(checkpoints);
            tempo_fuzz_engine::run(&zone, input.input)
        }
    }
}

/// The headers each checkpoint-only zone block of `input` imports, by the block's number: the
/// `directives` on a chain's blocks after its first whose header the harness builds and that hold
/// no transaction, each clamped to the most one block imports, the last for a block winning.
pub(crate) fn checkpoints(
    input: &TempoHarnessInput,
    directives: &[CheckpointOnly],
) -> BTreeMap<u64, u64> {
    let TempoHarnessInput::Blockchain(chain) = input else {
        return BTreeMap::new();
    };
    let blocks = chain.blocks.as_slice();
    let BlockHeaderInput::Context(first) = &blocks[0].header else {
        return BTreeMap::new();
    };
    let first = first.block_number;
    directives
        .iter()
        .filter_map(|directive| {
            let index = usize::try_from(directive.block.checked_sub(first)?).ok()?;
            let block = blocks.get(index).filter(|_| index != 0)?;
            let built = matches!(block.header, BlockHeaderInput::Context(_));
            let headers = u64::from(directive.headers).min(MAX_TEMPO_HEADERS_PER_ZONE_BLOCK as u64);
            (built && block.txs.is_empty() && headers != 0).then_some((directive.block, headers))
        })
        .collect()
}

/// The accounts `input` names, which the account checks watch: its senders, and its pre-state's.
pub(crate) fn watched(input: &TempoHarnessInput) -> (Vec<Address>, Vec<Address>) {
    match input {
        // The zone engine rejects transaction inputs before running any check.
        TempoHarnessInput::Transaction(_) => (Vec::new(), Vec::new()),
        TempoHarnessInput::State(input) => (
            input
                .sender
                .or_else(|| recover(&input.tx))
                .into_iter()
                .collect(),
            input.pre_state.accounts.keys().copied().collect(),
        ),
        TempoHarnessInput::Blockchain(input) => {
            let (PreState::Genesis(state) | PreState::Exact { state, .. }) = &input.pre_state;
            // A block without senders asks the harness to recover them, so they are recovered
            // here too; a transaction that does not recover is rejected before any check runs.
            let senders = input
                .blocks
                .as_slice()
                .iter()
                .flat_map(|block| {
                    if block.senders.is_empty() {
                        block.txs.iter().filter_map(|tx| recover(tx)).collect()
                    } else {
                        block.senders.clone()
                    }
                })
                .collect();
            (senders, state.accounts.keys().copied().collect())
        }
    }
}

/// The sender of the encoded transaction `tx`, as the harness recovers one it is not given.
fn recover(tx: &[u8]) -> Option<Address> {
    TempoTxEnvelope::decode_2718_exact(tx)
        .ok()?
        .try_recover()
        .ok()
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
    unsafe { ffi::execute(out_ptr, out_len, out_written, input, run) }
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

/// Writes why the last input this thread executed stopped short, else why the sequencer dropped
/// the first transaction it left out, as the Tempo harness does.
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
