//! ValidatorConfig (V1) and ValidatorConfigV2 invariants, judged from each step's storage diff,
//! logs, committed calls and the surrounding contract storage.

use std::cell::{Cell, RefCell};

use alloy_primitives::{Address, B256, Keccak256, U256};
use alloy_sol_types::{SolError, SolInterface};
use invariants_core::{CallKind, Frame, Outcome, check, ensure};
use tempo_precompiles::{
    error::TempoPrecompileError,
    storage::{
        Layout, LayoutCtx, Mapping, Slot, Storable, StorableType, StorageOps,
        bytes_like::BytesLikeHandler, vec::VecHandler,
    },
};

pub use tempo_contracts::precompiles::{
    IValidatorConfig, IValidatorConfigV2, VALIDATOR_CONFIG_ADDRESS, VALIDATOR_CONFIG_V2_ADDRESS,
};
use tempo_contracts::precompiles::{
    UnknownFunctionSelector, ValidatorConfigError, ValidatorConfigV2Error,
};

use crate::{
    Check,
    model::{Reader, Scope},
    storage::{self, Change, Changed, Diff},
};

pub mod v1;
pub mod v2;

/// Upper bound on array entries scanned when reading contract state around a step.
pub(crate) const MAX_SCAN: usize = 256;

/// Upper bound on decoded endpoint string byte length to avoid unbounded storage reads on
/// corrupted pre-states. T14+ V2 caps endpoints at 255 bytes; V1 and pre-T14 V2 have no length
/// cap, so 64 KiB exceeds what a single block can write while bounding corrupted length slots.
const MAX_ENDPOINT_LEN: usize = 64 * 1024;

/// Upper bound on dynamic array indices dereferenced from storage so slot offset math
/// (`idx * T::SLOTS`) cannot overflow.
pub(crate) const MAX_VEC_INDEX: u64 = u32::MAX as u64;

pub const ERRORS: &str = "TEMPO-VAL-ERRORS";

/// Checks over a step's calls into ValidatorConfig V1 and V2.
pub const DIFF_CHECKS: &[Check<Diff>] = &[check! {
    id: ERRORS,
    doc: "A mutating call into ValidatorConfig or ValidatorConfigV2 that reverts does so with one of that precompile's errors, `UnknownFunctionSelector`, or empty data, never a panic or another error.",
    over: |diff: &Diff| [VALIDATOR_CONFIG_ADDRESS, VALIDATOR_CONFIG_V2_ADDRESS]
        .into_iter()
        .flat_map(|target| diff.calls_to(target))
        .filter(|frame| frame.kind == CallKind::Call),
    judge: |diff, frame| {
        let Outcome::Revert(data) = &frame.outcome else {
            return None;
        };
        let declared = if frame.target == VALIDATOR_CONFIG_ADDRESS {
            v1::decode_call(frame)?;
            ValidatorConfigError::abi_decode(data).is_ok()
        } else {
            v2::decode_call(diff, frame)?;
            ValidatorConfigV2Error::abi_decode(data).is_ok()
        };
        ensure!(
            declared || data.is_empty() || UnknownFunctionSelector::abi_decode(data).is_ok(),
            "reverted with an undeclared error: {}",
            frame.outcome
        )
    },
}];

/// Checks ValidatorConfig V1 and V2 when the scope selects them or when a step committed a
/// mutating call or log against the precompile with an empty storage diff.
pub(crate) fn check<R: Reader>(reader: &mut R, scope: &Scope<'_>) {
    if (scope.selected)(&VALIDATOR_CONFIG_ADDRESS)
        || (reader.is_precompile(&VALIDATOR_CONFIG_ADDRESS)
            && scope.diff.is_some_and(|diff| {
                committed_calls(diff, VALIDATOR_CONFIG_ADDRESS)
                    .any(|frame| v1::decode_call(frame).is_some())
            }))
    {
        let flows = v1::Flows::read(reader, scope.diff);
        reader.run(v1::CHECKS, &flows);
    }
    if (scope.selected)(&VALIDATOR_CONFIG_V2_ADDRESS)
        || (reader.is_precompile(&VALIDATOR_CONFIG_V2_ADDRESS)
            && scope.diff.is_some_and(|diff| {
                committed_calls(diff, VALIDATOR_CONFIG_V2_ADDRESS)
                    .any(|frame| v2::decode_call(diff, frame).is_some())
                    || diff.logs_from(VALIDATOR_CONFIG_V2_ADDRESS).next().is_some()
            }))
    {
        let flows = v2::Flows::read(reader, scope.diff, scope.block.number);
        if !flows.migrating {
            reader.run(v2::CHECKS, &flows);
        }
    }
}

/// `slot`'s value before and after the step, `None` when the state lacks it.
pub(crate) fn read_around<R: Reader, T: Storable + Copy>(
    reader: &RefCell<&mut R>,
    diff: &Diff,
    slot: &Slot<T>,
) -> Option<Change<T>> {
    slot.changed(diff).or_else(|| {
        reader.borrow_mut().read(slot).map(|value| Change {
            before: value,
            after: value,
        })
    })
}

/// The word `address`'s `slot` held before the step, `None` if the step left it as it was.
fn word_before(diff: &Diff, address: Address, slot: U256) -> Option<U256> {
    diff.changes
        .iter()
        .find(|c| c.address == address && c.slot == slot)
        .map(|c| c.before)
}

/// Storage view over one contract's slots, optionally undoing `diff` to read the state before the
/// step. The sload callback reads the post-step state through a `RefCell`-wrapped reader.
pub(crate) struct Words<'a> {
    address: Address,
    sload: &'a dyn Fn(Address, U256) -> Option<U256>,
    undo: Option<&'a Diff>,
    missed: Cell<bool>,
}

impl<'a> Words<'a> {
    /// Storage view of `address` after the step.
    pub(crate) fn after(
        address: Address,
        sload: &'a dyn Fn(Address, U256) -> Option<U256>,
    ) -> Self {
        Self {
            address,
            sload,
            undo: None,
            missed: Cell::new(false),
        }
    }

    /// Storage view of `address` before `diff`'s step.
    pub(crate) fn before(
        address: Address,
        sload: &'a dyn Fn(Address, U256) -> Option<U256>,
        diff: &'a Diff,
    ) -> Self {
        Self {
            address,
            sload,
            undo: Some(diff),
            missed: Cell::new(false),
        }
    }

    /// Reads `slot`, returning `None` when the pre-state lacks it.
    pub(crate) fn slot<T: Storable>(&self, slot: &Slot<T>) -> Option<T> {
        let word = self
            .undo
            .and_then(|diff| word_before(diff, slot.address(), slot.slot()))
            .or_else(|| (self.sload)(slot.address(), slot.slot()))?;
        Some(storage::value(word, slot.ctx()))
    }

    /// Reads a dynamic string at `handler`, returning `None` when the pre-state lacks any slot,
    /// when a long string's length exceeds [`MAX_ENDPOINT_LEN`], or when stored bytes fail to
    /// decode.
    pub(crate) fn string(&self, handler: &BytesLikeHandler<String>) -> Option<String> {
        self.missed.set(false);
        let base = self.load(handler.base_slot()).ok()?;
        if base.bit(0) {
            let len = usize::try_from((base - U256::from(1)) >> 1).ok()?;
            if len > MAX_ENDPOINT_LEN {
                return None;
            }
        }
        String::load(self, handler.base_slot(), LayoutCtx::FULL).ok()
    }

    /// Reads a dynamic array length at `len_slot` as `u64`, returning `None` if absent or wider
    /// than `u64`.
    pub(crate) fn len(&self, len_slot: U256) -> Option<u64> {
        let word = self
            .undo
            .and_then(|diff| word_before(diff, self.address, len_slot))
            .or_else(|| (self.sload)(self.address, len_slot))?;
        u64::try_from(word).ok()
    }
}

impl StorageOps for Words<'_> {
    fn load(&self, slot: U256) -> tempo_precompiles::error::Result<U256> {
        if let Some(word) = self
            .undo
            .and_then(|diff| word_before(diff, self.address, slot))
            .or_else(|| (self.sload)(self.address, slot))
        {
            Ok(word)
        } else {
            self.missed.set(true);
            Err(TempoPrecompileError::under_overflow())
        }
    }

    fn store(&mut self, _: U256, _: U256) -> tempo_precompiles::error::Result<()> {
        unreachable!("validator config checks only read storage")
    }
}

/// Committed direct calls targeting `target` in `diff`, in execution order.
pub(crate) fn committed_calls(diff: &Diff, target: Address) -> impl Iterator<Item = &Frame> {
    diff.calls_to(target)
        .filter(|frame| frame.committed && frame.kind == CallKind::Call)
}

/// Hashes an ingress `<ip>:<port>` string into the key used by `active_ingress_ips`.
///
/// For V4 addresses: `keccak256(octets(ip) || big_endian(port))`.
/// For V6 addresses: `keccak256(octets(ip) || big_endian(scope_id) || big_endian(port))`.
pub(crate) fn ingress_key(ingress: &str) -> Option<B256> {
    let addr: std::net::SocketAddr = ingress.parse().ok()?;
    let mut hasher = Keccak256::new();
    match addr {
        std::net::SocketAddr::V4(v4) => {
            hasher.update(v4.ip().octets());
            hasher.update(v4.port().to_be_bytes());
        }
        std::net::SocketAddr::V6(v6) => {
            hasher.update(v6.ip().octets());
            hasher.update(v6.scope_id().to_be_bytes());
            hasher.update(v6.port().to_be_bytes());
        }
    }
    Some(hasher.finalize())
}

/// Returns whether `pubkey` is a non-zero valid Ed25519 public key.
pub(crate) fn is_valid_public_key(pubkey: B256) -> bool {
    !pubkey.is_zero() && tempo_primitives::ed25519::PublicKey::try_from(pubkey).is_ok()
}

// ---------------------------------------------------------------------------
// Mirror types for private precompile structs
// ---------------------------------------------------------------------------
//
// `Validator` (V1) and `ValidatorRecord` (V2) are private to their precompile modules.
// These mirrors replicate their storage layout so the invariant code can construct
// `Mapping` / `VecHandler` instances at the same slots.

/// Mirror of `tempo_precompiles::validator_config::Validator` (private).
///
/// Storage layout (4 slots per entry):
///   slot+0: public_key (B256, 32 bytes, full)
///   slot+1: active (bool, 1 byte, offset 0) | index (u64, 8 bytes, offset 1)
///           | validator_address (Address, 20 bytes, offset 9)
///   slot+2: inbound_address (String base)
///   slot+3: outbound_address (String base)
pub(crate) struct V1Validator;

/// Handler whose fields mirror `ValidatorHandler` at the same slot offsets.
pub(crate) struct V1ValidatorHandler {
    pub(crate) public_key: Slot<B256>,
    pub(crate) active: Slot<bool>,
    pub(crate) index: Slot<u64>,
    pub(crate) validator_address: Slot<Address>,
    pub(crate) inbound_address: BytesLikeHandler<String>,
    pub(crate) outbound_address: BytesLikeHandler<String>,
}

impl StorableType for V1Validator {
    const LAYOUT: Layout = Layout::Slots(4);
    const IS_DYNAMIC: bool = true;
    type Handler = V1ValidatorHandler;

    fn handle(base: U256, _ctx: LayoutCtx, addr: Address) -> Self::Handler {
        V1ValidatorHandler {
            public_key: Slot::new(base, addr),
            active: Slot::new_with_ctx(base + U256::from(1), LayoutCtx::packed(0), addr),
            index: Slot::new_with_ctx(base + U256::from(1), LayoutCtx::packed(1), addr),
            validator_address: Slot::new_with_ctx(base + U256::from(1), LayoutCtx::packed(9), addr),
            inbound_address: BytesLikeHandler::new(base + U256::from(2), addr),
            outbound_address: BytesLikeHandler::new(base + U256::from(3), addr),
        }
    }
}

/// Mirror of `tempo_precompiles::validator_config_v2::ValidatorRecord` (private).
///
/// Storage layout (6 slots per entry):
///   slot+0: public_key (B256, 32 bytes, full)
///   slot+1: validator_address (Address, 20 bytes, full — sole field)
///   slot+2: ingress (String base)
///   slot+3: egress (String base)
///   slot+4: fee_recipient (Address, 20 bytes, offset 0) | index (u64, 8 bytes, offset 20)
///   slot+5: active_idx (u64, offset 0) | added_at_height (u64, offset 8)
///           | deactivated_at_height (u64, offset 16)
pub(crate) struct V2Record;

/// Handler whose fields mirror `ValidatorRecordHandler` at the same slot offsets.
pub(crate) struct V2RecordHandler {
    pub(crate) public_key: Slot<B256>,
    pub(crate) validator_address: Slot<Address>,
    pub(crate) ingress: BytesLikeHandler<String>,
    pub(crate) egress: BytesLikeHandler<String>,
    pub(crate) fee_recipient: Slot<Address>,
    pub(crate) index: Slot<u64>,
    pub(crate) active_idx: Slot<u64>,
    pub(crate) added_at_height: Slot<u64>,
    pub(crate) deactivated_at_height: Slot<u64>,
}

impl StorableType for V2Record {
    const LAYOUT: Layout = Layout::Slots(6);
    const IS_DYNAMIC: bool = true;
    type Handler = V2RecordHandler;

    fn handle(base: U256, _ctx: LayoutCtx, addr: Address) -> Self::Handler {
        V2RecordHandler {
            public_key: Slot::new(base, addr),
            validator_address: Slot::new(base + U256::from(1), addr),
            ingress: BytesLikeHandler::new(base + U256::from(2), addr),
            egress: BytesLikeHandler::new(base + U256::from(3), addr),
            fee_recipient: Slot::new_with_ctx(base + U256::from(4), LayoutCtx::packed(0), addr),
            index: Slot::new_with_ctx(base + U256::from(4), LayoutCtx::packed(20), addr),
            active_idx: Slot::new_with_ctx(base + U256::from(5), LayoutCtx::packed(0), addr),
            added_at_height: Slot::new_with_ctx(base + U256::from(5), LayoutCtx::packed(8), addr),
            deactivated_at_height: Slot::new_with_ctx(
                base + U256::from(5),
                LayoutCtx::packed(16),
                addr,
            ),
        }
    }
}

impl Storable for V2Record {
    fn load<S: StorageOps>(_: &S, _: U256, _: LayoutCtx) -> tempo_precompiles::error::Result<Self> {
        unreachable!("V2Record is a layout-only mirror, never loaded from storage")
    }

    fn store<S: StorageOps>(
        &self,
        _: &mut S,
        _: U256,
        _: LayoutCtx,
    ) -> tempo_precompiles::error::Result<()> {
        unreachable!("V2Record is a layout-only mirror, never stored")
    }
}

/// `ValidatorConfig` mapping field (`validators`) at its known slot, using the local mirror.
///
/// `ValidatorConfig` layout: owner (slot 0), validators_array (slot 1),
/// **validators** (slot 2), next_dkg_ceremony (slot 3).
pub(crate) fn v1_validators() -> Mapping<Address, V1Validator> {
    Mapping::new(U256::from(2), VALIDATOR_CONFIG_ADDRESS)
}

/// `ValidatorConfigV2` vec field (`validators`) at its known slot, using the local mirror.
///
/// `ValidatorConfigV2` layout: config (slot 0), **validators** (slot 1),
/// address_to_index (slot 2), ….
pub(crate) fn v2_validators() -> VecHandler<V2Record> {
    VecHandler::new(U256::from(1), VALIDATOR_CONFIG_V2_ADDRESS)
}

#[cfg(test)]
pub(crate) mod test_util {
    use std::{
        cell::RefCell,
        collections::{BTreeMap, BTreeSet},
        convert::Infallible,
    };

    use alloy_primitives::{Address, Log, U256};
    use invariants_core::{Call, Effects, FnViews, Frame, Outcome, Probe, SlotChange};
    use tempo_precompiles::storage::{
        LayoutCtx, Slot, Storable, StorageCtx, StorageOps, hashmap::HashMapStorageProvider,
        slot_keys,
    };

    use crate::{
        AccountState, Change, Check, Checked, Observe, Ran, StepChecked, TempoHardfork,
        model::Reader, storage::Diff, tx,
    };

    pub(crate) type NoViews = FnViews<fn(&[Call]) -> Result<Vec<Option<Outcome>>, Infallible>>;
    pub(crate) type State = BTreeMap<(Address, U256), U256>;

    /// In-memory contract storage for unit tests.
    pub(crate) struct Account<'a>(pub(crate) &'a mut State, pub(crate) Address);

    impl StorageOps for Account<'_> {
        fn store(&mut self, slot: U256, value: U256) -> tempo_precompiles::error::Result<()> {
            self.0.insert((self.1, slot), value);
            Ok(())
        }

        fn load(&self, slot: U256) -> tempo_precompiles::error::Result<U256> {
            Ok(self.0.get(&(self.1, slot)).copied().unwrap_or_default())
        }
    }

    /// Post-step state reader for unit tests, optionally hiding one slot to simulate an exact
    /// pre-state miss.
    pub(crate) struct After {
        pub(crate) state: State,
        pub(crate) lacks: Option<(Address, U256)>,
        pub(crate) views: NoViews,
    }

    impl After {
        pub(crate) fn new(state: State) -> Self {
            Self {
                state,
                lacks: None,
                views: FnViews {
                    call: |_| Ok(Vec::new()),
                    partial: false,
                },
            }
        }
    }

    impl Reader for After {
        type Views = NoViews;

        fn after(&mut self) -> &mut NoViews {
            &mut self.views
        }

        fn spec(&self) -> TempoHardfork {
            TempoHardfork::latest()
        }

        fn is_precompile(&self, _: &Address) -> bool {
            true
        }

        fn check<M>(&mut self, _: M::At<'_>, _: Address, _: &'static str)
        where
            M: Observe + Checked<TempoHardfork> + StepChecked<Ran, TempoHardfork>,
        {
        }

        fn sload(&mut self, address: Address, slot: U256) -> Option<U256> {
            (self.lacks != Some((address, slot))).then(|| {
                self.state
                    .get(&(address, slot))
                    .copied()
                    .unwrap_or_default()
            })
        }

        fn account(&mut self, _: Address) -> Option<Change<AccountState>> {
            None
        }

        fn run<C>(&mut self, _: &[Check<C>], _: &C) {}

        fn probe<M>(&mut self, _: M::At<'_>, _: Address, _: &'static str)
        where
            M: Probe + Checked<TempoHardfork>,
        {
        }
    }

    /// Writes a single-slot value into `state`.
    pub(crate) fn put<T: Storable>(state: &mut State, slot: &Slot<T>, value: T) {
        let mut provider = HashMapStorageProvider::new(1);
        StorageCtx::enter(&mut provider, || {
            value
                .store(&mut Account(state, slot.address()), slot.slot(), slot.ctx())
                .unwrap();
        });
    }

    /// Writes a dynamic string into `state`.
    pub(crate) fn put_string(state: &mut State, address: Address, base_slot: U256, value: &str) {
        let mut provider = HashMapStorageProvider::new(1);
        StorageCtx::enter(&mut provider, || {
            value
                .to_string()
                .store(&mut Account(state, address), base_slot, LayoutCtx::FULL)
                .unwrap();
        });
    }

    /// Runs `pre` and `step` against in-memory storage and builds the resulting `After` reader
    /// and `Diff` with `logs` and `calls`.
    pub(crate) fn run_step(
        pre: impl FnOnce(&mut State),
        step: impl FnOnce(&mut State),
        logs: Vec<Log>,
        calls: Option<Vec<Frame>>,
    ) -> (After, Diff) {
        let keys = RefCell::default();
        let (before, after) = slot_keys::record(&keys, || {
            let mut before = State::new();
            pre(&mut before);
            let mut after = before.clone();
            step(&mut after);
            (before, after)
        });
        let slots: BTreeSet<_> = before.keys().chain(after.keys()).copied().collect();
        let changes = slots
            .into_iter()
            .filter_map(|(address, slot)| {
                let before = before.get(&(address, slot)).copied().unwrap_or_default();
                let after = after.get(&(address, slot)).copied().unwrap_or_default();
                (before != after).then_some(SlotChange {
                    address,
                    slot,
                    before,
                    after,
                })
            })
            .collect();
        let effects = Effects {
            changes,
            logs,
            calls,
            ran: Ran::Tx(tx::tests::tx(1_000_000, 100_000)),
        };
        let diff = Diff::new(effects, &keys.into_inner(), |_| true);
        (After::new(after), diff)
    }
}

#[cfg(test)]
mod tests {
    use alloy_primitives::{Address, Bytes, U256};
    use alloy_sol_types::{PanicKind, SolCall};
    use invariants_core::{CallKind, Frame, Outcome, Report};
    use test_case::test_case;

    use super::{
        test_util::{After, NoViews, State, put, put_string, run_step},
        *,
    };
    use crate::{
        AccountState, BlockEnv, Change, Check, Checked, Observe, Ran, StepChecked, TempoHardfork,
        model::{Reader, Scope},
    };

    #[test]
    fn words_string_rejects_oversized_long_string_length_without_reading_chunks() {
        let base_slot = U256::from(42);
        let mut state = State::new();
        let huge = (U256::from(u32::MAX) << 1) | U256::from(1);
        state.insert((VALIDATOR_CONFIG_V2_ADDRESS, base_slot), huge);

        let reads = Cell::new(0usize);
        let sload = |addr: Address, slot: U256| {
            reads.set(reads.get() + 1);
            Some(state.get(&(addr, slot)).copied().unwrap_or_default())
        };
        let words = Words::after(VALIDATOR_CONFIG_V2_ADDRESS, &sload);
        let handler = BytesLikeHandler::<String>::new(base_slot, VALIDATOR_CONFIG_V2_ADDRESS);

        assert_eq!(words.string(&handler), None);
        assert_eq!(reads.get(), 1);

        let mut ok_state = State::new();
        let long_endpoint = "a".repeat(600);
        put_string(
            &mut ok_state,
            VALIDATOR_CONFIG_V2_ADDRESS,
            base_slot,
            &long_endpoint,
        );
        let ok_sload = |addr: Address, slot: U256| {
            Some(ok_state.get(&(addr, slot)).copied().unwrap_or_default())
        };
        let ok_words = Words::after(VALIDATOR_CONFIG_V2_ADDRESS, &ok_sload);
        assert_eq!(ok_words.string(&handler), Some(long_endpoint));
    }

    struct RecordingReader {
        inner: After,
        broken: Vec<String>,
    }

    impl Reader for RecordingReader {
        type Views = NoViews;

        fn after(&mut self) -> &mut NoViews {
            self.inner.after()
        }

        fn spec(&self) -> TempoHardfork {
            TempoHardfork::latest()
        }

        fn is_precompile(&self, _: &Address) -> bool {
            true
        }

        fn check<M>(&mut self, _: M::At<'_>, _: Address, _: &'static str)
        where
            M: Observe + Checked<TempoHardfork> + StepChecked<Ran, TempoHardfork>,
        {
        }

        fn sload(&mut self, address: Address, slot: U256) -> Option<U256> {
            self.inner.sload(address, slot)
        }

        fn account(&mut self, _: Address) -> Option<Change<AccountState>> {
            None
        }

        fn run<C>(&mut self, checks: &[Check<C>], ctx: &C) {
            let mut report = Report::default();
            report.run(checks, ctx, Some(&crate::MIN_INV_HARDFORK));
            self.broken
                .extend(report.violations.into_iter().map(|v| v.id.into_owned()));
        }

        fn probe<M>(&mut self, _: M::At<'_>, _: Address, _: &'static str)
        where
            M: invariants_core::Probe + Checked<TempoHardfork>,
        {
        }
    }

    #[test]
    fn check_runs_on_committed_mutating_call_with_empty_storage_diff() {
        let frame = Frame {
            parent: None,
            kind: CallKind::Call,
            caller: Address::repeat_byte(0x99),
            target: VALIDATOR_CONFIG_V2_ADDRESS,
            value: U256::ZERO,
            input: Bytes::from(
                IValidatorConfigV2::setNetworkIdentityRotationEpochCall { epoch: 5 }.abi_encode(),
            ),
            outcome: Outcome::Return(Bytes::new()),
            logs: 0..0,
            committed: true,
        };
        let (after, diff) = run_step(
            |s| {
                put(
                    s,
                    &tempo_precompiles::validator_config_v2::ValidatorConfigV2::new()
                        .config
                        .is_init,
                    true,
                )
            },
            |_| {},
            Vec::new(),
            Some(vec![frame]),
        );
        let mut reader = RecordingReader {
            inner: after,
            broken: Vec::new(),
        };
        let scope = Scope {
            tokens: &[],
            holders: &[],
            block: BlockEnv {
                number: 10,
                ..Default::default()
            },
            changed: &[],
            diff: Some(&diff),
            selected: &|_| false,
        };
        check(&mut reader, &scope);
        assert!(
            reader.broken.iter().any(|id| id == v2::AUTHZ),
            "expected {} on empty-diff committed call, got {:?}",
            v2::AUTHZ,
            reader.broken
        );
    }

    #[test_case(VALIDATOR_CONFIG_ADDRESS, ValidatorConfigError::unauthorized().abi_encode() => Vec::<String>::new() ; "v1 declared error")]
    #[test_case(VALIDATOR_CONFIG_V2_ADDRESS, ValidatorConfigV2Error::unauthorized().abi_encode() => Vec::<String>::new() ; "v2 declared error")]
    #[test_case(VALIDATOR_CONFIG_V2_ADDRESS, Vec::new() => Vec::<String>::new() ; "empty revert")]
    #[test_case(VALIDATOR_CONFIG_V2_ADDRESS, UnknownFunctionSelector { selector: [1; 4].into() }.abi_encode() => Vec::<String>::new() ; "unknown selector")]
    #[test_case(VALIDATOR_CONFIG_ADDRESS, ValidatorConfigV2Error::not_initialized().abi_encode() => vec![ERRORS.to_string()] ; "v1 reverts with v2 error")]
    #[test_case(VALIDATOR_CONFIG_V2_ADDRESS, alloy_sol_types::Panic::from(PanicKind::UnderOverflow).abi_encode() => vec![ERRORS.to_string()] ; "v2 panics")]
    fn errors_flags_undeclared_reverts(target: Address, data: Vec<u8>) -> Vec<String> {
        let input = if target == VALIDATOR_CONFIG_ADDRESS {
            IValidatorConfig::changeOwnerCall {
                newOwner: Address::ZERO,
            }
            .abi_encode()
        } else {
            IValidatorConfigV2::transferOwnershipCall {
                newOwner: Address::ZERO,
            }
            .abi_encode()
        };
        let frame = Frame {
            parent: None,
            kind: CallKind::Call,
            caller: Address::repeat_byte(0x99),
            target,
            value: U256::ZERO,
            input: input.into(),
            outcome: Outcome::Revert(data.into()),
            logs: 0..0,
            committed: false,
        };
        let (_, diff) = run_step(|_| {}, |_| {}, Vec::new(), Some(vec![frame]));
        let mut report = Report::default();
        report.run(DIFF_CHECKS, &diff, Some(&crate::MIN_INV_HARDFORK));
        report
            .violations
            .into_iter()
            .map(|v| v.id.into_owned())
            .collect()
    }
}
