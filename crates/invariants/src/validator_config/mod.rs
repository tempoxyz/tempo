//! ValidatorConfig (V1) and ValidatorConfigV2 invariants, judged from each step's storage diff,
//! logs, committed calls and the surrounding contract storage.

use std::cell::Cell;

use alloy_primitives::{Address, U256};
use invariants_core::{CallKind, Frame};
use tempo_precompiles::{
    error::{Result as StorageResult, TempoPrecompileError},
    storage::{LayoutCtx, Slot, Storable, StorageOps, bytes_like::BytesLikeHandler},
};

pub use tempo_contracts::precompiles::{
    IValidatorConfig, IValidatorConfigV2, VALIDATOR_CONFIG_ADDRESS, VALIDATOR_CONFIG_V2_ADDRESS,
};

use crate::{
    model::{Reader, Scope},
    storage::{self, Diff},
};

pub mod v1;
pub mod v2;

pub use v1::CHECKS as V1_CHECKS;
pub use v2::CHECKS as V2_CHECKS;

/// Upper bound on array entries scanned when reading contract state around a step.
pub(crate) const MAX_SCAN: usize = 256;

/// Checks ValidatorConfig V1 and V2 when the scope selects them.
pub(crate) fn check<R: Reader>(reader: &mut R, scope: &Scope<'_>) {
    if (scope.selected)(&VALIDATOR_CONFIG_ADDRESS) {
        let flows = v1::Flows::read(reader, scope.diff);
        reader.run(v1::CHECKS, &flows);
    }
    if (scope.selected)(&VALIDATOR_CONFIG_V2_ADDRESS) {
        let flows = v2::Flows::read(reader, scope.diff, scope.block_number);
        reader.run(v2::CHECKS, &flows);
    }
}

/// Storage view over one contract's slots through `reader`, optionally undoing `diff` to read
/// the state before the step. Tracks whether any read missed an exact pre-state.
pub(crate) struct Words<'a, R> {
    address: Address,
    reader: &'a R,
    undo: Option<&'a Diff>,
    missed: Cell<bool>,
}

impl<'a, R: Reader> Words<'a, R> {
    /// Storage view of `address` after the step.
    pub(crate) fn after(address: Address, reader: &'a R) -> Self {
        Self {
            address,
            reader,
            undo: None,
            missed: Cell::new(false),
        }
    }

    /// Storage view of `address` before `diff`'s step.
    pub(crate) fn before(address: Address, reader: &'a R, diff: &'a Diff) -> Self {
        Self {
            address,
            reader,
            undo: Some(diff),
            missed: Cell::new(false),
        }
    }

    /// Reads `slot`, returning `None` when the pre-state lacks it.
    pub(crate) fn slot<T: Storable>(&self, slot: &Slot<T>) -> Option<T> {
        let word = self
            .undo
            .and_then(|diff| diff.word_before(slot.address(), slot.slot()))
            .or_else(|| self.reader.sload(slot.address(), slot.slot()))?;
        Some(storage::value(word, slot.ctx()))
    }

    /// Reads a dynamic string at `handler`, returning `None` when the pre-state lacks any slot
    /// or when stored bytes fail to decode.
    pub(crate) fn string(&self, handler: &BytesLikeHandler<String>) -> Option<String> {
        self.missed.set(false);
        String::load(self, handler.base_slot(), LayoutCtx::FULL).ok()
    }

    /// Reads a dynamic array length at `len_slot` as `u64`, returning `None` if absent or wider
    /// than `u64`.
    pub(crate) fn len(&self, len_slot: U256) -> Option<u64> {
        let word = self
            .undo
            .and_then(|diff| diff.word_before(self.address, len_slot))
            .or_else(|| self.reader.sload(self.address, len_slot))?;
        u64::try_from(word).ok()
    }
}

impl<R: Reader> StorageOps for Words<'_, R> {
    fn load(&self, slot: U256) -> StorageResult<U256> {
        if let Some(word) = self
            .undo
            .and_then(|diff| diff.word_before(self.address, slot))
            .or_else(|| self.reader.sload(self.address, slot))
        {
            Ok(word)
        } else {
            self.missed.set(true);
            Err(TempoPrecompileError::under_overflow())
        }
    }

    fn store(&mut self, _: U256, _: U256) -> StorageResult<()> {
        unreachable!("validator config checks only read storage")
    }
}

/// Committed direct calls targeting `target` in `diff`, in execution order.
pub(crate) fn committed_calls(diff: &Diff, target: Address) -> impl Iterator<Item = &Frame> {
    diff.calls_to(target)
        .filter(|frame| frame.committed && frame.kind == CallKind::Call)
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
    use tempo_precompiles::{
        error::Result as StorageResult,
        storage::{
            LayoutCtx, Slot, Storable, StorageCtx, StorageOps, hashmap::HashMapStorageProvider,
            slot_keys,
        },
    };

    use crate::{
        Check, Checked, Observe, Ran, StepChecked, TempoHardfork, configurable_account::LeafChange,
        model::Reader, storage::Diff, tx,
    };

    pub(crate) type NoViews = FnViews<fn(&[Call]) -> Result<Vec<Option<Outcome>>, Infallible>>;
    pub(crate) type State = BTreeMap<(Address, U256), U256>;

    /// In-memory contract storage for unit tests.
    pub(crate) struct Account<'a>(pub(crate) &'a mut State, pub(crate) Address);

    impl StorageOps for Account<'_> {
        fn store(&mut self, slot: U256, value: U256) -> StorageResult<()> {
            self.0.insert((self.1, slot), value);
            Ok(())
        }

        fn load(&self, slot: U256) -> StorageResult<U256> {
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

        fn check<M>(&mut self, _: M::At<'_>, _: Address, _: &'static str)
        where
            M: Observe + Checked<TempoHardfork> + StepChecked<Ran, TempoHardfork>,
        {
        }

        fn sload(&self, address: Address, slot: U256) -> Option<U256> {
            (self.lacks != Some((address, slot))).then(|| {
                self.state
                    .get(&(address, slot))
                    .copied()
                    .unwrap_or_default()
            })
        }

        fn leaf(&mut self, _: Address) -> Option<LeafChange> {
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
