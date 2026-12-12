//! View calls against the harness's state after a step or, with its changes undone, before it.

use std::{
    cell::RefCell,
    fmt::{self, Display},
    rc::Rc,
};

use alloy_primitives::{Address, B256, Bytes, KECCAK256_EMPTY, U256, map::HashMap};
use evm2::{
    bytecode::Bytecode,
    evm::{AccountInfo, SystemTx, TxResult},
};
use invariants_core::{Call, Outcome, Simulate, Views};
use reth_evm::Database;
use tempo_chainspec::hardfork::TempoHardfork;
use tempo_evm::{TempoEvm, TempoEvmEnv, TempoEvmTypes};

use crate::{
    engine::Engine,
    state::{Net, PreStateDb, Reader},
};

/// Read-only calls against the state an EVM reads, made as `engine` calls them, noting reads the
/// seeded pre-state misses, and answered from `view_cache` when the same call was made on the
/// same state before.
pub(super) struct EvmViews<'a, E> {
    engine: &'a E,
    evm: TempoEvm<'a>,
    /// What the call being made has read.
    reads: Rc<RefCell<Vec<Read>>>,
    pre_state: &'a PreStateDb,
    view_cache: &'a ViewCache,
    /// Whether the state is the one before the step.
    before: bool,
}

impl<'a, E: Engine> EvmViews<'a, E> {
    pub(super) fn new(
        engine: &'a E,
        db: impl Database + 'a,
        evm_config: &E::EvmConfig,
        env: TempoEvmEnv,
        pre_state: &'a PreStateDb,
        view_cache: &'a ViewCache,
        before: bool,
    ) -> Self {
        let reads = Rc::default();
        let db = Recorder {
            db,
            reads: Rc::clone(&reads),
        };
        Self {
            engine,
            evm: reth_evm::ConfigureEvm::evm_with_env(evm_config, db, env),
            reads,
            pre_state,
            view_cache,
            before,
        }
    }

    /// Whether the chain runs `address` as a precompile.
    pub(super) fn is_precompile(&self, address: &Address) -> bool {
        self.evm.precompiles().contains(address)
    }

    /// Whether `address` is an active precompile or a deployed contract loaded in the overlay.
    fn has_code(&self, address: &Address) -> bool {
        self.is_precompile(address)
            || self
                .evm
                .overlay_db()
                .cache
                .accounts
                .get(address)
                .and_then(Option::as_ref)
                .is_some_and(|info| info.code_hash != KECCAK256_EMPTY)
    }

    /// The word at `address`'s `slot`, read through the EVM's database (including any L1 overlay),
    /// or `None` when the pre-state lacks it.
    pub(super) fn sload(
        &mut self,
        address: Address,
        slot: U256,
        spec: TempoHardfork,
    ) -> Option<U256> {
        self.clear_overlay();
        self.pre_state.restore_missed(false);
        let word = self
            .engine
            .sload(self.evm.overlay_db_mut(), spec, address, slot);
        let missed = self.pre_state.missed();
        self.reads.borrow_mut().clear();
        word.filter(|_| !missed)
    }

    /// How `call` ended. `Ok(None)` when nothing answers: its target has no code, or the call read
    /// a key the pre-state lacks. `Err` when the EVM could not run it.
    fn call_one(&mut self, call: &Call) -> Output {
        if let Some(output) = self.view_cache.get(call, self.before) {
            return output;
        }
        // The EVM caches what it loads, so a call reaches the database for every key it reads
        // only on an empty cache.
        self.clear_overlay();
        self.pre_state.restore_missed(false);
        let result = self.evm.system_call(self.system_tx(call));
        let output = if self.pre_state.missed() {
            Ok(None)
        } else {
            match result {
                Err(err) => Err(ViewFailed::new(call, err)),
                Ok(executed) => Ok(outcome(executed.result(), false)),
            }
        };
        let mut reads = self.reads.borrow_mut();
        reads.sort_unstable();
        reads.dedup();
        self.view_cache
            .insert(call, self.before, output.clone(), &reads);
        reads.clear();
        output
    }

    /// Drops what the EVM loaded and wrote since it was last cleared.
    fn clear_overlay(&mut self) {
        let cache = &mut self.evm.overlay_db_mut().cache;
        cache.accounts.clear();
        cache.storage.clear();
    }

    /// The system call that makes `call`, from its caller or else the one the engine calls such a
    /// view as.
    fn system_tx(&self, call: &Call) -> SystemTx {
        let caller = call
            .from
            .unwrap_or_else(|| self.engine.view_caller(call.to, &call.input));
        SystemTx::new(call.to, call.input.clone()).with_caller(caller)
    }
}

/// How an executed call ended. Empty returns count as no answer when `allow_empty` is false
/// (view calls against absent code), and as `Outcome::Return` when `allow_empty` is true
/// (simulated calls targeting a precompile or deployed contract).
fn outcome(result: &TxResult<TempoEvmTypes>, allow_empty: bool) -> Option<Outcome> {
    if result.is_success() {
        (allow_empty || !result.output.is_empty()).then(|| Outcome::Return(result.output.clone()))
    } else if result.is_revert() {
        Some(Outcome::Revert(result.output.clone()))
    } else {
        Some(Outcome::Halt)
    }
}

impl<E: Engine> Views for EvmViews<'_, E> {
    type Error = ViewFailed;

    fn call(&mut self, calls: &[Call]) -> Result<Vec<Option<Outcome>>, ViewFailed> {
        let mut answers = Vec::with_capacity(calls.len());
        for call in calls {
            answers.push(self.call_one(call)?);
        }
        Ok(answers)
    }

    /// The seeded pre-state may hold only the accounts and slots execution touched.
    fn partial(&self) -> bool {
        true
    }
}

/// Runs the calls on the EVM's own overlay, cleared before and after, so nothing persists and
/// nothing is cached: an answer depends on the calls before it. A call that writes may return
/// nothing, so an empty return is an answer.
impl<E: Engine> Simulate for EvmViews<'_, E> {
    fn simulate(&mut self, calls: &[Call]) -> Result<Vec<Option<Outcome>>, ViewFailed> {
        self.clear_overlay();
        self.pre_state.restore_missed(false);
        let answers = calls
            .iter()
            .map(|call| {
                // A call that read a key the pre-state lacks leaves the state after it unknown, so
                // neither it nor any call after it is answered.
                if self.pre_state.missed() {
                    return Ok(None);
                }
                let tx = self.system_tx(call);
                let result = match self.evm.system_call(tx) {
                    Ok(executed) => executed.commit(),
                    Err(_) if self.pre_state.missed() => return Ok(None),
                    Err(err) => return Err(ViewFailed::new(call, err)),
                };
                Ok(outcome(&result, self.has_code(&call.to)).filter(|_| !self.pre_state.missed()))
            })
            .collect();
        self.clear_overlay();
        self.reads.borrow_mut().clear();
        answers
    }
}

/// The view calls a block's steps made, with their outputs, indexed by what each read: storage
/// slots, and accounts as `None`. A step undoes only the calls that read what it changed, so only
/// those and calls not made before are read again after it.
#[derive(Default)]
pub(crate) struct ViewCache(RefCell<Calls>);

impl ViewCache {
    /// Advances to the next step, which made `net`'s changes, undoing the calls that read a slot or
    /// account it changed.
    pub(crate) fn advance(&self, net: &Net) {
        let calls = &mut *self.0.borrow_mut();
        calls.step += 1;
        calls.before.clear();
        for (address, account) in net.accounts() {
            let slots = account.changed_slots().map(|(slot, _)| Some(*slot));
            for read in account.changed().then_some(None).into_iter().chain(slots) {
                for call in calls.readers.remove(&(*address, read)).unwrap_or_default() {
                    if let Some((_, output)) = calls.after.remove(&call) {
                        calls.before.insert(call, output);
                    }
                }
            }
        }
    }

    /// The output `call` gave on the state after the step or, with `before`, before it.
    fn get(&self, call: &Call, before: bool) -> Option<Output> {
        let calls = self.0.borrow();
        let after = calls.after.get(call);
        let output = match before {
            // An output read after an earlier step holds before this one unless this step undid it.
            true => calls.before.get(call).or(after
                .filter(|(step, _)| *step < calls.step)
                .map(|(_, output)| output)),
            false => after.map(|(_, output)| output),
        };
        output.cloned()
    }

    fn insert(&self, call: &Call, before: bool, output: Output, reads: &[Read]) {
        let calls = &mut *self.0.borrow_mut();
        if before {
            calls.before.insert(call.clone(), output);
            return;
        }
        for &read in reads {
            calls.readers.entry(read).or_default().push(call.clone());
        }
        calls.after.insert(call.clone(), (calls.step, output));
    }
}

type Output = Result<Option<Outcome>, ViewFailed>;

/// A storage slot or, as `None`, an account, that a view call read.
type Read = (Address, Option<U256>);

#[derive(Default)]
struct Calls {
    /// The step being checked, counted from the block's first.
    step: u64,
    /// Outputs on the state after it, with the step each was read at.
    after: HashMap<Call, (u64, Output)>,
    /// Outputs that hold only before it: read before it, or read earlier and undone by it.
    before: HashMap<Call, Output>,
    /// The calls that read each slot or account, including some undone since.
    readers: HashMap<Read, Vec<Call>>,
}

/// A database that notes every account and slot read through it.
struct Recorder<D> {
    db: D,
    reads: Rc<RefCell<Vec<Read>>>,
}

impl<D: Database> Database for Recorder<D> {
    type Error = D::Error;

    fn is_fatal(error: &Self::Error) -> bool {
        D::is_fatal(error)
    }

    fn get_account(&mut self, address: &Address) -> Result<Option<AccountInfo>, Self::Error> {
        self.reads.borrow_mut().push((*address, None));
        self.db.get_account(address)
    }

    fn get_code_by_hash(&mut self, code_hash: &B256) -> Result<Bytecode, Self::Error> {
        self.db.get_code_by_hash(code_hash)
    }

    fn get_storage(&mut self, address: &Address, key: &U256) -> Result<U256, Self::Error> {
        self.reads
            .borrow_mut()
            .extend([(*address, None), (*address, Some(*key))]);
        self.db.get_storage(address, key)
    }

    fn get_block_hash(&mut self, number: &U256) -> Result<B256, Self::Error> {
        self.db.get_block_hash(number)
    }
}

/// The state before a step: what `reader` reads, with the step's `net` changes undone.
pub(crate) struct PreView<'a> {
    pub(crate) reader: Reader<'a>,
    pub(crate) net: &'a Net,
}

impl Database for PreView<'_> {
    type Error = <Reader<'static> as Database>::Error;

    fn is_fatal(_error: &Self::Error) -> bool {
        false
    }

    fn get_account(&mut self, address: &Address) -> Result<Option<AccountInfo>, Self::Error> {
        match self.net.get(address) {
            Some(account) => Ok(account.original().cloned()),
            None => self.reader.get_account(address),
        }
    }

    fn get_code_by_hash(&mut self, code_hash: &B256) -> Result<Bytecode, Self::Error> {
        self.reader.get_code_by_hash(code_hash)
    }

    fn get_storage(&mut self, address: &Address, key: &U256) -> Result<U256, Self::Error> {
        match self
            .net
            .get(address)
            .and_then(|account| account.original_slot(key))
        {
            Some(value) => Ok(value),
            None => self.reader.get_storage(address, key),
        }
    }

    fn get_block_hash(&mut self, number: &U256) -> Result<B256, Self::Error> {
        self.reader.get_block_hash(number)
    }
}

/// A view call the EVM could not run.
#[derive(Debug, Clone)]
pub(super) struct ViewFailed {
    selector: Bytes,
    target: Address,
    reason: String,
}

impl ViewFailed {
    fn new(call: &Call, reason: impl Display) -> Self {
        Self {
            selector: call
                .input
                .get(..4)
                .map(Bytes::copy_from_slice)
                .unwrap_or_default(),
            target: call.to,
            reason: reason.to_string(),
        }
    }
}

impl Display for ViewFailed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} on {}: {}", self.selector, self.target, self.reason)
    }
}
