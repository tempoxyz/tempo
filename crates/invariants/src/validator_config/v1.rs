//! ValidatorConfig (V1) invariants over storage diffs and committed calls.

use std::{
    collections::{BTreeMap, BTreeSet},
    fmt,
};

use alloy_primitives::{Address, B256, U256};
use alloy_sol_types::SolCall;
use invariants_core::{Frame, check, ensure};
use tempo_precompiles::validator_config::ValidatorConfig;

use super::{
    IValidatorConfig, MAX_SCAN, MAX_VEC_INDEX, VALIDATOR_CONFIG_ADDRESS, Words, committed_calls,
    v1_validators,
};
use crate::{
    Check, Verdict,
    model::Reader,
    storage::{Change, Changed, Diff},
};

use IValidatorConfig::{
    addValidatorCall, changeOwnerCall, changeValidatorStatusByIndexCall, changeValidatorStatusCall,
    getNextFullDkgCeremonyCall, getValidatorsCall, ownerCall, setNextFullDkgCeremonyCall,
    updateValidatorCall, validatorCountCall, validatorsArrayCall, validatorsCall,
};

pub const APPEND_ONLY: &str = "TEMPO-VAL-APPEND-ONLY";
pub const RECORD: &str = "TEMPO-VAL-RECORD";
pub const AUTHZ: &str = "TEMPO-VAL-AUTHZ";
pub const CALL: &str = "TEMPO-VAL-CALL";

/// A V1 validator record decoded from storage.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Record {
    /// Ed25519 public key (zero when absent).
    pub public_key: B256,
    /// Whether the validator is active.
    pub active: bool,
    /// Position in `validators_array`.
    pub index: u64,
    /// Validator address stored inside the record.
    pub validator_address: Address,
    /// Inbound `<ip>:<port>` string.
    pub inbound_address: String,
    /// Outbound `<ip>:<port>` string.
    pub outbound_address: String,
}

impl Record {
    /// Whether this entry is completely empty (cleared or never written).
    fn is_empty(&self) -> bool {
        self.public_key.is_zero()
            && !self.active
            && self.index == 0
            && self.validator_address.is_zero()
            && self.inbound_address.is_empty()
            && self.outbound_address.is_empty()
    }

    /// Whether a validator is registered at this mapping entry.
    fn exists(&self) -> bool {
        !self.public_key.is_zero()
    }
}

/// A committed mutating call into V1.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct V1Call {
    /// Caller address.
    pub caller: Address,
    /// Decoded call payload.
    pub called: Called,
}

/// Decoded V1 mutating call arguments.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Called {
    AddValidator(addValidatorCall),
    UpdateValidator(updateValidatorCall),
    ChangeValidatorStatus(changeValidatorStatusCall),
    ChangeValidatorStatusByIndex(changeValidatorStatusByIndexCall),
    ChangeOwner(changeOwnerCall),
    SetNextFullDkgCeremony(setNextFullDkgCeremonyCall),
    Unknown([u8; 4]),
}

/// What a step changed of ValidatorConfig V1, plus surrounding storage needed by its checks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Flows {
    /// Whether this snapshot comes from a step (rather than a pre-state checked on its own).
    pub has_step: bool,
    /// Whether the step wrote any V1 storage slot.
    pub wrote_storage: bool,
    /// Contract owner before and after the step.
    pub owner: Option<Change<Address>>,
    /// Next full DKG ceremony epoch before and after the step.
    pub next_dkg: Option<Change<u64>>,
    /// Validator array length before and after the step.
    pub count: Option<Change<u64>>,
    /// `validators_array[i]` values before the step.
    pub array_before: BTreeMap<u64, Address>,
    /// `validators_array[i]` values after the step.
    pub array_after: BTreeMap<u64, Address>,
    /// Array indices written during the step.
    pub array_written: BTreeSet<u64>,
    /// `validators[addr]` records before the step.
    pub records_before: BTreeMap<Address, Record>,
    /// `validators[addr]` records after the step.
    pub records_after: BTreeMap<Address, Record>,
    /// Validator mapping keys written during the step.
    pub records_written: BTreeSet<Address>,
    /// Committed mutating calls into V1 during the transaction, `None` when calls were not
    /// traced or the step was not a transaction.
    pub calls: Option<Vec<V1Call>>,
}

impl fmt::Display for Flows {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "validator_config={VALIDATOR_CONFIG_ADDRESS}")
    }
}

impl Flows {
    /// Reads V1 storage around `diff` (or the current state when `diff` is `None`).
    pub fn read<R: Reader>(reader: &mut R, diff: Option<&Diff>) -> Self {
        let v1 = ValidatorConfig::new();
        let reader = std::cell::RefCell::new(reader);
        let sload =
            |addr: Address, slot: U256| -> Option<U256> { reader.borrow_mut().sload(addr, slot) };
        let after_words = Words::after(VALIDATOR_CONFIG_ADDRESS, &sload);
        let before_words = diff.map(|d| Words::before(VALIDATOR_CONFIG_ADDRESS, &sload, d));

        let owner = match diff {
            Some(d) => super::read_around(&reader, d, &v1.owner),
            None => reader.borrow_mut().read(&v1.owner).map(|v| Change {
                before: v,
                after: v,
            }),
        };
        let next_dkg = match diff {
            Some(d) => super::read_around(&reader, d, &v1.next_dkg_ceremony),
            None => reader
                .borrow_mut()
                .read(&v1.next_dkg_ceremony)
                .map(|v| Change {
                    before: v,
                    after: v,
                }),
        };
        let count = match (
            &before_words,
            after_words.len(v1.validators_array.len_slot()),
        ) {
            (Some(bw), Some(after)) => bw
                .len(v1.validators_array.len_slot())
                .map(|before| Change { before, after }),
            (None, Some(after)) => Some(Change {
                before: after,
                after,
            }),
            _ => None,
        };

        let calls = diff.and_then(|d| {
            d.ran.tx()?;
            d.calls.as_ref()?;
            Some(
                committed_calls(d, VALIDATOR_CONFIG_ADDRESS)
                    .filter_map(decode_call)
                    .collect::<Vec<_>>(),
            )
        });

        let mut array_written = BTreeSet::new();
        let mut records_written = BTreeSet::new();
        let mut array_indices = BTreeSet::new();
        let mut record_addrs = BTreeSet::new();

        if let Some(d) = diff {
            let (_, written_idx) = v1.validators_array.changed(d);
            for idx in written_idx {
                let idx = idx as u64;
                array_written.insert(idx);
                array_indices.insert(idx);
            }
            for (addr, _) in v1_validators().changed(d) {
                records_written.insert(addr);
                record_addrs.insert(addr);
            }
        }
        if let Some(c) = count {
            for idx in 0..c.after.min(MAX_SCAN as u64) {
                array_indices.insert(idx);
            }
            for idx in 0..c.before.min(MAX_SCAN as u64) {
                array_indices.insert(idx);
            }
        }
        if let Some(calls) = &calls {
            for call in calls {
                match &call.called {
                    Called::AddValidator(c) => {
                        record_addrs.insert(c.newValidatorAddress);
                    }
                    Called::UpdateValidator(c) => {
                        record_addrs.insert(call.caller);
                        record_addrs.insert(c.newValidatorAddress);
                    }
                    Called::ChangeValidatorStatus(c) => {
                        record_addrs.insert(c.validator);
                    }
                    Called::ChangeValidatorStatusByIndex(c) => {
                        array_indices.insert(c.index);
                    }
                    Called::ChangeOwner(_)
                    | Called::SetNextFullDkgCeremony(_)
                    | Called::Unknown(_) => {}
                }
            }
        }

        let mut array_before = BTreeMap::new();
        let mut array_after = BTreeMap::new();
        for &idx in &array_indices {
            if idx <= MAX_VEC_INDEX
                && let Ok(i) = usize::try_from(idx)
            {
                let slot = &v1.validators_array[i];
                if let Some(addr) = after_words.slot(slot) {
                    array_after.insert(idx, addr);
                    record_addrs.insert(addr);
                }
                if let Some(bw) = &before_words
                    && let Some(addr) = bw.slot(slot)
                {
                    array_before.insert(idx, addr);
                    record_addrs.insert(addr);
                }
            }
        }

        let mut records_before = BTreeMap::new();
        let mut records_after = BTreeMap::new();
        let mut extra_indices = Vec::new();
        for &addr in &record_addrs {
            if let Some(rec) = load_record(&after_words, addr) {
                if rec.exists() && !array_indices.contains(&rec.index) {
                    extra_indices.push(rec.index);
                }
                records_after.insert(addr, rec);
            }
            if let Some(bw) = &before_words
                && let Some(rec) = load_record(bw, addr)
            {
                if rec.exists() && !array_indices.contains(&rec.index) {
                    extra_indices.push(rec.index);
                }
                records_before.insert(addr, rec);
            }
        }
        for idx in extra_indices {
            if idx <= MAX_VEC_INDEX
                && let Ok(i) = usize::try_from(idx)
            {
                let slot = &v1.validators_array[i];
                if let Some(addr) = after_words.slot(slot) {
                    array_after.insert(idx, addr);
                }
                if let Some(bw) = &before_words
                    && let Some(addr) = bw.slot(slot)
                {
                    array_before.insert(idx, addr);
                }
            }
        }

        let wrote_storage = diff.is_some_and(|d| {
            d.contracts()
                .any(|contract| contract == VALIDATOR_CONFIG_ADDRESS)
        });

        Self {
            has_step: diff.is_some(),
            wrote_storage,
            owner,
            next_dkg,
            count,
            array_before,
            array_after,
            array_written,
            records_before,
            records_after,
            records_written,
            calls,
        }
    }
}

fn load_record(words: &Words<'_>, addr: Address) -> Option<Record> {
    let handler = &v1_validators()[addr];
    Some(Record {
        public_key: words.slot(&handler.public_key)?,
        active: words.slot(&handler.active)?,
        index: words.slot(&handler.index)?,
        validator_address: words.slot(&handler.validator_address)?,
        inbound_address: words.string(&handler.inbound_address)?,
        outbound_address: words.string(&handler.outbound_address)?,
    })
}

/// Returns whether `diff` holds any committed mutating (or unknown-selector) call to V1.
pub(crate) fn has_mutating_call(diff: &Diff) -> bool {
    committed_calls(diff, VALIDATOR_CONFIG_ADDRESS).any(|frame| decode_call(frame).is_some())
}

fn decode_call(frame: &Frame) -> Option<V1Call> {
    let selector: [u8; 4] = frame.input.get(..4)?.try_into().ok()?;
    let called = match selector {
        ownerCall::SELECTOR
        | getValidatorsCall::SELECTOR
        | getNextFullDkgCeremonyCall::SELECTOR
        | validatorsArrayCall::SELECTOR
        | validatorsCall::SELECTOR
        | validatorCountCall::SELECTOR => return None,
        addValidatorCall::SELECTOR => Called::AddValidator(frame.decode()?),
        updateValidatorCall::SELECTOR => Called::UpdateValidator(frame.decode()?),
        changeValidatorStatusCall::SELECTOR => Called::ChangeValidatorStatus(frame.decode()?),
        changeValidatorStatusByIndexCall::SELECTOR => {
            Called::ChangeValidatorStatusByIndex(frame.decode()?)
        }
        changeOwnerCall::SELECTOR => Called::ChangeOwner(frame.decode()?),
        setNextFullDkgCeremonyCall::SELECTOR => Called::SetNextFullDkgCeremony(frame.decode()?),
        other => Called::Unknown(other),
    };
    Some(V1Call {
        caller: frame.caller,
        called,
    })
}

pub const CHECKS: &[Check<Flows>] = &[
    check! {
        id: APPEND_ONLY,
        doc: "The V1 validator count never decreases.",
        covers: ["TEMPO-VAL2"],
        judge: |f: &Flows| {
            if !f.has_step {
                return None;
            }
            let count = f.count?;
            ensure!(
                count.after >= count.before,
                "validator count fell {} -> {}",
                count.before,
                count.after
            )
        },
    },
    check! {
        id: RECORD,
        doc: "Every V1 validator in the array has a non-zero public key, matching address, sequential index and unique address in the array, and every live mapping entry sits at its index in the array.",
        covers: ["TEMPO-VAL2", "TEMPO-VAL9", "TEMPO-VAL10", "TEMPO-VAL15", "TEMPO-VAL16"],
        judge: |f: &Flows| {
            let mut judged = false;
            let mut seen = BTreeMap::new();
            if let Some(count) = f.count {
                for (&idx, &addr) in &f.array_after {
                    if idx >= count.after {
                        continue;
                    }
                    judged = true;
                    if let Some(prev) = seen.insert(addr, idx) {
                        return Some(Verdict::Broken(format!(
                            "duplicate validator address {addr} at array indices {prev} and {idx}"
                        )));
                    }
                    if let Some(rec) = f.records_after.get(&addr) {
                        if !rec.exists() {
                            return Some(Verdict::Broken(format!(
                                "array[{idx}] = {addr} has zero public key"
                            )));
                        }
                        if rec.validator_address != addr {
                            return Some(Verdict::Broken(format!(
                                "array[{idx}] = {addr} stores validator_address {}",
                                rec.validator_address
                            )));
                        }
                        if rec.index != idx {
                            return Some(Verdict::Broken(format!(
                                "array[{idx}] = {addr} stores index {}",
                                rec.index
                            )));
                        }
                    }
                }
            }
            for &addr in &f.records_written {
                let Some(rec) = f.records_after.get(&addr) else {
                    continue;
                };
                judged = true;
                if !rec.exists() {
                    if !rec.is_empty() {
                        return Some(Verdict::Broken(format!(
                            "deleted validator {addr} left stale fields: {rec:?}"
                        )));
                    }
                    continue;
                }
                if rec.validator_address != addr {
                    return Some(Verdict::Broken(format!(
                        "validator {addr} stores validator_address {}",
                        rec.validator_address
                    )));
                }
                if let Some(count) = f.count
                    && rec.index >= count.after
                {
                    return Some(Verdict::Broken(format!(
                        "validator {addr} has index {} >= count {}",
                        rec.index, count.after
                    )));
                }
                if let Some(&at_index) = f.array_after.get(&rec.index)
                    && at_index != addr
                {
                    return Some(Verdict::Broken(format!(
                        "validator {addr} claims index {} but array holds {at_index}",
                        rec.index
                    )));
                }
            }
            judged.then_some(Verdict::Holds)
        },
    },
    check! {
        id: AUTHZ,
        doc: "Only the V1 owner adds validators, changes statuses, transfers ownership or sets the DKG epoch, and only a registered validator calls updateValidator.",
        covers: ["TEMPO-VAL1", "TEMPO-VAL4", "TEMPO-VAL5", "TEMPO-VAL8", "TEMPO-VAL13"],
        judge: |f: &Flows| {
            let calls = f.calls.as_ref().filter(|c| !c.is_empty())?;
            let mut owner = f.owner.map(|o| o.before);
            let mut exists: BTreeMap<Address, bool> = f
                .records_before
                .iter()
                .map(|(&addr, rec)| (addr, rec.exists()))
                .collect();
            for call in calls {
                match &call.called {
                    Called::AddValidator(c) => {
                        let cur = owner?;
                        if call.caller != cur {
                            return Some(Verdict::Broken(format!(
                                "non-owner {} called addValidator (owner {cur})",
                                call.caller
                            )));
                        }
                        exists.insert(c.newValidatorAddress, true);
                    }
                    Called::UpdateValidator(c) => {
                        let is_val = *exists.get(&call.caller)?;
                        if !is_val {
                            return Some(Verdict::Broken(format!(
                                "non-validator {} called updateValidator",
                                call.caller
                            )));
                        }
                        if c.newValidatorAddress != call.caller {
                            exists.insert(call.caller, false);
                            exists.insert(c.newValidatorAddress, true);
                        }
                    }
                    Called::ChangeValidatorStatus(_) => {
                        let cur = owner?;
                        if call.caller != cur {
                            return Some(Verdict::Broken(format!(
                                "non-owner {} called changeValidatorStatus (owner {cur})",
                                call.caller
                            )));
                        }
                    }
                    Called::ChangeValidatorStatusByIndex(_) => {
                        let cur = owner?;
                        if call.caller != cur {
                            return Some(Verdict::Broken(format!(
                                "non-owner {} called changeValidatorStatusByIndex (owner {cur})",
                                call.caller
                            )));
                        }
                    }
                    Called::ChangeOwner(c) => {
                        let cur = owner?;
                        if call.caller != cur {
                            return Some(Verdict::Broken(format!(
                                "non-owner {} called changeOwner (owner {cur})",
                                call.caller
                            )));
                        }
                        owner = Some(c.newOwner);
                    }
                    Called::SetNextFullDkgCeremony(_) => {
                        let cur = owner?;
                        if call.caller != cur {
                            return Some(Verdict::Broken(format!(
                                "non-owner {} called setNextFullDkgCeremony (owner {cur})",
                                call.caller
                            )));
                        }
                    }
                    Called::Unknown(sel) => {
                        return Some(Verdict::Broken(format!(
                            "unknown V1 selector 0x{} committed",
                            alloy_primitives::hex::encode(sel)
                        )));
                    }
                }
            }
            Some(Verdict::Holds)
        },
    },
    check! {
        id: CALL,
        doc: "Each committed V1 call obeys its preconditions and the step's V1 storage changes match replaying its committed calls.",
        covers: [
            "TEMPO-VAL2",
            "TEMPO-VAL3",
            "TEMPO-VAL6",
            "TEMPO-VAL7",
            "TEMPO-VAL9",
            "TEMPO-VAL10",
            "TEMPO-VAL11",
            "TEMPO-VAL12",
            "TEMPO-VAL14",
            "TEMPO-VAL15",
            "TEMPO-VAL16",
        ],
        judge: |f: &Flows| judge_calls(f),
    },
];

fn judge_calls(f: &Flows) -> Option<Verdict> {
    let calls = f.calls.as_ref()?;
    if calls.is_empty() && !f.wrote_storage {
        return None;
    }
    let mut owner = f.owner.map(|o| o.before);
    let mut next_dkg = f.next_dkg.map(|d| d.before);
    let mut count = f.count.map(|c| c.before);
    let mut array = f.array_before.clone();
    let mut records: BTreeMap<Address, Option<Record>> = f
        .records_before
        .iter()
        .map(|(&addr, rec)| (addr, rec.exists().then(|| rec.clone())))
        .collect();
    let mut touched_array = f.array_written.clone();
    let mut touched_records = f.records_written.clone();

    for call in calls {
        match &call.called {
            Called::AddValidator(c) => {
                if c.publicKey.is_zero() {
                    return Some(Verdict::Broken(
                        "addValidator accepted zero public key".into(),
                    ));
                }
                let existing = records.get(&c.newValidatorAddress)?;
                if existing.is_some() {
                    return Some(Verdict::Broken(format!(
                        "addValidator overwrote existing validator {}",
                        c.newValidatorAddress
                    )));
                }
                let idx = count?;
                records.insert(
                    c.newValidatorAddress,
                    Some(Record {
                        public_key: c.publicKey,
                        active: c.active,
                        index: idx,
                        validator_address: c.newValidatorAddress,
                        inbound_address: c.inboundAddress.clone(),
                        outbound_address: c.outboundAddress.clone(),
                    }),
                );
                array.insert(idx, c.newValidatorAddress);
                touched_array.insert(idx);
                touched_records.insert(c.newValidatorAddress);
                count = Some(idx.checked_add(1)?);
            }
            Called::UpdateValidator(c) => {
                if c.publicKey.is_zero() {
                    return Some(Verdict::Broken(
                        "updateValidator accepted zero public key".into(),
                    ));
                }
                let old = records.get(&call.caller)?.clone()?;
                if c.newValidatorAddress != call.caller {
                    let target = records.get(&c.newValidatorAddress)?;
                    if target.is_some() {
                        return Some(Verdict::Broken(format!(
                            "updateValidator rotated into existing validator {}",
                            c.newValidatorAddress
                        )));
                    }
                    records.insert(call.caller, None);
                    array.insert(old.index, c.newValidatorAddress);
                    touched_array.insert(old.index);
                    touched_records.insert(call.caller);
                }
                records.insert(
                    c.newValidatorAddress,
                    Some(Record {
                        public_key: c.publicKey,
                        active: old.active,
                        index: old.index,
                        validator_address: c.newValidatorAddress,
                        inbound_address: c.inboundAddress.clone(),
                        outbound_address: c.outboundAddress.clone(),
                    }),
                );
                touched_records.insert(c.newValidatorAddress);
            }
            Called::ChangeValidatorStatus(c) => {
                let mut rec = records.get(&c.validator)?.clone()?;
                rec.active = c.active;
                records.insert(c.validator, Some(rec));
                touched_records.insert(c.validator);
            }
            Called::ChangeValidatorStatusByIndex(c) => {
                let cur_count = count?;
                if c.index >= cur_count {
                    return Some(Verdict::Broken(format!(
                        "changeValidatorStatusByIndex accepted index {} >= count {cur_count}",
                        c.index
                    )));
                }
                let addr = *array.get(&c.index)?;
                let mut rec = records.get(&addr)?.clone()?;
                rec.active = c.active;
                records.insert(addr, Some(rec));
                touched_records.insert(addr);
            }
            Called::ChangeOwner(c) => {
                owner = Some(c.newOwner);
            }
            Called::SetNextFullDkgCeremony(c) => {
                next_dkg = Some(c.epoch);
            }
            Called::Unknown(sel) => {
                return Some(Verdict::Broken(format!(
                    "unknown V1 selector 0x{} committed",
                    alloy_primitives::hex::encode(sel)
                )));
            }
        }
    }

    if let (Some(expected), Some(actual)) = (owner, f.owner)
        && expected != actual.after
    {
        return Some(Verdict::Broken(format!(
            "owner after step is {}, expected {expected}",
            actual.after
        )));
    }
    if let (Some(expected), Some(actual)) = (next_dkg, f.next_dkg)
        && expected != actual.after
    {
        return Some(Verdict::Broken(format!(
            "next_dkg_ceremony after step is {}, expected {expected}",
            actual.after
        )));
    }
    if let (Some(expected), Some(actual)) = (count, f.count)
        && expected != actual.after
    {
        return Some(Verdict::Broken(format!(
            "validator count after step is {}, expected {expected}",
            actual.after
        )));
    }
    for idx in touched_array {
        let (Some(&expected), Some(&actual)) = (array.get(&idx), f.array_after.get(&idx)) else {
            return None;
        };
        if expected != actual {
            return Some(Verdict::Broken(format!(
                "validators_array[{idx}] is {actual}, expected {expected}"
            )));
        }
    }
    for addr in touched_records {
        let (Some(expected), Some(actual)) = (records.get(&addr), f.records_after.get(&addr))
        else {
            return None;
        };
        match expected {
            Some(exp) if exp != actual => {
                return Some(Verdict::Broken(format!(
                    "validator {addr} after step is {actual:?}, expected {exp:?}"
                )));
            }
            None if !actual.is_empty() => {
                return Some(Verdict::Broken(format!(
                    "validator {addr} should be cleared, found {actual:?}"
                )));
            }
            _ => {}
        }
    }
    Some(Verdict::Holds)
}

#[cfg(test)]
mod tests {
    use super::*;

    use alloy_primitives::{Bytes, U256};
    use invariants_core::{CallKind, Outcome, Report};
    use test_case::test_case;

    use crate::validator_config::test_util::{State, put, put_string, run_step};

    const OWNER: Address = Address::repeat_byte(0x01);
    const OTHER: Address = Address::repeat_byte(0x02);
    const VAL1: Address = Address::repeat_byte(0x11);
    const VAL2: Address = Address::repeat_byte(0x22);
    const PK1: B256 = B256::repeat_byte(0xa1);
    const PK2: B256 = B256::repeat_byte(0xa2);

    fn call_frame(caller: Address, call: &impl SolCall) -> Frame {
        Frame {
            parent: None,
            kind: CallKind::Call,
            caller,
            target: VALIDATOR_CONFIG_ADDRESS,
            input: call.abi_encode().into(),
            value: U256::ZERO,
            outcome: Outcome::Return(Bytes::new()),
            committed: true,
            logs: 0..0,
        }
    }

    fn seed_owner(state: &mut State, owner: Address) {
        let v1 = ValidatorConfig::new();
        put(state, &v1.owner, owner);
    }

    fn put_val(state: &mut State, addr: Address, rec: &Record) {
        let h = &super::v1_validators()[addr];
        put(state, &h.public_key, rec.public_key);
        put(state, &h.active, rec.active);
        put(state, &h.index, rec.index);
        put(state, &h.validator_address, rec.validator_address);
        put_string(
            state,
            VALIDATOR_CONFIG_ADDRESS,
            h.inbound_address.base_slot(),
            &rec.inbound_address,
        );
        put_string(
            state,
            VALIDATOR_CONFIG_ADDRESS,
            h.outbound_address.base_slot(),
            &rec.outbound_address,
        );
    }

    fn put_array(state: &mut State, addrs: &[Address]) {
        let v1 = ValidatorConfig::new();
        put(
            state,
            &tempo_precompiles::storage::Slot::<U256>::new(
                v1.validators_array.len_slot(),
                VALIDATOR_CONFIG_ADDRESS,
            ),
            U256::from(addrs.len()),
        );
        for (i, &addr) in addrs.iter().enumerate() {
            put(state, &v1.validators_array[i], addr);
        }
    }

    fn val(addr: Address, pk: B256, index: u64, active: bool) -> Record {
        Record {
            public_key: pk,
            active,
            index,
            validator_address: addr,
            inbound_address: "192.168.1.1:8000".into(),
            outbound_address: "192.168.1.1:9000".into(),
        }
    }

    fn fired(flows: &Flows) -> Vec<String> {
        let mut report = Report::default();
        report.run(CHECKS, flows, None);
        report
            .violations
            .into_iter()
            .map(|v| v.id.into_owned())
            .collect()
    }

    #[test]
    fn valid_add_and_rotate_hold_every_v1_check() {
        let add = addValidatorCall {
            newValidatorAddress: VAL1,
            publicKey: PK1,
            active: true,
            inboundAddress: "192.168.1.1:8000".into(),
            outboundAddress: "192.168.1.1:9000".into(),
        };
        let rot = updateValidatorCall {
            newValidatorAddress: VAL2,
            publicKey: PK2,
            inboundAddress: "192.168.1.2:8000".into(),
            outboundAddress: "192.168.1.2:9000".into(),
        };
        let (mut after, diff) = run_step(
            |s| seed_owner(s, OWNER),
            |s| {
                put_array(s, &[VAL2]);
                put_val(
                    s,
                    VAL2,
                    &Record {
                        public_key: PK2,
                        active: true,
                        index: 0,
                        validator_address: VAL2,
                        inbound_address: "192.168.1.2:8000".into(),
                        outbound_address: "192.168.1.2:9000".into(),
                    },
                );
            },
            Vec::new(),
            Some(vec![call_frame(OWNER, &add), call_frame(VAL1, &rot)]),
        );
        let flows = Flows::read(&mut after, Some(&diff));
        assert_eq!(fired(&flows), Vec::<String>::new());
    }

    #[test_case(OWNER, OTHER => vec![AUTHZ.to_string()] ; "non-owner addValidator")]
    #[test_case(OWNER, OWNER => Vec::<String>::new() ; "owner addValidator")]
    fn v1_owner_authz(owner: Address, caller: Address) -> Vec<String> {
        let add = addValidatorCall {
            newValidatorAddress: VAL1,
            publicKey: PK1,
            active: true,
            inboundAddress: "192.168.1.1:8000".into(),
            outboundAddress: "192.168.1.1:9000".into(),
        };
        let (mut after, diff) = run_step(
            |s| seed_owner(s, owner),
            |s| {
                put_array(s, &[VAL1]);
                put_val(s, VAL1, &val(VAL1, PK1, 0, true));
            },
            Vec::new(),
            Some(vec![call_frame(caller, &add)]),
        );
        fired(&Flows::read(&mut after, Some(&diff)))
    }

    #[test]
    fn shrinking_count_and_bad_index_fire() {
        let (mut after, diff) = run_step(
            |s| {
                seed_owner(s, OWNER);
                put_array(s, &[VAL1, VAL2]);
                put_val(s, VAL1, &val(VAL1, PK1, 0, true));
                put_val(s, VAL2, &val(VAL2, PK2, 1, true));
            },
            |s| {
                put_array(s, &[VAL1]);
                put_val(s, VAL1, &val(VAL1, PK1, 3, true));
            },
            Vec::new(),
            Some(Vec::new()),
        );
        let ids = fired(&Flows::read(&mut after, Some(&diff)));
        assert!(ids.iter().any(|id| id == APPEND_ONLY), "{ids:?}");
        assert!(ids.iter().any(|id| id == RECORD), "{ids:?}");
        assert!(ids.iter().any(|id| id == CALL), "{ids:?}");
    }
}
