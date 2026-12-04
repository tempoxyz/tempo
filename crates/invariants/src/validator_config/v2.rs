//! ValidatorConfigV2 invariants over storage diffs, logs and committed calls.

use std::{
    collections::{BTreeMap, BTreeSet},
    fmt,
};

use alloy_primitives::{Address, B256, U256};
use alloy_sol_types::{SolCall, SolEventInterface};
use invariants_core::{CallKind, Frame, check, ensure};
use tempo_precompiles::{
    validator_config::ValidatorConfig, validator_config_v2::ValidatorConfigV2,
};

use super::{
    IValidatorConfigV2, MAX_SCAN, MAX_VEC_INDEX, VALIDATOR_CONFIG_ADDRESS,
    VALIDATOR_CONFIG_V2_ADDRESS, Words, committed_calls, ingress_key, is_valid_public_key,
    v1_validators, v2_validators,
};
use crate::{
    Check, TempoHardfork, Verdict,
    model::Reader,
    storage::{Change, Changed, Diff},
};

use IValidatorConfigV2::{
    IValidatorConfigV2Events, addValidatorCall, deactivateValidatorCall, getActiveValidatorsCall,
    getInitializedAtHeightCall, getNextNetworkIdentityRotationEpochCall, initializeIfMigratedCall,
    isInitializedCall, migrateValidatorCall, ownerCall, rotateValidatorCall, setFeeRecipientCall,
    setIpAddressesCall, setNetworkIdentityRotationEpochCall, transferOwnershipCall,
    transferValidatorOwnershipCall, validatorByAddressCall, validatorByIndexCall,
    validatorByPublicKeyCall, validatorCountCall,
};

pub const INIT_ONE_WAY: &str = "TEMPO-VALV2-INIT-ONE-WAY";
pub const APPEND_ONLY: &str = "TEMPO-VALV2-APPEND-ONLY";
pub const DELETE_ONCE: &str = "TEMPO-VALV2-DELETE-ONCE";
pub const HEIGHT: &str = "TEMPO-VALV2-HEIGHT";
pub const INDEX: &str = "TEMPO-VALV2-INDEX";
pub const ACTIVE_SUBSET: &str = "TEMPO-VALV2-ACTIVE-SUBSET";
pub const ADDRESS_LOOKUP: &str = "TEMPO-VALV2-ADDRESS-LOOKUP";
pub const PUBKEY_LOOKUP: &str = "TEMPO-VALV2-PUBKEY-LOOKUP";
pub const INGRESS_UNIQUE: &str = "TEMPO-VALV2-INGRESS-UNIQUE";
pub const MIGRATION_BOUND: &str = "TEMPO-VALV2-MIGRATION-BOUND";
pub const AUTHZ: &str = "TEMPO-VALV2-AUTHZ";
pub const CALL: &str = "TEMPO-VALV2-CALL";

/// V2 contract configuration packed in slot 0.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Config {
    /// Contract owner address.
    pub owner: Address,
    /// Whether V2 has finished initialization.
    pub is_init: bool,
    /// Block height at which initialization completed.
    pub init_at_height: u64,
    /// Number of V1 validators skipped during migration.
    pub migration_skipped_count: u8,
    /// Snapshotted V1 validator count captured on the first migration call.
    pub v1_validator_count: u8,
}

/// Partially loaded V2 validator record, with `None` for fields absent from an exact pre-state.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Record {
    /// Ed25519 communication public key.
    pub public_key: Option<B256>,
    /// Validator address.
    pub validator_address: Option<Address>,
    /// Inbound `<ip>:<port>` endpoint.
    pub ingress: Option<String>,
    /// Outbound `<ip>` endpoint.
    pub egress: Option<String>,
    /// Execution-layer fee recipient.
    pub fee_recipient: Option<Address>,
    /// Stored array index.
    pub index: Option<u64>,
    /// 1-indexed position in `active_indices` (0 when inactive).
    pub active_idx: Option<u64>,
    /// Block height at which this record was added or rotated.
    pub added_at_height: Option<u64>,
    /// Block height at which this record was deactivated (0 while active).
    pub deactivated_at_height: Option<u64>,
}

impl Record {
    /// Whether this record is currently active, accounting for degenerate height-0 blocks.
    fn is_active(&self, has_step: bool, block_number: u64) -> Option<bool> {
        let deact = self.deactivated_at_height?;
        if deact != 0 {
            return Some(false);
        }
        if has_step && block_number == 0 {
            return self.active_idx.map(|idx| idx != 0);
        }
        Some(true)
    }

    /// Whether every field other than `active_idx` present on both sides stayed equal.
    fn non_active_idx_eq(&self, other: &Self) -> bool {
        opt_eq(&self.public_key, &other.public_key)
            && opt_eq(&self.validator_address, &other.validator_address)
            && opt_eq(&self.ingress, &other.ingress)
            && opt_eq(&self.egress, &other.egress)
            && opt_eq(&self.fee_recipient, &other.fee_recipient)
            && opt_eq(&self.index, &other.index)
            && opt_eq(&self.added_at_height, &other.added_at_height)
            && opt_eq(&self.deactivated_at_height, &other.deactivated_at_height)
    }

    /// Whether every field present on both sides stayed equal.
    fn all_present_eq(&self, other: &Self) -> bool {
        self.non_active_idx_eq(other) && opt_eq(&self.active_idx, &other.active_idx)
    }
}

fn opt_eq<T: PartialEq>(a: &Option<T>, b: &Option<T>) -> bool {
    match (a, b) {
        (Some(a), Some(b)) => a == b,
        _ => true,
    }
}

/// V1 validator data read for verifying `migrateValidator` calls.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct V1Source {
    /// V1 validator address.
    pub validator_address: Address,
    /// V1 Ed25519 public key.
    pub public_key: B256,
    /// Whether the V1 validator was active.
    pub active: bool,
    /// V1 inbound address.
    pub inbound_address: String,
    /// V1 outbound address.
    pub outbound_address: String,
}

/// A committed mutating call into V2, with the V2 events its frame emitted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct V2Call {
    /// Caller address.
    pub caller: Address,
    /// Decoded call payload and return value.
    pub called: Called,
    /// V2 events emitted by this frame, in order.
    pub events: Vec<IValidatorConfigV2Events>,
}

/// Decoded V2 mutating call arguments.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Called {
    AddValidator(addValidatorCall, Option<u64>),
    DeactivateValidator(deactivateValidatorCall),
    RotateValidator(rotateValidatorCall),
    SetFeeRecipient(setFeeRecipientCall),
    SetIpAddresses(setIpAddressesCall),
    TransferValidatorOwnership(transferValidatorOwnershipCall),
    TransferOwnership(transferOwnershipCall),
    SetNetworkIdentityRotationEpoch(setNetworkIdentityRotationEpochCall),
    MigrateValidator(migrateValidatorCall),
    InitializeIfMigrated,
    Unknown([u8; 4]),
}

/// What a step changed of ValidatorConfigV2, plus surrounding storage needed by its checks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Flows {
    /// Whether this snapshot comes from a step (rather than a pre-state checked on its own).
    pub has_step: bool,
    /// Block height of the step (0 when checking a pre-state).
    pub block_number: u64,
    /// Whether the step wrote any V2 storage slot.
    pub wrote_storage: bool,
    /// Whether the step emitted any V2 log.
    pub emitted_logs: bool,
    /// Contract config before and after the step.
    pub config: Option<Change<Config>>,
    /// Next network identity rotation epoch before and after the step.
    pub next_dkg: Option<Change<u64>>,
    /// Total validator count (`validators.len`) before and after the step.
    pub count: Option<Change<u64>>,
    /// Active validator count (`active_indices.len`) before and after the step.
    pub active_count: Option<Change<u64>>,
    /// Validator records before the step.
    pub validators_before: BTreeMap<u64, Record>,
    /// Validator records after the step.
    pub validators_after: BTreeMap<u64, Record>,
    /// Validator indices written during the step.
    pub validators_written: BTreeSet<u64>,
    /// `active_indices[pos]` values after the step (1-indexed global validator positions).
    pub active_indices_after: BTreeMap<u64, u64>,
    /// `address_to_index[addr]` values before and after the step.
    pub addr_to_idx: BTreeMap<Address, Change<u64>>,
    /// `address_to_index` keys written during the step.
    pub addr_to_idx_written: BTreeSet<Address>,
    /// `pubkey_to_index[pk]` values before and after the step.
    pub pubkey_to_idx: BTreeMap<B256, Change<u64>>,
    /// `pubkey_to_index` keys written during the step.
    pub pubkey_to_idx_written: BTreeSet<B256>,
    /// `active_ingress_ips[key]` values before and after the step.
    pub active_ingress: BTreeMap<B256, Change<bool>>,
    /// `active_ingress_ips` keys written during the step.
    pub active_ingress_written: BTreeSet<B256>,
    /// V1 owner when readable for migration checks.
    pub v1_owner: Option<Address>,
    /// V1 validator count when readable for migration checks.
    pub v1_count: Option<u64>,
    /// V1 next DKG epoch when readable for migration checks.
    pub v1_next_dkg: Option<u64>,
    /// V1 validators referenced by `migrateValidator(idx)` calls.
    pub v1_validators: BTreeMap<u64, V1Source>,
    /// Committed mutating calls into V2 during the transaction, `None` when calls were not
    /// traced or the step was not a transaction.
    pub calls: Option<Vec<V2Call>>,
}

impl fmt::Display for Flows {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "validator_config_v2={VALIDATOR_CONFIG_V2_ADDRESS}")
    }
}

impl Flows {
    /// Reads V2 storage around `diff` (or the current state when `diff` is `None`).
    pub fn read<R: Reader>(reader: &mut R, diff: Option<&Diff>, block_number: u64) -> Self {
        let v2 = ValidatorConfigV2::new();
        let reader = std::cell::RefCell::new(reader);
        let sload =
            |addr: Address, slot: U256| -> Option<U256> { reader.borrow_mut().sload(addr, slot) };
        let after_words = Words::after(VALIDATOR_CONFIG_V2_ADDRESS, &sload);
        let before_words = diff.map(|d| Words::before(VALIDATOR_CONFIG_V2_ADDRESS, &sload, d));

        let config = match (&before_words, load_config(&after_words, &v2)) {
            (Some(bw), Some(after)) => load_config(bw, &v2).map(|before| Change { before, after }),
            (None, Some(after)) => Some(Change {
                before: after,
                after,
            }),
            _ => None,
        };
        let next_dkg = match diff {
            Some(d) => super::read_around(&reader, d, &v2.next_network_identity_rotation_epoch),
            None => reader
                .borrow_mut()
                .read(&v2.next_network_identity_rotation_epoch)
                .map(|v| Change {
                    before: v,
                    after: v,
                }),
        };
        let v2_vals = v2_validators();
        let count = read_len_change(&before_words, &after_words, v2_vals.len_slot());
        let active_count =
            read_len_change(&before_words, &after_words, v2.active_indices.len_slot());

        let calls = diff.and_then(|d| {
            d.ran.tx()?;
            d.calls.as_ref()?;
            Some(
                committed_calls(d, VALIDATOR_CONFIG_V2_ADDRESS)
                    .filter_map(|frame| decode_call(d, frame))
                    .collect::<Vec<_>>(),
            )
        });

        let mut validators_written = BTreeSet::new();
        let mut val_indices = BTreeSet::new();
        let mut active_pos = BTreeSet::new();
        let mut addr_keys = BTreeSet::new();
        let mut addr_to_idx_written = BTreeSet::new();
        let mut pubkey_keys = BTreeSet::new();
        let mut pubkey_to_idx_written = BTreeSet::new();
        let mut ingress_keys = BTreeSet::new();
        let mut active_ingress_written = BTreeSet::new();

        if let Some(d) = diff {
            for idx in v2_vals.changed(d).1 {
                let idx = idx as u64;
                validators_written.insert(idx);
                val_indices.insert(idx);
            }
            for pos in v2.active_indices.changed(d).1 {
                active_pos.insert(pos as u64);
            }
            for (addr, _) in v2.address_to_index.changed(d) {
                addr_to_idx_written.insert(addr);
                addr_keys.insert(addr);
            }
            for (pk, _) in v2.pubkey_to_index.changed(d) {
                pubkey_to_idx_written.insert(pk);
                pubkey_keys.insert(pk);
            }
            for (hash, _) in v2.active_ingress_ips.changed(d) {
                active_ingress_written.insert(hash);
                ingress_keys.insert(hash);
            }
        }
        if let Some(c) = count {
            for idx in 0..c.after.min(MAX_SCAN as u64) {
                val_indices.insert(idx);
            }
        }
        if let Some(ac) = active_count {
            for pos in 0..ac.after.min(MAX_SCAN as u64) {
                active_pos.insert(pos);
            }
        }

        let mut migrate_v1_indices = BTreeSet::new();
        let mut has_migration_call = false;
        if let Some(calls) = &calls {
            for call in calls {
                match &call.called {
                    Called::AddValidator(c, _) => {
                        addr_keys.insert(c.validatorAddress);
                        pubkey_keys.insert(c.publicKey);
                        if let Some(hash) = ingress_key(&c.ingress) {
                            ingress_keys.insert(hash);
                        }
                    }
                    Called::DeactivateValidator(c) => {
                        val_indices.insert(c.idx);
                    }
                    Called::RotateValidator(c) => {
                        val_indices.insert(c.idx);
                        pubkey_keys.insert(c.publicKey);
                        if let Some(hash) = ingress_key(&c.ingress) {
                            ingress_keys.insert(hash);
                        }
                    }
                    Called::SetFeeRecipient(c) => {
                        val_indices.insert(c.idx);
                    }
                    Called::SetIpAddresses(c) => {
                        val_indices.insert(c.idx);
                        if let Some(hash) = ingress_key(&c.ingress) {
                            ingress_keys.insert(hash);
                        }
                    }
                    Called::TransferValidatorOwnership(c) => {
                        val_indices.insert(c.idx);
                        addr_keys.insert(c.newAddress);
                    }
                    Called::MigrateValidator(c) => {
                        has_migration_call = true;
                        migrate_v1_indices.insert(c.idx);
                    }
                    Called::InitializeIfMigrated => {
                        has_migration_call = true;
                    }
                    Called::TransferOwnership(_)
                    | Called::SetNetworkIdentityRotationEpoch(_)
                    | Called::Unknown(_) => {}
                }
            }
        }

        // Read V1 source state when uninitialized or executing migration calls.
        let (v1_owner, v1_count, v1_next_dkg, v1_validators) =
            if has_migration_call || config.is_some_and(|c| !c.after.is_init) {
                read_v1_for_migration(&sload, diff, &migrate_v1_indices)
            } else {
                (None, None, None, BTreeMap::new())
            };
        for src in v1_validators.values() {
            addr_keys.insert(src.validator_address);
            pubkey_keys.insert(src.public_key);
            if let Some(hash) = ingress_key(&src.inbound_address) {
                ingress_keys.insert(hash);
            }
        }

        // Read active_indices and pull any referenced validator indices into `val_indices`.
        let mut active_indices_after = BTreeMap::new();
        for &pos in &active_pos {
            if pos > MAX_VEC_INDEX || active_count.is_some_and(|ac| pos >= ac.after) {
                continue;
            }
            if let Ok(p) = usize::try_from(pos)
                && let Some(idx1) = after_words.slot(&v2.active_indices[p])
            {
                active_indices_after.insert(pos, idx1);
                if idx1 > 0 {
                    val_indices.insert(idx1 - 1);
                }
            }
        }

        // Read address_to_index and pubkey_to_index, pulling referenced validator indices in too.
        let mut addr_to_idx = BTreeMap::new();
        for &addr in &addr_keys {
            if let Some(change) =
                read_change(&before_words, &after_words, &v2.address_to_index[addr])
            {
                if change.before > 0 {
                    val_indices.insert(change.before - 1);
                }
                if change.after > 0 {
                    val_indices.insert(change.after - 1);
                }
                addr_to_idx.insert(addr, change);
            }
        }
        let mut pubkey_to_idx = BTreeMap::new();
        for &pk in &pubkey_keys {
            if let Some(change) = read_change(&before_words, &after_words, &v2.pubkey_to_index[pk])
            {
                if change.before > 0 {
                    val_indices.insert(change.before - 1);
                }
                if change.after > 0 {
                    val_indices.insert(change.after - 1);
                }
                pubkey_to_idx.insert(pk, change);
            }
        }

        let mut validators_before = BTreeMap::new();
        let mut validators_after = BTreeMap::new();
        let mut extra_addrs = Vec::new();
        let mut extra_pubkeys = Vec::new();
        let mut extra_ingress = Vec::new();
        let mut extra_active_pos = Vec::new();

        for &idx in &val_indices {
            let Some(i) = usize::try_from(idx)
                .ok()
                .filter(|&i| idx <= MAX_VEC_INDEX && i.checked_mul(6).is_some())
            else {
                continue;
            };
            if count.is_none_or(|c| idx < c.after) {
                let rec = load_record(&after_words, i);
                if let Some(addr) = rec.validator_address
                    && !addr_to_idx.contains_key(&addr)
                {
                    extra_addrs.push(addr);
                }
                if let Some(pk) = rec.public_key
                    && !pubkey_to_idx.contains_key(&pk)
                {
                    extra_pubkeys.push(pk);
                }
                if let Some(ing) = &rec.ingress
                    && let Some(hash) = ingress_key(ing)
                {
                    extra_ingress.push(hash);
                }
                if let Some(aidx) = rec.active_idx
                    && aidx > 0
                    && !active_indices_after.contains_key(&(aidx - 1))
                {
                    extra_active_pos.push(aidx - 1);
                }
                validators_after.insert(idx, rec);
            }
            if let Some(bw) = &before_words
                && count.is_none_or(|c| idx < c.before)
            {
                let rec = load_record(bw, i);
                if let Some(addr) = rec.validator_address
                    && !addr_to_idx.contains_key(&addr)
                {
                    extra_addrs.push(addr);
                }
                if let Some(pk) = rec.public_key
                    && !pubkey_to_idx.contains_key(&pk)
                {
                    extra_pubkeys.push(pk);
                }
                if let Some(ing) = &rec.ingress
                    && let Some(hash) = ingress_key(ing)
                {
                    extra_ingress.push(hash);
                }
                validators_before.insert(idx, rec);
            }
        }

        for addr in extra_addrs {
            if !addr_to_idx.contains_key(&addr)
                && let Some(change) =
                    read_change(&before_words, &after_words, &v2.address_to_index[addr])
            {
                addr_to_idx.insert(addr, change);
            }
        }
        for pk in extra_pubkeys {
            if !pubkey_to_idx.contains_key(&pk)
                && let Some(change) =
                    read_change(&before_words, &after_words, &v2.pubkey_to_index[pk])
            {
                pubkey_to_idx.insert(pk, change);
            }
        }
        ingress_keys.extend(extra_ingress);
        let mut active_ingress = BTreeMap::new();
        for hash in ingress_keys {
            if let Some(change) =
                read_change(&before_words, &after_words, &v2.active_ingress_ips[hash])
            {
                active_ingress.insert(hash, change);
            }
        }
        for pos in extra_active_pos {
            if pos > MAX_VEC_INDEX || active_count.is_some_and(|ac| pos >= ac.after) {
                continue;
            }
            if let Ok(p) = usize::try_from(pos)
                && let Some(idx1) = after_words.slot(&v2.active_indices[p])
            {
                active_indices_after.insert(pos, idx1);
            }
        }

        let wrote_storage = diff.is_some_and(|d| {
            d.contracts()
                .any(|contract| contract == VALIDATOR_CONFIG_V2_ADDRESS)
        });
        let emitted_logs =
            diff.is_some_and(|d| d.logs_from(VALIDATOR_CONFIG_V2_ADDRESS).next().is_some());

        Self {
            has_step: diff.is_some(),
            block_number,
            wrote_storage,
            emitted_logs,
            config,
            next_dkg,
            count,
            active_count,
            validators_before,
            validators_after,
            validators_written,
            active_indices_after,
            addr_to_idx,
            addr_to_idx_written,
            pubkey_to_idx,
            pubkey_to_idx_written,
            active_ingress,
            active_ingress_written,
            v1_owner,
            v1_count,
            v1_next_dkg,
            v1_validators,
            calls,
        }
    }
}

fn read_len_change(
    before_words: &Option<Words<'_>>,
    after_words: &Words<'_>,
    len_slot: alloy_primitives::U256,
) -> Option<Change<u64>> {
    match (before_words, after_words.len(len_slot)) {
        (Some(bw), Some(after)) => bw.len(len_slot).map(|before| Change { before, after }),
        (None, Some(after)) => Some(Change {
            before: after,
            after,
        }),
        _ => None,
    }
}

fn read_change<T: tempo_precompiles::storage::Storable + Copy>(
    before_words: &Option<Words<'_>>,
    after_words: &Words<'_>,
    slot: &tempo_precompiles::storage::Slot<T>,
) -> Option<Change<T>> {
    match (before_words, after_words.slot(slot)) {
        (Some(bw), Some(after)) => bw.slot(slot).map(|before| Change { before, after }),
        (None, Some(after)) => Some(Change {
            before: after,
            after,
        }),
        _ => None,
    }
}

fn load_config(words: &Words<'_>, v2: &ValidatorConfigV2) -> Option<Config> {
    Some(Config {
        owner: words.slot(&v2.config.owner)?,
        is_init: words.slot(&v2.config.is_init)?,
        init_at_height: words.slot(&v2.config.init_at_height)?,
        migration_skipped_count: words.slot(&v2.config.migration_skipped_count)?,
        v1_validator_count: words.slot(&v2.config.v1_validator_count)?,
    })
}

fn load_record(words: &Words<'_>, idx: usize) -> Record {
    let h = &v2_validators()[idx];
    Record {
        public_key: words.slot(&h.public_key),
        validator_address: words.slot(&h.validator_address),
        ingress: words.string(&h.ingress),
        egress: words.string(&h.egress),
        fee_recipient: words.slot(&h.fee_recipient),
        index: words.slot(&h.index),
        active_idx: words.slot(&h.active_idx),
        added_at_height: words.slot(&h.added_at_height),
        deactivated_at_height: words.slot(&h.deactivated_at_height),
    }
}

/// Reads V1 storage as seen by V2 migration calls. When a single transaction mutates V1 both before
/// and after V2 migration calls, returns `None` so cross-contract checks stay unarmed instead of
/// reading an intermediate state.
fn read_v1_for_migration(
    sload: &dyn Fn(Address, U256) -> Option<U256>,
    diff: Option<&Diff>,
    indices: &BTreeSet<u64>,
) -> (
    Option<Address>,
    Option<u64>,
    Option<u64>,
    BTreeMap<u64, V1Source>,
) {
    let v1_words = match diff {
        Some(d) if d.contracts().any(|c| c == VALIDATOR_CONFIG_ADDRESS) => {
            let Some(frames) = &d.calls else {
                return (None, None, None, BTreeMap::new());
            };
            let mut first_v2_mig = None;
            let mut last_v2_mig = None;
            let mut v1_before = false;
            let mut v1_after = false;
            for (i, frame) in frames.iter().enumerate() {
                if !frame.committed || frame.kind != CallKind::Call {
                    continue;
                }
                if frame.target == VALIDATOR_CONFIG_V2_ADDRESS
                    && frame.input.get(..4).is_some_and(|sel| {
                        sel == migrateValidatorCall::SELECTOR
                            || sel == initializeIfMigratedCall::SELECTOR
                    })
                {
                    first_v2_mig.get_or_insert(i);
                    last_v2_mig = Some(i);
                }
            }
            for (i, frame) in frames.iter().enumerate() {
                if !frame.committed || frame.kind != CallKind::Call {
                    continue;
                }
                if frame.target == VALIDATOR_CONFIG_ADDRESS {
                    if first_v2_mig.is_some_and(|m| i < m) {
                        v1_before = true;
                    }
                    if last_v2_mig.is_some_and(|m| i > m) {
                        v1_after = true;
                    }
                    if first_v2_mig.is_some_and(|first| i > first)
                        && last_v2_mig.is_some_and(|last| i < last)
                    {
                        return (None, None, None, BTreeMap::new());
                    }
                }
            }
            match (v1_before, v1_after) {
                (true, true) => return (None, None, None, BTreeMap::new()),
                (false, true) => Words::before(VALIDATOR_CONFIG_ADDRESS, sload, d),
                _ => Words::after(VALIDATOR_CONFIG_ADDRESS, sload),
            }
        }
        _ => Words::after(VALIDATOR_CONFIG_ADDRESS, sload),
    };

    let v1 = ValidatorConfig::new();
    let owner = v1_words.slot(&v1.owner);
    let count = v1_words.len(v1.validators_array.len_slot());
    let next_dkg = v1_words.slot(&v1.next_dkg_ceremony);
    let mut sources = BTreeMap::new();
    for &idx in indices {
        let Some(i) = usize::try_from(idx).ok().filter(|_| idx <= MAX_VEC_INDEX) else {
            continue;
        };
        if let Some(addr) = v1_words.slot(&v1.validators_array[i]) {
            let h = &v1_validators()[addr];
            if let (Some(pk), Some(active), Some(vaddr), Some(inbound), Some(outbound)) = (
                v1_words.slot(&h.public_key),
                v1_words.slot(&h.active),
                v1_words.slot(&h.validator_address),
                v1_words.string(&h.inbound_address),
                v1_words.string(&h.outbound_address),
            ) {
                sources.insert(
                    idx,
                    V1Source {
                        validator_address: vaddr,
                        public_key: pk,
                        active,
                        inbound_address: inbound,
                        outbound_address: outbound,
                    },
                );
            }
        }
    }
    (owner, count, next_dkg, sources)
}

pub(super) fn decode_call(diff: &Diff, frame: &Frame) -> Option<V2Call> {
    let selector: [u8; 4] = frame.input.get(..4)?.try_into().ok()?;
    let called = match selector {
        ownerCall::SELECTOR
        | getActiveValidatorsCall::SELECTOR
        | getInitializedAtHeightCall::SELECTOR
        | validatorCountCall::SELECTOR
        | validatorByIndexCall::SELECTOR
        | validatorByAddressCall::SELECTOR
        | validatorByPublicKeyCall::SELECTOR
        | getNextNetworkIdentityRotationEpochCall::SELECTOR
        | isInitializedCall::SELECTOR => return None,
        addValidatorCall::SELECTOR => {
            Called::AddValidator(frame.decode()?, frame.outcome.returns::<addValidatorCall>())
        }
        deactivateValidatorCall::SELECTOR => Called::DeactivateValidator(frame.decode()?),
        rotateValidatorCall::SELECTOR => Called::RotateValidator(frame.decode()?),
        setFeeRecipientCall::SELECTOR => Called::SetFeeRecipient(frame.decode()?),
        setIpAddressesCall::SELECTOR => Called::SetIpAddresses(frame.decode()?),
        transferValidatorOwnershipCall::SELECTOR => {
            Called::TransferValidatorOwnership(frame.decode()?)
        }
        transferOwnershipCall::SELECTOR => Called::TransferOwnership(frame.decode()?),
        setNetworkIdentityRotationEpochCall::SELECTOR => {
            Called::SetNetworkIdentityRotationEpoch(frame.decode()?)
        }
        migrateValidatorCall::SELECTOR => Called::MigrateValidator(frame.decode()?),
        initializeIfMigratedCall::SELECTOR => Called::InitializeIfMigrated,
        other => Called::Unknown(other),
    };
    let events = diff
        .logs
        .get(frame.logs.clone())
        .unwrap_or_default()
        .iter()
        .filter(|log| log.address == VALIDATOR_CONFIG_V2_ADDRESS)
        .filter_map(|log| {
            IValidatorConfigV2Events::decode_raw_log(log.topics(), &log.data.data).ok()
        })
        .collect();
    Some(V2Call {
        caller: frame.caller,
        called,
        events,
    })
}

pub const CHECKS: &[Check<Flows>] = &[
    check! {
        id: INIT_ONE_WAY,
        doc: "Once ValidatorConfigV2 is initialized, it stays initialized and its initialization height never changes.",
        covers: ["TEMPO-VALV2-22"],
        since: TempoHardfork::T2,
        judge: |f: &Flows| {
            if !f.has_step {
                return None;
            }
            let cfg = f.config?;
            if !cfg.before.is_init && !cfg.after.is_init {
                return None;
            }
            if cfg.before.is_init {
                ensure!(
                    cfg.after.is_init && cfg.after.init_at_height == cfg.before.init_at_height,
                    "initialized V2 changed is_init {} -> {}, init_at_height {} -> {}",
                    cfg.before.is_init,
                    cfg.after.is_init,
                    cfg.before.init_at_height,
                    cfg.after.init_at_height
                )
            } else {
                Some(Verdict::Holds)
            }
        },
    },
    check! {
        id: APPEND_ONLY,
        doc: "The V2 validator count never decreases.",
        covers: ["TEMPO-VALV2-8", "TEMPO-VALV2-17"],
        since: TempoHardfork::T2,
        judge: |f: &Flows| {
            if !f.has_step {
                return None;
            }
            let count = f.count?;
            ensure!(
                count.after >= count.before,
                "V2 validator count fell {} -> {}",
                count.before,
                count.after
            )
        },
    },
    check! {
        id: DELETE_ONCE,
        doc: "A deactivated V2 validator's deactivatedAtHeight never changes, and its record stays immutable.",
        covers: ["TEMPO-VALV2-9"],
        since: TempoHardfork::T2,
        judge: |f: &Flows| {
            if !f.has_step {
                return None;
            }
            let before_len = f.count?.before;
            let mut judged = false;
            for (&idx, before) in &f.validators_before {
                if idx >= before_len {
                    continue;
                }
                let Some(after) = f.validators_after.get(&idx) else {
                    continue;
                };
                let Some(deact_before) = before.deactivated_at_height else {
                    continue;
                };
                if deact_before == 0 {
                    continue;
                }
                judged = true;
                if after.deactivated_at_height != Some(deact_before) || !before.all_present_eq(after)
                {
                    return Some(Verdict::Broken(format!(
                        "deactivated validator {idx} mutated: {before:?} -> {after:?}"
                    )));
                }
            }
            judged.then_some(Verdict::Holds)
        },
    },
    check! {
        id: HEIGHT,
        doc: "Every V2 validator's deactivatedAtHeight is 0 or at least its addedAtHeight, and validators added at a positive block height record a positive addedAtHeight (except the rotated-out copy of a genesis validator deactivated at the current block).",
        covers: ["TEMPO-VALV2-10"],
        since: TempoHardfork::T2,
        judge: |f: &Flows| {
            let mut judged = false;
            for (&idx, rec) in &f.validators_after {
                let (Some(added), Some(deact)) = (rec.added_at_height, rec.deactivated_at_height)
                else {
                    continue;
                };
                judged = true;
                if f.has_step
                    && f.block_number > 0
                    && f.count.is_some_and(|c| idx >= c.before)
                    && deact != f.block_number
                    && added == 0
                {
                    return Some(Verdict::Broken(format!(
                        "validator {idx} added at block {} has added_at_height 0",
                        f.block_number
                    )));
                }
                if deact != 0 && deact < added {
                    let check_deact = !f.has_step
                        || (f.validators_written.contains(&idx)
                            && !(deact == f.block_number && f.block_number < added));
                    if check_deact {
                        return Some(Verdict::Broken(format!(
                            "validator {idx} deactivated at {deact} < added at {added}"
                        )));
                    }
                }
            }
            judged.then_some(Verdict::Holds)
        },
    },
    check! {
        id: INDEX,
        doc: "Every V2 validator's stored index equals its position in the validators array.",
        covers: ["TEMPO-VALV2-14"],
        since: TempoHardfork::T2,
        judge: |f: &Flows| {
            let mut judged = false;
            for (&pos, rec) in &f.validators_after {
                let Some(index) = rec.index else {
                    continue;
                };
                judged = true;
                if index != pos {
                    return Some(Verdict::Broken(format!(
                        "validator at position {pos} stores index {index}"
                    )));
                }
            }
            judged.then_some(Verdict::Holds)
        },
    },
    check! {
        id: ACTIVE_SUBSET,
        doc: "active_indices and each validator's active_idx backpointer form a bijection with the active validators.",
        covers: ["TEMPO-VALV2-15"],
        since: TempoHardfork::T2,
        judge: |f: &Flows| {
            let mut judged = false;
            for (&idx, rec) in &f.validators_after {
                let (Some(deact), Some(aidx)) = (rec.deactivated_at_height, rec.active_idx) else {
                    continue;
                };
                judged = true;
                if deact != 0 {
                    if aidx != 0 {
                        return Some(Verdict::Broken(format!(
                            "deactivated validator {idx} still has active_idx {aidx}"
                        )));
                    }
                    continue;
                }
                if aidx == 0 {
                    if !f.has_step || f.block_number > 0 {
                        return Some(Verdict::Broken(format!(
                            "active validator {idx} has active_idx 0"
                        )));
                    }
                    continue;
                }
                if let Some(ac) = f.active_count
                    && aidx > ac.after
                {
                    return Some(Verdict::Broken(format!(
                        "validator {idx} has active_idx {aidx} > active_count {}",
                        ac.after
                    )));
                }
                if let Some(expected) = idx.checked_add(1)
                    && let Some(&mapped) = f.active_indices_after.get(&(aidx - 1))
                    && mapped != expected
                {
                    return Some(Verdict::Broken(format!(
                        "validator {idx} has active_idx {aidx}, but active_indices[{}] = {mapped}",
                        aidx - 1
                    )));
                }
            }
            for (&pos, &idx1) in &f.active_indices_after {
                judged = true;
                if idx1 == 0 {
                    return Some(Verdict::Broken(format!(
                        "active_indices[{pos}] is 0"
                    )));
                }
                if let Some(c) = f.count
                    && idx1 > c.after
                {
                    return Some(Verdict::Broken(format!(
                        "active_indices[{pos}] = {idx1} exceeds validator count {}",
                        c.after
                    )));
                }
                if let Some(rec) = f.validators_after.get(&(idx1 - 1)) {
                    if let Some(deact) = rec.deactivated_at_height
                        && deact != 0
                    {
                        return Some(Verdict::Broken(format!(
                            "active_indices[{pos}] points to deactivated validator {}",
                            idx1 - 1
                        )));
                    }
                    if let Some(expected) = pos.checked_add(1)
                        && let Some(aidx) = rec.active_idx
                        && aidx != expected
                    {
                        return Some(Verdict::Broken(format!(
                            "active_indices[{pos}] points to validator {} whose active_idx is {aidx}",
                            idx1 - 1
                        )));
                    }
                }
            }
            judged.then_some(Verdict::Holds)
        },
    },
    check! {
        id: ADDRESS_LOOKUP,
        doc: "Every active V2 validator has a non-zero address uniquely mapped by addressToIndex to its slot, and every non-zero addressToIndex entry points to a validator with that address.",
        covers: ["TEMPO-VALV2-6", "TEMPO-VALV2-11", "TEMPO-VALV2-18"],
        since: TempoHardfork::T2,
        judge: |f: &Flows| {
            let mut judged = false;
            let mut active_addrs = BTreeMap::new();
            for (&idx, rec) in &f.validators_after {
                let (Some(addr), Some(active)) =
                    (rec.validator_address, rec.is_active(f.has_step, f.block_number))
                else {
                    continue;
                };
                if !active {
                    continue;
                }
                judged = true;
                if addr.is_zero() {
                    return Some(Verdict::Broken(format!(
                        "active validator {idx} has zero validator_address"
                    )));
                }
                if let Some(prev) = active_addrs.insert(addr, idx) {
                    return Some(Verdict::Broken(format!(
                        "active validators {prev} and {idx} share address {addr}"
                    )));
                }
                if let Some(expected) = idx.checked_add(1)
                    && let Some(mapped) = f.addr_to_idx.get(&addr)
                    && mapped.after != expected
                {
                    return Some(Verdict::Broken(format!(
                        "active validator {idx} ({addr}) maps to {} in addressToIndex",
                        mapped.after
                    )));
                }
            }
            for (&addr, change) in &f.addr_to_idx {
                if change.after == 0 {
                    continue;
                }
                judged = true;
                if let Some(c) = f.count
                    && change.after > c.after
                {
                    return Some(Verdict::Broken(format!(
                        "addressToIndex[{addr}] = {} exceeds validator count {}",
                        change.after, c.after
                    )));
                }
                if let Some(rec) = f.validators_after.get(&(change.after - 1))
                    && let Some(vaddr) = rec.validator_address
                    && vaddr != addr
                {
                    return Some(Verdict::Broken(format!(
                        "addressToIndex[{addr}] points to validator {} with address {vaddr}",
                        change.after - 1
                    )));
                }
            }
            judged.then_some(Verdict::Holds)
        },
    },
    check! {
        id: PUBKEY_LOOKUP,
        doc: "Every V2 validator has a non-zero valid Ed25519 public key uniquely mapped by pubkeyToIndex to its slot, and pubkeyToIndex entries are never cleared.",
        covers: ["TEMPO-VALV2-7", "TEMPO-VALV2-12", "TEMPO-VALV2-19", "TEMPO-VALV2-24"],
        since: TempoHardfork::T2,
        judge: |f: &Flows| {
            let mut judged = false;
            let mut seen = BTreeMap::new();
            for (&idx, rec) in &f.validators_after {
                let Some(pk) = rec.public_key else {
                    continue;
                };
                judged = true;
                if !is_valid_public_key(pk) {
                    return Some(Verdict::Broken(format!(
                        "validator {idx} has invalid or zero public key {pk}"
                    )));
                }
                if let Some(prev) = seen.insert(pk, idx) {
                    return Some(Verdict::Broken(format!(
                        "validators {prev} and {idx} share public key {pk}"
                    )));
                }
                if let Some(expected) = idx.checked_add(1)
                    && let Some(mapped) = f.pubkey_to_idx.get(&pk)
                    && mapped.after != expected
                {
                    return Some(Verdict::Broken(format!(
                        "validator {idx} pubkey {pk} maps to {} in pubkeyToIndex",
                        mapped.after
                    )));
                }
            }
            for (&pk, change) in &f.pubkey_to_idx {
                if f.has_step && change.before != 0 && change.after == 0 {
                    return Some(Verdict::Broken(format!(
                        "pubkeyToIndex[{pk}] was cleared from {}",
                        change.before
                    )));
                }
                if change.after == 0 {
                    continue;
                }
                judged = true;
                if let Some(c) = f.count
                    && change.after > c.after
                {
                    return Some(Verdict::Broken(format!(
                        "pubkeyToIndex[{pk}] = {} exceeds validator count {}",
                        change.after, c.after
                    )));
                }
                if let Some(rec) = f.validators_after.get(&(change.after - 1)) {
                    if let Some(vpk) = rec.public_key
                        && vpk != pk
                    {
                        return Some(Verdict::Broken(format!(
                            "pubkeyToIndex[{pk}] points to validator {} with pubkey {vpk}",
                            change.after - 1
                        )));
                    }
                    if f.has_step
                        && change.before != 0
                        && change.after != change.before
                        && f.block_number > 0
                        && rec.deactivated_at_height == Some(0)
                    {
                        return Some(Verdict::Broken(format!(
                            "pubkeyToIndex[{pk}] moved {} -> {} to an active slot",
                            change.before, change.after
                        )));
                    }
                }
            }
            judged.then_some(Verdict::Holds)
        },
    },
    check! {
        id: INGRESS_UNIQUE,
        doc: "Every active V2 validator has a valid unique ingress endpoint marked active in activeIngressIps.",
        covers: ["TEMPO-VALV2-13"],
        since: TempoHardfork::T2,
        judge: |f: &Flows| {
            let mut judged = false;
            let mut seen = BTreeMap::new();
            for (&idx, rec) in &f.validators_after {
                let (Some(ingress), Some(active)) =
                    (&rec.ingress, rec.is_active(f.has_step, f.block_number))
                else {
                    continue;
                };
                if !active {
                    continue;
                }
                judged = true;
                let Some(hash) = ingress_key(ingress) else {
                    return Some(Verdict::Broken(format!(
                        "active validator {idx} has unparsable ingress {ingress:?}"
                    )));
                };
                if let Some(prev) = seen.insert(hash, idx) {
                    return Some(Verdict::Broken(format!(
                        "active validators {prev} and {idx} share ingress {ingress:?}"
                    )));
                }
                if let Some(tracked) = f.active_ingress.get(&hash)
                    && !tracked.after
                {
                    return Some(Verdict::Broken(format!(
                        "active validator {idx} ingress {ingress:?} is not marked active"
                    )));
                }
            }
            judged.then_some(Verdict::Holds)
        },
    },
    check! {
        id: MIGRATION_BOUND,
        doc: "While uninitialized, V2's validator count plus skipped migrations never exceeds the snapshotted V1 count and its validator count never exceeds V1's.",
        covers: ["TEMPO-VALV2-23"],
        since: TempoHardfork::T2,
        judge: |f: &Flows| {
            let cfg = f.config?;
            if cfg.after.is_init {
                return None;
            }
            let count = f.count?.after;
            let mut judged = false;
            if cfg.after.v1_validator_count > 0 {
                judged = true;
                let processed = u128::from(count) + u128::from(cfg.after.migration_skipped_count);
                let v1_snap = u128::from(cfg.after.v1_validator_count);
                if processed > v1_snap {
                    return Some(Verdict::Broken(format!(
                        "migrated {count} + skipped {} = {processed} > snapshotted V1 count {v1_snap}",
                        cfg.after.migration_skipped_count
                    )));
                }
            }
            if let Some(v1_count) = f.v1_count {
                judged = true;
                if count > v1_count {
                    return Some(Verdict::Broken(format!(
                        "uninitialized V2 count {count} > V1 count {v1_count}"
                    )));
                }
            }
            judged.then_some(Verdict::Holds)
        },
    },
    check! {
        id: AUTHZ,
        doc: "Each committed V2 call obeys its initialization gate and caller authorization (owner-only or owner-or-validator).",
        covers: ["TEMPO-VALV2-1", "TEMPO-VALV2-2", "TEMPO-VALV2-5"],
        since: TempoHardfork::T2,
        judge: |f: &Flows| judge_authz(f),
    },
    check! {
        id: CALL,
        doc: "Each committed V2 call obeys its preconditions, emits the matching event and matches the step's storage changes across config, counts, heights, records and lookup maps.",
        covers: [
            "TEMPO-VALV2-3",
            "TEMPO-VALV2-4",
            "TEMPO-VALV2-6",
            "TEMPO-VALV2-7",
            "TEMPO-VALV2-13",
            "TEMPO-VALV2-16",
            "TEMPO-VALV2-17",
            "TEMPO-VALV2-20",
            "TEMPO-VALV2-21",
            "TEMPO-VALV2-22",
            "TEMPO-VALV2-23",
            "TEMPO-VALV2-24",
            "TEMPO-VALV2-25",
        ],
        since: TempoHardfork::T2,
        judge: |f: &Flows| judge_calls(f),
    },
];

fn judge_authz(f: &Flows) -> Option<Verdict> {
    let calls = f.calls.as_ref().filter(|c| !c.is_empty())?;
    let mut cfg = f.config?.before;
    let mut count = f.count?.before;
    let mut val_addrs: BTreeMap<u64, Address> = f
        .validators_before
        .iter()
        .filter_map(|(&idx, rec)| Some((idx, rec.validator_address?)))
        .collect();

    for call in calls {
        match &call.called {
            Called::AddValidator(c, _) => {
                if !cfg.is_init {
                    return Some(Verdict::Broken("addValidator committed before init".into()));
                }
                if call.caller != cfg.owner {
                    return Some(Verdict::Broken(format!(
                        "non-owner {} called addValidator (owner {})",
                        call.caller, cfg.owner
                    )));
                }
                val_addrs.insert(count, c.validatorAddress);
                count = count.checked_add(1)?;
            }
            Called::DeactivateValidator(c) => {
                let vaddr = *val_addrs.get(&c.idx)?;
                if call.caller != cfg.owner && call.caller != vaddr {
                    return Some(Verdict::Broken(format!(
                        "unauthorized {} called deactivateValidator({}) (owner {}, validator {vaddr})",
                        call.caller, c.idx, cfg.owner
                    )));
                }
            }
            Called::RotateValidator(c) => {
                if !cfg.is_init {
                    return Some(Verdict::Broken(
                        "rotateValidator committed before init".into(),
                    ));
                }
                let vaddr = *val_addrs.get(&c.idx)?;
                if call.caller != cfg.owner && call.caller != vaddr {
                    return Some(Verdict::Broken(format!(
                        "unauthorized {} called rotateValidator({}) (owner {}, validator {vaddr})",
                        call.caller, c.idx, cfg.owner
                    )));
                }
                val_addrs.insert(count, vaddr);
                count = count.checked_add(1)?;
            }
            Called::SetFeeRecipient(c) => {
                if !cfg.is_init {
                    return Some(Verdict::Broken(
                        "setFeeRecipient committed before init".into(),
                    ));
                }
                let vaddr = *val_addrs.get(&c.idx)?;
                if call.caller != cfg.owner && call.caller != vaddr {
                    return Some(Verdict::Broken(format!(
                        "unauthorized {} called setFeeRecipient({}) (owner {}, validator {vaddr})",
                        call.caller, c.idx, cfg.owner
                    )));
                }
            }
            Called::SetIpAddresses(c) => {
                if !cfg.is_init {
                    return Some(Verdict::Broken(
                        "setIpAddresses committed before init".into(),
                    ));
                }
                let vaddr = *val_addrs.get(&c.idx)?;
                if call.caller != cfg.owner && call.caller != vaddr {
                    return Some(Verdict::Broken(format!(
                        "unauthorized {} called setIpAddresses({}) (owner {}, validator {vaddr})",
                        call.caller, c.idx, cfg.owner
                    )));
                }
            }
            Called::TransferValidatorOwnership(c) => {
                if !cfg.is_init {
                    return Some(Verdict::Broken(
                        "transferValidatorOwnership committed before init".into(),
                    ));
                }
                let vaddr = *val_addrs.get(&c.idx)?;
                if call.caller != cfg.owner && call.caller != vaddr {
                    return Some(Verdict::Broken(format!(
                        "unauthorized {} called transferValidatorOwnership({}) (owner {}, validator {vaddr})",
                        call.caller, c.idx, cfg.owner
                    )));
                }
                val_addrs.insert(c.idx, c.newAddress);
            }
            Called::TransferOwnership(c) => {
                if !cfg.is_init {
                    return Some(Verdict::Broken(
                        "transferOwnership committed before init".into(),
                    ));
                }
                if call.caller != cfg.owner {
                    return Some(Verdict::Broken(format!(
                        "non-owner {} called transferOwnership (owner {})",
                        call.caller, cfg.owner
                    )));
                }
                cfg.owner = c.newOwner;
            }
            Called::SetNetworkIdentityRotationEpoch(_) => {
                if !cfg.is_init {
                    return Some(Verdict::Broken(
                        "setNetworkIdentityRotationEpoch committed before init".into(),
                    ));
                }
                if call.caller != cfg.owner {
                    return Some(Verdict::Broken(format!(
                        "non-owner {} called setNetworkIdentityRotationEpoch (owner {})",
                        call.caller, cfg.owner
                    )));
                }
            }
            Called::MigrateValidator(c) => {
                if cfg.is_init {
                    return Some(Verdict::Broken(
                        "migrateValidator committed after init".into(),
                    ));
                }
                if cfg.owner.is_zero() {
                    cfg.owner = f.v1_owner?;
                }
                if call.caller != cfg.owner {
                    return Some(Verdict::Broken(format!(
                        "non-owner {} called migrateValidator (owner {})",
                        call.caller, cfg.owner
                    )));
                }
                if matches!(
                    call.events.as_slice(),
                    [IValidatorConfigV2Events::ValidatorMigrated(_)]
                ) {
                    let src = f.v1_validators.get(&c.idx)?;
                    val_addrs.insert(count, src.validator_address);
                    count = count.checked_add(1)?;
                }
            }
            Called::InitializeIfMigrated => {
                if cfg.is_init {
                    return Some(Verdict::Broken(
                        "initializeIfMigrated committed after init".into(),
                    ));
                }
                if cfg.owner.is_zero() {
                    cfg.owner = f.v1_owner?;
                }
                if call.caller != cfg.owner {
                    return Some(Verdict::Broken(format!(
                        "non-owner {} called initializeIfMigrated (owner {})",
                        call.caller, cfg.owner
                    )));
                }
                cfg.is_init = true;
            }
            Called::Unknown(sel) => {
                return Some(Verdict::Broken(format!(
                    "unknown V2 selector 0x{} committed",
                    alloy_primitives::hex::encode(sel)
                )));
            }
        }
    }
    Some(Verdict::Holds)
}

fn judge_calls(f: &Flows) -> Option<Verdict> {
    let calls = f.calls.as_ref()?;
    if calls.is_empty() && !f.wrote_storage && !f.emitted_logs {
        return None;
    }
    let mut cfg = f.config?.before;
    let mut next_dkg = f.next_dkg.map(|d| d.before);
    let mut count = f.count?.before;
    let mut active_count = f.active_count.map(|c| c.before);
    let mut validators = f.validators_before.clone();
    let mut addr_to_idx: BTreeMap<Address, u64> = f
        .addr_to_idx
        .iter()
        .map(|(&addr, c)| (addr, c.before))
        .collect();
    let mut pubkey_to_idx: BTreeMap<B256, u64> = f
        .pubkey_to_idx
        .iter()
        .map(|(&pk, c)| (pk, c.before))
        .collect();
    let mut active_ingress: BTreeMap<B256, bool> = f
        .active_ingress
        .iter()
        .map(|(&hash, c)| (hash, c.before))
        .collect();

    let mut direct_validators = BTreeSet::new();
    let mut touched_addrs = f.addr_to_idx_written.clone();
    let mut touched_pubkeys = f.pubkey_to_idx_written.clone();
    let mut touched_ingress = f.active_ingress_written.clone();
    let mut had_deactivate = false;
    let height = f.block_number;

    let is_addr_active = |addr: Address,
                          addr_to_idx: &BTreeMap<Address, u64>,
                          validators: &BTreeMap<u64, Record>| {
        let &idx1 = addr_to_idx.get(&addr)?;
        if idx1 == 0 {
            return Some(false);
        }
        let deact = validators.get(&(idx1 - 1))?.deactivated_at_height?;
        Some(deact == 0)
    };

    for call in calls {
        match &call.called {
            Called::AddValidator(c, ret) => {
                if !is_valid_public_key(c.publicKey) {
                    return Some(Verdict::Broken(format!(
                        "addValidator accepted invalid public key {}",
                        c.publicKey
                    )));
                }
                if *pubkey_to_idx.get(&c.publicKey)? != 0 {
                    return Some(Verdict::Broken(format!(
                        "addValidator accepted duplicate public key {}",
                        c.publicKey
                    )));
                }
                if c.validatorAddress.is_zero() {
                    return Some(Verdict::Broken(
                        "addValidator accepted zero validator address".into(),
                    ));
                }
                if is_addr_active(c.validatorAddress, &addr_to_idx, &validators)? {
                    return Some(Verdict::Broken(format!(
                        "addValidator accepted active address {}",
                        c.validatorAddress
                    )));
                }
                let Some(ingress_hash) = ingress_key(&c.ingress) else {
                    return Some(Verdict::Broken(format!(
                        "addValidator accepted invalid ingress {:?}",
                        c.ingress
                    )));
                };
                if *active_ingress.get(&ingress_hash)? {
                    return Some(Verdict::Broken(format!(
                        "addValidator accepted duplicate active ingress {:?}",
                        c.ingress
                    )));
                }
                if *ret != Some(count) {
                    return Some(Verdict::Broken(format!(
                        "addValidator returned {ret:?}, expected Some({count})"
                    )));
                }
                let expected_event =
                    IValidatorConfigV2Events::ValidatorAdded(IValidatorConfigV2::ValidatorAdded {
                        index: count,
                        validatorAddress: c.validatorAddress,
                        publicKey: c.publicKey,
                        ingress: c.ingress.clone(),
                        egress: c.egress.clone(),
                        feeRecipient: c.feeRecipient,
                    });
                if call.events.as_slice() != [expected_event] {
                    return Some(Verdict::Broken(format!(
                        "addValidator emitted {:?}",
                        call.events
                    )));
                }
                validators.insert(
                    count,
                    Record {
                        public_key: Some(c.publicKey),
                        validator_address: Some(c.validatorAddress),
                        ingress: Some(c.ingress.clone()),
                        egress: Some(c.egress.clone()),
                        fee_recipient: Some(c.feeRecipient),
                        index: Some(count),
                        active_idx: None,
                        added_at_height: Some(height),
                        deactivated_at_height: Some(0),
                    },
                );
                let next_count = count.checked_add(1)?;
                direct_validators.insert(count);
                pubkey_to_idx.insert(c.publicKey, next_count);
                addr_to_idx.insert(c.validatorAddress, next_count);
                active_ingress.insert(ingress_hash, true);
                touched_pubkeys.insert(c.publicKey);
                touched_addrs.insert(c.validatorAddress);
                touched_ingress.insert(ingress_hash);
                count = next_count;
                active_count = Some(active_count?.checked_add(1)?);
            }
            Called::DeactivateValidator(c) => {
                if c.idx >= count {
                    return Some(Verdict::Broken(format!(
                        "deactivateValidator accepted idx {} >= count {count}",
                        c.idx
                    )));
                }
                let mut rec = validators.get(&c.idx)?.clone();
                if rec.deactivated_at_height? != 0 {
                    return Some(Verdict::Broken(format!(
                        "deactivateValidator deactivated already-inactive validator {}",
                        c.idx
                    )));
                }
                let vaddr = rec.validator_address?;
                let Some(ingress_hash) = ingress_key(rec.ingress.as_ref()?) else {
                    return Some(Verdict::Broken(format!(
                        "deactivateValidator found invalid ingress on validator {}",
                        c.idx
                    )));
                };
                let expected_event = IValidatorConfigV2Events::ValidatorDeactivated(
                    IValidatorConfigV2::ValidatorDeactivated {
                        index: c.idx,
                        validatorAddress: vaddr,
                    },
                );
                if call.events.as_slice() != [expected_event] {
                    return Some(Verdict::Broken(format!(
                        "deactivateValidator emitted {:?}",
                        call.events
                    )));
                }
                rec.deactivated_at_height = Some(height);
                rec.active_idx = Some(0);
                validators.insert(c.idx, rec);
                direct_validators.insert(c.idx);
                active_ingress.insert(ingress_hash, false);
                touched_ingress.insert(ingress_hash);
                active_count = Some(active_count?.checked_sub(1)?);
                had_deactivate = true;
            }
            Called::RotateValidator(c) => {
                if c.idx >= count {
                    return Some(Verdict::Broken(format!(
                        "rotateValidator accepted idx {} >= count {count}",
                        c.idx
                    )));
                }
                let old = validators.get(&c.idx)?.clone();
                if old.deactivated_at_height? != 0 {
                    return Some(Verdict::Broken(format!(
                        "rotateValidator rotated inactive validator {}",
                        c.idx
                    )));
                }
                if !is_valid_public_key(c.publicKey) {
                    return Some(Verdict::Broken(format!(
                        "rotateValidator accepted invalid public key {}",
                        c.publicKey
                    )));
                }
                if *pubkey_to_idx.get(&c.publicKey)? != 0 {
                    return Some(Verdict::Broken(format!(
                        "rotateValidator accepted duplicate public key {}",
                        c.publicKey
                    )));
                }
                let old_pk = old.public_key?;
                let vaddr = old.validator_address?;
                let Some(old_hash) = ingress_key(old.ingress.as_ref()?) else {
                    return Some(Verdict::Broken(format!(
                        "rotateValidator found invalid old ingress on validator {}",
                        c.idx
                    )));
                };
                let Some(new_hash) = ingress_key(&c.ingress) else {
                    return Some(Verdict::Broken(format!(
                        "rotateValidator accepted invalid ingress {:?}",
                        c.ingress
                    )));
                };
                if *active_ingress.get(&new_hash)? {
                    return Some(Verdict::Broken(format!(
                        "rotateValidator accepted duplicate active ingress {:?}",
                        c.ingress
                    )));
                }
                let expected_event = IValidatorConfigV2Events::ValidatorRotated(
                    IValidatorConfigV2::ValidatorRotated {
                        index: c.idx,
                        deactivatedIndex: count,
                        validatorAddress: vaddr,
                        oldPublicKey: old_pk,
                        newPublicKey: c.publicKey,
                        ingress: c.ingress.clone(),
                        egress: c.egress.clone(),
                        caller: call.caller,
                    },
                );
                if call.events.as_slice() != [expected_event] {
                    return Some(Verdict::Broken(format!(
                        "rotateValidator emitted {:?}",
                        call.events
                    )));
                }
                let mut snapshot = old.clone();
                snapshot.index = Some(count);
                snapshot.active_idx = Some(0);
                snapshot.deactivated_at_height = Some(height);
                validators.insert(count, snapshot);
                direct_validators.insert(count);

                let mut updated = old;
                updated.public_key = Some(c.publicKey);
                updated.ingress = Some(c.ingress.clone());
                updated.egress = Some(c.egress.clone());
                updated.added_at_height = Some(height);
                updated.deactivated_at_height = Some(0);
                validators.insert(c.idx, updated);
                direct_validators.insert(c.idx);

                let next_count = count.checked_add(1)?;
                pubkey_to_idx.insert(old_pk, next_count);
                pubkey_to_idx.insert(c.publicKey, c.idx.checked_add(1)?);
                active_ingress.insert(old_hash, false);
                active_ingress.insert(new_hash, true);
                touched_pubkeys.insert(old_pk);
                touched_pubkeys.insert(c.publicKey);
                touched_ingress.insert(old_hash);
                touched_ingress.insert(new_hash);
                count = next_count;
            }
            Called::SetFeeRecipient(c) => {
                if c.idx >= count {
                    return Some(Verdict::Broken(format!(
                        "setFeeRecipient accepted idx {} >= count {count}",
                        c.idx
                    )));
                }
                let mut rec = validators.get(&c.idx)?.clone();
                if rec.deactivated_at_height? != 0 {
                    return Some(Verdict::Broken(format!(
                        "setFeeRecipient mutated inactive validator {}",
                        c.idx
                    )));
                }
                let expected_event = IValidatorConfigV2Events::FeeRecipientUpdated(
                    IValidatorConfigV2::FeeRecipientUpdated {
                        index: c.idx,
                        feeRecipient: c.feeRecipient,
                        caller: call.caller,
                    },
                );
                if call.events.as_slice() != [expected_event] {
                    return Some(Verdict::Broken(format!(
                        "setFeeRecipient emitted {:?}",
                        call.events
                    )));
                }
                rec.fee_recipient = Some(c.feeRecipient);
                validators.insert(c.idx, rec);
                direct_validators.insert(c.idx);
            }
            Called::SetIpAddresses(c) => {
                if c.idx >= count {
                    return Some(Verdict::Broken(format!(
                        "setIpAddresses accepted idx {} >= count {count}",
                        c.idx
                    )));
                }
                let mut rec = validators.get(&c.idx)?.clone();
                if rec.deactivated_at_height? != 0 {
                    return Some(Verdict::Broken(format!(
                        "setIpAddresses mutated inactive validator {}",
                        c.idx
                    )));
                }
                let Some(old_hash) = ingress_key(rec.ingress.as_ref()?) else {
                    return Some(Verdict::Broken(format!(
                        "setIpAddresses found invalid old ingress on validator {}",
                        c.idx
                    )));
                };
                let Some(new_hash) = ingress_key(&c.ingress) else {
                    return Some(Verdict::Broken(format!(
                        "setIpAddresses accepted invalid ingress {:?}",
                        c.ingress
                    )));
                };
                if new_hash != old_hash {
                    if *active_ingress.get(&new_hash)? {
                        return Some(Verdict::Broken(format!(
                            "setIpAddresses accepted duplicate active ingress {:?}",
                            c.ingress
                        )));
                    }
                    active_ingress.insert(old_hash, false);
                    active_ingress.insert(new_hash, true);
                    touched_ingress.insert(old_hash);
                    touched_ingress.insert(new_hash);
                }
                let expected_event = IValidatorConfigV2Events::IpAddressesUpdated(
                    IValidatorConfigV2::IpAddressesUpdated {
                        index: c.idx,
                        ingress: c.ingress.clone(),
                        egress: c.egress.clone(),
                        caller: call.caller,
                    },
                );
                if call.events.as_slice() != [expected_event] {
                    return Some(Verdict::Broken(format!(
                        "setIpAddresses emitted {:?}",
                        call.events
                    )));
                }
                rec.ingress = Some(c.ingress.clone());
                rec.egress = Some(c.egress.clone());
                validators.insert(c.idx, rec);
                direct_validators.insert(c.idx);
            }
            Called::TransferValidatorOwnership(c) => {
                if c.idx >= count {
                    return Some(Verdict::Broken(format!(
                        "transferValidatorOwnership accepted idx {} >= count {count}",
                        c.idx
                    )));
                }
                let mut rec = validators.get(&c.idx)?.clone();
                if rec.deactivated_at_height? != 0 {
                    return Some(Verdict::Broken(format!(
                        "transferValidatorOwnership mutated inactive validator {}",
                        c.idx
                    )));
                }
                if c.newAddress.is_zero() {
                    return Some(Verdict::Broken(
                        "transferValidatorOwnership accepted zero newAddress".into(),
                    ));
                }
                if is_addr_active(c.newAddress, &addr_to_idx, &validators)? {
                    return Some(Verdict::Broken(format!(
                        "transferValidatorOwnership accepted active address {}",
                        c.newAddress
                    )));
                }
                let old_addr = rec.validator_address?;
                let expected_event = IValidatorConfigV2Events::ValidatorOwnershipTransferred(
                    IValidatorConfigV2::ValidatorOwnershipTransferred {
                        index: c.idx,
                        oldAddress: old_addr,
                        newAddress: c.newAddress,
                        caller: call.caller,
                    },
                );
                if call.events.as_slice() != [expected_event] {
                    return Some(Verdict::Broken(format!(
                        "transferValidatorOwnership emitted {:?}",
                        call.events
                    )));
                }
                rec.validator_address = Some(c.newAddress);
                validators.insert(c.idx, rec);
                direct_validators.insert(c.idx);
                addr_to_idx.insert(old_addr, 0);
                addr_to_idx.insert(c.newAddress, c.idx.checked_add(1)?);
                touched_addrs.insert(old_addr);
                touched_addrs.insert(c.newAddress);
            }
            Called::TransferOwnership(c) => {
                if c.newOwner.is_zero() {
                    return Some(Verdict::Broken(
                        "transferOwnership accepted zero newOwner".into(),
                    ));
                }
                let expected_event = IValidatorConfigV2Events::OwnershipTransferred(
                    IValidatorConfigV2::OwnershipTransferred {
                        oldOwner: cfg.owner,
                        newOwner: c.newOwner,
                    },
                );
                if call.events.as_slice() != [expected_event] {
                    return Some(Verdict::Broken(format!(
                        "transferOwnership emitted {:?}",
                        call.events
                    )));
                }
                cfg.owner = c.newOwner;
            }
            Called::SetNetworkIdentityRotationEpoch(c) => {
                let prev = next_dkg?;
                let expected_event = IValidatorConfigV2Events::NetworkIdentityRotationEpochSet(
                    IValidatorConfigV2::NetworkIdentityRotationEpochSet {
                        previousEpoch: prev,
                        nextEpoch: c.epoch,
                    },
                );
                if call.events.as_slice() != [expected_event] {
                    return Some(Verdict::Broken(format!(
                        "setNetworkIdentityRotationEpoch emitted {:?}",
                        call.events
                    )));
                }
                next_dkg = Some(c.epoch);
            }
            Called::MigrateValidator(c) => {
                // `require_migration_owner` resets storage when owner == 0, but returns the
                // in-memory Config still carrying the pre-reset `migration_skipped_count`.
                let skipped_in_mem = cfg.migration_skipped_count;
                if cfg.owner.is_zero() {
                    let v1_count = f.v1_count?;
                    if v1_count == 0 {
                        return Some(Verdict::Broken(
                            "migrateValidator committed with empty V1 validator set".into(),
                        ));
                    }
                    cfg = Config {
                        owner: f.v1_owner?,
                        is_init: false,
                        init_at_height: 0,
                        migration_skipped_count: 0,
                        v1_validator_count: v1_count as u8,
                    };
                }
                let v1_snap = u64::from(cfg.v1_validator_count);
                let processed = count.checked_add(u64::from(skipped_in_mem))?;
                if processed >= v1_snap || c.idx != v1_snap - processed - 1 {
                    return Some(Verdict::Broken(format!(
                        "migrateValidator accepted out-of-order idx {} (processed {processed}, v1_count {v1_snap})",
                        c.idx
                    )));
                }
                let src = f.v1_validators.get(&c.idx)?;
                let skipped_event = IValidatorConfigV2Events::SkippedValidatorMigration(
                    IValidatorConfigV2::SkippedValidatorMigration {
                        index: c.idx,
                        validatorAddress: src.validator_address,
                        publicKey: src.public_key,
                    },
                );
                let migrated_event = IValidatorConfigV2Events::ValidatorMigrated(
                    IValidatorConfigV2::ValidatorMigrated {
                        index: count,
                        validatorAddress: src.validator_address,
                        publicKey: src.public_key,
                    },
                );
                if call.events.as_slice() == [skipped_event] {
                    cfg.migration_skipped_count = skipped_in_mem.saturating_add(1);
                } else if call.events.as_slice() == [migrated_event] {
                    if !is_valid_public_key(src.public_key) {
                        return Some(Verdict::Broken(format!(
                            "migrateValidator migrated invalid public key {}",
                            src.public_key
                        )));
                    }
                    if *pubkey_to_idx.get(&src.public_key)? != 0 {
                        return Some(Verdict::Broken(format!(
                            "migrateValidator migrated duplicate public key {}",
                            src.public_key
                        )));
                    }
                    if is_addr_active(src.validator_address, &addr_to_idx, &validators)? {
                        return Some(Verdict::Broken(format!(
                            "migrateValidator migrated duplicate active address {}",
                            src.validator_address
                        )));
                    }
                    let Ok(egress_sa) = src.outbound_address.parse::<std::net::SocketAddr>() else {
                        return Some(Verdict::Broken(format!(
                            "migrateValidator migrated invalid outbound {:?}",
                            src.outbound_address
                        )));
                    };
                    let Some(ingress_hash) = ingress_key(&src.inbound_address) else {
                        return Some(Verdict::Broken(format!(
                            "migrateValidator migrated invalid inbound {:?}",
                            src.inbound_address
                        )));
                    };
                    if src.active {
                        if *active_ingress.get(&ingress_hash)? {
                            return Some(Verdict::Broken(format!(
                                "migrateValidator migrated duplicate active ingress {:?}",
                                src.inbound_address
                            )));
                        }
                        active_ingress.insert(ingress_hash, true);
                        touched_ingress.insert(ingress_hash);
                        active_count = Some(active_count?.checked_add(1)?);
                    }
                    validators.insert(
                        count,
                        Record {
                            public_key: Some(src.public_key),
                            validator_address: Some(src.validator_address),
                            ingress: Some(src.inbound_address.clone()),
                            egress: Some(egress_sa.ip().to_string()),
                            fee_recipient: Some(Address::ZERO),
                            index: Some(count),
                            active_idx: (!src.active).then_some(0),
                            added_at_height: Some(height),
                            deactivated_at_height: Some(if src.active { 0 } else { height }),
                        },
                    );
                    let next_count = count.checked_add(1)?;
                    direct_validators.insert(count);
                    pubkey_to_idx.insert(src.public_key, next_count);
                    addr_to_idx.insert(src.validator_address, next_count);
                    touched_pubkeys.insert(src.public_key);
                    touched_addrs.insert(src.validator_address);
                    count = next_count;
                } else {
                    return Some(Verdict::Broken(format!(
                        "migrateValidator emitted {:?}",
                        call.events
                    )));
                }
            }
            Called::InitializeIfMigrated => {
                // `require_migration_owner` returns the in-memory Config with the pre-reset
                // `migration_skipped_count`; `initialize_if_migrated` checks completeness with
                // it and writes that Config back with `is_init = true` and `init_at_height`.
                if cfg.owner.is_zero() {
                    let v1_count = f.v1_count?;
                    if v1_count == 0 {
                        return Some(Verdict::Broken(
                            "initializeIfMigrated committed with empty V1 validator set".into(),
                        ));
                    }
                    cfg.owner = f.v1_owner?;
                    cfg.v1_validator_count = v1_count as u8;
                }
                let processed = count.checked_add(u64::from(cfg.migration_skipped_count))?;
                if cfg.v1_validator_count == 0 || processed < u64::from(cfg.v1_validator_count) {
                    return Some(Verdict::Broken(format!(
                        "initializeIfMigrated committed before migration finished ({processed} < {})",
                        cfg.v1_validator_count
                    )));
                }
                let expected_event =
                    IValidatorConfigV2Events::Initialized(IValidatorConfigV2::Initialized {
                        height,
                    });
                if call.events.as_slice() != [expected_event] {
                    return Some(Verdict::Broken(format!(
                        "initializeIfMigrated emitted {:?}",
                        call.events
                    )));
                }
                cfg.is_init = true;
                cfg.init_at_height = height;
                next_dkg = Some(f.v1_next_dkg?);
            }
            Called::Unknown(sel) => {
                return Some(Verdict::Broken(format!(
                    "unknown V2 selector 0x{} committed",
                    alloy_primitives::hex::encode(sel)
                )));
            }
        }
    }

    let actual_cfg = f.config?.after;
    if cfg != actual_cfg {
        return Some(Verdict::Broken(format!(
            "config after step is {actual_cfg:?}, expected {cfg:?}"
        )));
    }
    if let (Some(expected), Some(actual)) = (next_dkg, f.next_dkg)
        && expected != actual.after
    {
        return Some(Verdict::Broken(format!(
            "next_network_identity_rotation_epoch is {}, expected {expected}",
            actual.after
        )));
    }
    let actual_count = f.count?.after;
    if count != actual_count {
        return Some(Verdict::Broken(format!(
            "validator count is {actual_count}, expected {count}"
        )));
    }
    if let (Some(expected), Some(actual)) = (active_count, f.active_count)
        && expected != actual.after
    {
        return Some(Verdict::Broken(format!(
            "active validator count is {}, expected {expected}",
            actual.after
        )));
    }
    for &idx in &direct_validators {
        let (Some(expected), Some(actual)) = (validators.get(&idx), f.validators_after.get(&idx))
        else {
            return None;
        };
        if !expected.non_active_idx_eq(actual) {
            return Some(Verdict::Broken(format!(
                "validator {idx} after step is {actual:?}, expected {expected:?}"
            )));
        }
    }
    for &idx in &f.validators_written {
        if direct_validators.contains(&idx) {
            continue;
        }
        let (Some(before), Some(after)) =
            (f.validators_before.get(&idx), f.validators_after.get(&idx))
        else {
            return None;
        };
        if had_deactivate {
            if !before.non_active_idx_eq(after) {
                return Some(Verdict::Broken(format!(
                    "swap-and-pop validator {idx} changed fields beyond active_idx: {before:?} -> {after:?}"
                )));
            }
        } else if !before.all_present_eq(after) {
            return Some(Verdict::Broken(format!(
                "untouched validator {idx} mutated without a matching call: {before:?} -> {after:?}"
            )));
        }
    }
    for addr in touched_addrs {
        let (Some(&expected), Some(actual)) = (addr_to_idx.get(&addr), f.addr_to_idx.get(&addr))
        else {
            return None;
        };
        if expected != actual.after {
            return Some(Verdict::Broken(format!(
                "addressToIndex[{addr}] is {}, expected {expected}",
                actual.after
            )));
        }
    }
    for pk in touched_pubkeys {
        let (Some(&expected), Some(actual)) = (pubkey_to_idx.get(&pk), f.pubkey_to_idx.get(&pk))
        else {
            return None;
        };
        if expected != actual.after {
            return Some(Verdict::Broken(format!(
                "pubkeyToIndex[{pk}] is {}, expected {expected}",
                actual.after
            )));
        }
    }
    for hash in touched_ingress {
        let (Some(&expected), Some(actual)) =
            (active_ingress.get(&hash), f.active_ingress.get(&hash))
        else {
            return None;
        };
        if expected != actual.after {
            return Some(Verdict::Broken(format!(
                "activeIngressIps[{hash}] is {}, expected {expected}",
                actual.after
            )));
        }
    }
    Some(Verdict::Holds)
}

#[cfg(test)]
mod tests {
    use super::*;

    use alloy_primitives::{Bytes, Log, U256, b256};
    use alloy_sol_types::{SolEvent, SolValue};
    use invariants_core::{CallKind, Outcome, Report};
    use tempo_precompiles::storage::Slot;
    use test_case::test_case;

    use crate::validator_config::test_util::{State, put, put_string, run_step};

    const OWNER: Address = Address::repeat_byte(0x01);
    const OTHER: Address = Address::repeat_byte(0x02);
    const VAL1: Address = Address::repeat_byte(0x11);
    const VAL2: Address = Address::repeat_byte(0x22);
    // Valid Ed25519 compressed basepoint (canonical y = 4/5 mod p).
    const PK1: B256 = b256!("0x5866666666666666666666666666666666666666666666666666666666666666");
    // Valid Ed25519 identity point encoding (y = 1, sign = 0).
    const PK2: B256 = b256!("0x0100000000000000000000000000000000000000000000000000000000000000");
    const INGRESS1: &str = "192.168.1.1:8000";
    const INGRESS2: &str = "192.168.1.2:8000";
    const EGRESS1: &str = "192.168.1.1";

    fn log(event: &impl SolEvent) -> Log {
        Log {
            address: VALIDATOR_CONFIG_V2_ADDRESS,
            data: event.encode_log_data(),
        }
    }

    fn call_frame(
        caller: Address,
        call: &impl SolCall,
        output: Bytes,
        logs: std::ops::Range<usize>,
    ) -> Frame {
        Frame {
            parent: None,
            kind: CallKind::Call,
            caller,
            target: VALIDATOR_CONFIG_V2_ADDRESS,
            input: call.abi_encode().into(),
            value: U256::ZERO,
            outcome: Outcome::Return(output),
            committed: true,
            logs,
        }
    }

    fn put_cfg(state: &mut State, cfg: Config) {
        let v2 = ValidatorConfigV2::new();
        put(state, &v2.config.owner, cfg.owner);
        put(state, &v2.config.is_init, cfg.is_init);
        put(state, &v2.config.init_at_height, cfg.init_at_height);
        put(
            state,
            &v2.config.migration_skipped_count,
            cfg.migration_skipped_count,
        );
        put(state, &v2.config.v1_validator_count, cfg.v1_validator_count);
    }

    fn put_len(state: &mut State, len_slot: U256, len: u64) {
        put(
            state,
            &Slot::<U256>::new(len_slot, VALIDATOR_CONFIG_V2_ADDRESS),
            U256::from(len),
        );
    }

    #[expect(clippy::too_many_arguments)]
    fn put_val(
        state: &mut State,
        idx: usize,
        addr: Address,
        pk: B256,
        ingress: &str,
        egress: &str,
        fee_recipient: Address,
        active_idx: u64,
        added: u64,
        deact: u64,
    ) {
        let h = &super::v2_validators()[idx];
        put(state, &h.public_key, pk);
        put(state, &h.validator_address, addr);
        put_string(
            state,
            VALIDATOR_CONFIG_V2_ADDRESS,
            h.ingress.base_slot(),
            ingress,
        );
        put_string(
            state,
            VALIDATOR_CONFIG_V2_ADDRESS,
            h.egress.base_slot(),
            egress,
        );
        put(state, &h.fee_recipient, fee_recipient);
        put(state, &h.index, idx as u64);
        put(state, &h.active_idx, active_idx);
        put(state, &h.added_at_height, added);
        put(state, &h.deactivated_at_height, deact);
    }

    fn init_cfg() -> Config {
        Config {
            owner: OWNER,
            is_init: true,
            init_at_height: 1,
            migration_skipped_count: 0,
            v1_validator_count: 0,
        }
    }

    fn fired(flows: &Flows) -> Vec<String> {
        let mut report = Report::default();
        report.run(CHECKS, flows, Some(&TempoHardfork::T4));
        report
            .violations
            .into_iter()
            .map(|v| v.id.into_owned())
            .collect()
    }

    #[test]
    fn valid_add_holds_every_v2_check() {
        let v2 = ValidatorConfigV2::new();
        let add = addValidatorCall {
            validatorAddress: VAL1,
            publicKey: PK1,
            ingress: INGRESS1.into(),
            egress: EGRESS1.into(),
            feeRecipient: VAL1,
            signature: Bytes::new(),
        };
        let logs = vec![log(&IValidatorConfigV2::ValidatorAdded {
            index: 0,
            validatorAddress: VAL1,
            publicKey: PK1,
            ingress: INGRESS1.into(),
            egress: EGRESS1.into(),
            feeRecipient: VAL1,
        })];
        let frame = call_frame(OWNER, &add, 0u64.abi_encode().into(), 0..1);
        let (mut after, diff) = run_step(
            |s| put_cfg(s, init_cfg()),
            |s| {
                put_len(s, super::v2_validators().len_slot(), 1);
                put_len(s, v2.active_indices.len_slot(), 1);
                put(s, &v2.active_indices[0], 1);
                put_val(s, 0, VAL1, PK1, INGRESS1, EGRESS1, VAL1, 1, 10, 0);
                put(s, &v2.address_to_index[VAL1], 1);
                put(s, &v2.pubkey_to_index[PK1], 1);
                put(
                    s,
                    &v2.active_ingress_ips[ingress_key(INGRESS1).unwrap()],
                    true,
                );
            },
            logs,
            Some(vec![frame]),
        );
        let flows = Flows::read(&mut after, Some(&diff), 10);
        assert_eq!(fired(&flows), Vec::<String>::new());
    }

    #[test_case(true, OWNER => Vec::<String>::new() ; "owner after init")]
    #[test_case(true, OTHER => vec![AUTHZ.to_string()] ; "non-owner after init")]
    #[test_case(false, OWNER => vec![AUTHZ.to_string()] ; "owner before init")]
    fn v2_init_gate_and_owner_authz(is_init: bool, caller: Address) -> Vec<String> {
        let v2 = ValidatorConfigV2::new();
        let call = setNetworkIdentityRotationEpochCall { epoch: 5 };
        let logs = vec![log(&IValidatorConfigV2::NetworkIdentityRotationEpochSet {
            previousEpoch: 0,
            nextEpoch: 5,
        })];
        let frame = call_frame(caller, &call, Bytes::new(), 0..1);
        let (mut after, diff) = run_step(
            |s| {
                put_cfg(
                    s,
                    Config {
                        is_init,
                        ..init_cfg()
                    },
                );
            },
            |s| put(s, &v2.next_network_identity_rotation_epoch, 5),
            logs,
            Some(vec![frame]),
        );
        fired(&Flows::read(&mut after, Some(&diff), 10))
    }

    #[test]
    fn broken_one_way_init_delete_once_and_lookups_fire() {
        let v2 = ValidatorConfigV2::new();
        let (mut after, diff) = run_step(
            |s| {
                put_cfg(s, init_cfg());
                put_len(s, super::v2_validators().len_slot(), 2);
                put_len(s, v2.active_indices.len_slot(), 1);
                put(s, &v2.active_indices[0], 1);
                put_val(s, 0, VAL1, PK1, INGRESS1, EGRESS1, VAL1, 1, 10, 0);
                put_val(s, 1, VAL2, PK2, INGRESS2, EGRESS1, VAL2, 0, 10, 12);
                put(s, &v2.address_to_index[VAL1], 1);
                put(s, &v2.pubkey_to_index[PK1], 1);
                put(s, &v2.pubkey_to_index[PK2], 2);
                put(
                    s,
                    &v2.active_ingress_ips[ingress_key(INGRESS1).unwrap()],
                    true,
                );
            },
            |s| {
                // Flip is_init back to false, resurrect deactivated validator 1 and break lookups.
                put_cfg(
                    s,
                    Config {
                        is_init: false,
                        ..init_cfg()
                    },
                );
                put(s, &super::v2_validators()[1].deactivated_at_height, 0);
                put(s, &super::v2_validators()[0].index, 9);
                put(s, &v2.pubkey_to_index[PK2], 0);
            },
            Vec::new(),
            Some(Vec::new()),
        );
        let ids = fired(&Flows::read(&mut after, Some(&diff), 15));
        for expected in [
            INIT_ONE_WAY,
            DELETE_ONCE,
            INDEX,
            ACTIVE_SUBSET,
            PUBKEY_LOOKUP,
            CALL,
        ] {
            assert!(
                ids.iter().any(|id| id == expected),
                "missing {expected} in {ids:?}"
            );
        }
    }
    #[test]
    fn huge_index_and_max_count_do_not_panic() {
        let v2 = ValidatorConfigV2::new();
        let (mut after, diff) = run_step(
            |s| {
                put_cfg(
                    s,
                    Config {
                        owner: OWNER,
                        is_init: false,
                        init_at_height: 0,
                        migration_skipped_count: 1,
                        v1_validator_count: 1,
                    },
                );
                put_len(s, super::v2_validators().len_slot(), u64::MAX);
                put(s, &v2.address_to_index[VAL1], u64::MAX / 2);
            },
            |s| {
                put(s, &v2.address_to_index[VAL2], u64::MAX);
            },
            Vec::new(),
            Some(Vec::new()),
        );
        let flows = Flows::read(&mut after, Some(&diff), 10);
        let ids = fired(&flows);
        assert!(
            ids.iter().any(|id| id == MIGRATION_BOUND),
            "expected {MIGRATION_BOUND} on u64::MAX count overflow, got {ids:?}"
        );
    }

    #[test]
    fn rotating_genesis_validator_at_positive_block_holds_height() {
        let v2 = ValidatorConfigV2::new();
        let call = rotateValidatorCall {
            idx: 0,
            publicKey: PK2,
            ingress: INGRESS2.to_string(),
            egress: EGRESS1.to_string(),
            signature: Bytes::new(),
        };
        let logs = vec![log(&IValidatorConfigV2::ValidatorRotated {
            index: 0,
            deactivatedIndex: 1,
            validatorAddress: VAL1,
            oldPublicKey: PK1,
            newPublicKey: PK2,
            ingress: INGRESS2.to_string(),
            egress: EGRESS1.to_string(),
            caller: OWNER,
        })];
        let frame = call_frame(OWNER, &call, Bytes::new(), 0..1);
        let (mut after, diff) = run_step(
            |s| {
                put_cfg(s, init_cfg());
                put_len(s, super::v2_validators().len_slot(), 1);
                put_len(s, v2.active_indices.len_slot(), 1);
                put(s, &v2.active_indices[0], 1);
                put_val(s, 0, VAL1, PK1, INGRESS1, EGRESS1, VAL1, 1, 0, 0);
                put(s, &v2.address_to_index[VAL1], 1);
                put(s, &v2.pubkey_to_index[PK1], 1);
                put(
                    s,
                    &v2.active_ingress_ips[ingress_key(INGRESS1).unwrap()],
                    true,
                );
            },
            |s| {
                put_len(s, super::v2_validators().len_slot(), 2);
                put_val(s, 1, VAL1, PK1, INGRESS1, EGRESS1, VAL1, 0, 0, 10);
                put_val(s, 0, VAL1, PK2, INGRESS2, EGRESS1, VAL1, 1, 10, 0);
                put(s, &v2.pubkey_to_index[PK1], 2);
                put(s, &v2.pubkey_to_index[PK2], 1);
                put(
                    s,
                    &v2.active_ingress_ips[ingress_key(INGRESS1).unwrap()],
                    false,
                );
                put(
                    s,
                    &v2.active_ingress_ips[ingress_key(INGRESS2).unwrap()],
                    true,
                );
            },
            logs,
            Some(vec![frame]),
        );
        assert_eq!(
            fired(&Flows::read(&mut after, Some(&diff), 10)),
            Vec::<String>::new()
        );
    }

    #[test]
    fn height_allows_prior_lower_block_deactivation_on_later_step_but_rejects_prestate() {
        let v2 = ValidatorConfigV2::new();
        let call = setNetworkIdentityRotationEpochCall { epoch: 7 };
        let logs = vec![log(&IValidatorConfigV2::NetworkIdentityRotationEpochSet {
            previousEpoch: 0,
            nextEpoch: 7,
        })];
        let frame = call_frame(OWNER, &call, Bytes::new(), 0..1);
        let (mut after, diff) = run_step(
            |s| {
                put_cfg(s, init_cfg());
                put_len(s, super::v2_validators().len_slot(), 1);
                put_len(s, v2.active_indices.len_slot(), 0);
                put_val(s, 0, VAL1, PK1, INGRESS1, EGRESS1, VAL1, 0, 100, 5);
                put(s, &v2.address_to_index[VAL1], 1);
                put(s, &v2.pubkey_to_index[PK1], 1);
            },
            |s| {
                put(s, &v2.next_network_identity_rotation_epoch, 7);
            },
            logs,
            Some(vec![frame]),
        );
        assert_eq!(
            fired(&Flows::read(&mut after, Some(&diff), 10)),
            Vec::<String>::new()
        );

        let prestate_ids = fired(&Flows::read(&mut after, None, 0));
        assert!(
            prestate_ids.iter().any(|id| id == HEIGHT),
            "expected {HEIGHT} on standalone pre-state, got {prestate_ids:?}"
        );
    }

    #[test]
    fn height_flags_appended_zero_added_with_other_nonzero_deact() {
        let v2 = ValidatorConfigV2::new();
        let (mut after, diff) = run_step(
            |s| {
                put_cfg(s, init_cfg());
                put_len(s, super::v2_validators().len_slot(), 0);
                put_len(s, v2.active_indices.len_slot(), 0);
            },
            |s| {
                put_len(s, super::v2_validators().len_slot(), 1);
                put_val(s, 0, VAL1, PK1, INGRESS1, EGRESS1, VAL1, 0, 0, 3);
            },
            Vec::new(),
            None,
        );
        let ids = fired(&Flows::read(&mut after, Some(&diff), 10));
        assert!(
            ids.iter().any(|id| id == HEIGHT),
            "expected {HEIGHT} for appended added=0 deact=3 at block 10, got {ids:?}"
        );
    }

    #[test]
    fn first_migrate_validator_resets_stale_config_slot_fields() {
        let v1 = ValidatorConfig::new();
        let v2 = ValidatorConfigV2::new();
        // v1_count = 3, stale skipped = 1 -> precompile requires idx = 3 - 1 - 1 = 1.
        let call = migrateValidatorCall { idx: 1 };
        let logs = vec![log(&IValidatorConfigV2::ValidatorMigrated {
            index: 0,
            validatorAddress: VAL1,
            publicKey: PK1,
        })];
        let frame = call_frame(OWNER, &call, Bytes::new(), 0..1);
        let (mut after, diff) = run_step(
            |s| {
                put(s, &v1.owner, OWNER);
                s.insert(
                    (VALIDATOR_CONFIG_ADDRESS, v1.validators_array.len_slot()),
                    U256::from(3),
                );
                put(s, &v1.validators_array[1], VAL1);
                let h = &super::v1_validators()[VAL1];
                put(s, &h.public_key, PK1);
                put(s, &h.active, true);
                put(s, &h.index, 1);
                put(s, &h.validator_address, VAL1);
                put_string(
                    s,
                    VALIDATOR_CONFIG_ADDRESS,
                    h.inbound_address.base_slot(),
                    INGRESS1,
                );
                put_string(
                    s,
                    VALIDATOR_CONFIG_ADDRESS,
                    h.outbound_address.base_slot(),
                    INGRESS1,
                );
                put_cfg(
                    s,
                    Config {
                        owner: Address::ZERO,
                        is_init: false,
                        init_at_height: 99,
                        migration_skipped_count: 1,
                        v1_validator_count: 0,
                    },
                );
            },
            |s| {
                put_cfg(
                    s,
                    Config {
                        owner: OWNER,
                        is_init: false,
                        init_at_height: 0,
                        migration_skipped_count: 0,
                        v1_validator_count: 3,
                    },
                );
                put_len(s, super::v2_validators().len_slot(), 1);
                put_len(s, v2.active_indices.len_slot(), 1);
                put(s, &v2.active_indices[0], 1);
                put_val(s, 0, VAL1, PK1, INGRESS1, EGRESS1, Address::ZERO, 1, 10, 0);
                put(s, &v2.address_to_index[VAL1], 1);
                put(s, &v2.pubkey_to_index[PK1], 1);
                put(
                    s,
                    &v2.active_ingress_ips[ingress_key(INGRESS1).unwrap()],
                    true,
                );
            },
            logs,
            Some(vec![frame]),
        );
        assert_eq!(
            fired(&Flows::read(&mut after, Some(&diff), 10)),
            Vec::<String>::new()
        );
    }

    #[test]
    fn first_migrate_validator_skip_writes_stale_skipped_plus_one() {
        let v1 = ValidatorConfig::new();
        let call = migrateValidatorCall { idx: 1 };
        let bad_pk = B256::ZERO;
        let logs = vec![log(&IValidatorConfigV2::SkippedValidatorMigration {
            index: 1,
            validatorAddress: VAL1,
            publicKey: bad_pk,
        })];
        let frame = call_frame(OWNER, &call, Bytes::new(), 0..1);
        let (mut after, diff) = run_step(
            |s| {
                put(s, &v1.owner, OWNER);
                s.insert(
                    (VALIDATOR_CONFIG_ADDRESS, v1.validators_array.len_slot()),
                    U256::from(3),
                );
                put(s, &v1.validators_array[1], VAL1);
                let h = &super::v1_validators()[VAL1];
                put(s, &h.public_key, bad_pk);
                put(s, &h.active, true);
                put(s, &h.index, 1);
                put(s, &h.validator_address, VAL1);
                put_string(
                    s,
                    VALIDATOR_CONFIG_ADDRESS,
                    h.inbound_address.base_slot(),
                    INGRESS1,
                );
                put_string(
                    s,
                    VALIDATOR_CONFIG_ADDRESS,
                    h.outbound_address.base_slot(),
                    INGRESS1,
                );
                put_cfg(
                    s,
                    Config {
                        owner: Address::ZERO,
                        is_init: false,
                        init_at_height: 99,
                        migration_skipped_count: 1,
                        v1_validator_count: 0,
                    },
                );
            },
            |s| {
                put_cfg(
                    s,
                    Config {
                        owner: OWNER,
                        is_init: false,
                        init_at_height: 0,
                        migration_skipped_count: 2,
                        v1_validator_count: 3,
                    },
                );
            },
            logs,
            Some(vec![frame]),
        );
        assert_eq!(
            fired(&Flows::read(&mut after, Some(&diff), 10)),
            Vec::<String>::new()
        );
    }

    #[test]
    fn first_initialize_if_migrated_uses_and_persists_stale_skipped_count() {
        let v1 = ValidatorConfig::new();
        let v2 = ValidatorConfigV2::new();
        let call = initializeIfMigratedCall {};
        let logs = vec![log(&IValidatorConfigV2::Initialized { height: 10 })];
        let frame = call_frame(OWNER, &call, Bytes::new(), 0..1);
        let (mut after, diff) = run_step(
            |s| {
                put(s, &v1.owner, OWNER);
                put(s, &v1.next_dkg_ceremony, 42);
                s.insert(
                    (VALIDATOR_CONFIG_ADDRESS, v1.validators_array.len_slot()),
                    U256::from(3),
                );
                put_cfg(
                    s,
                    Config {
                        owner: Address::ZERO,
                        is_init: false,
                        init_at_height: 99,
                        migration_skipped_count: 3,
                        v1_validator_count: 0,
                    },
                );
            },
            |s| {
                put_cfg(
                    s,
                    Config {
                        owner: OWNER,
                        is_init: true,
                        init_at_height: 10,
                        migration_skipped_count: 3,
                        v1_validator_count: 3,
                    },
                );
                put(s, &v2.next_network_identity_rotation_epoch, 42);
            },
            logs,
            Some(vec![frame]),
        );
        assert_eq!(
            fired(&Flows::read(&mut after, Some(&diff), 10)),
            Vec::<String>::new()
        );
    }
}
