//! Block execution over a database, capturing per-transaction records and checking them.

use crate::{
    code,
    exec::{
        chain::Evm,
        db::{View, change_from_update},
    },
    types::{
        Block as BlockInput, Case, Delta, OUTCOME_STATUS_FAILED, OUTCOME_STATUS_SUCCESS, Outcome,
        Phases, Transaction,
    },
};
use alloy_consensus::{
    BlockHeader,
    transaction::{Recovered, TxHashRef},
};
use alloy_eip7928::bal::Bal;
use alloy_primitives::{Address, B256, Bytes, U256};
use bincode::Options;
use evm2::evm::Database;
use eyre::{OptionExt, WrapErr};
use parking_lot::Mutex;
use reth_consensus::FullConsensus;
use reth_evm::{
    BlockTransactionResult, ConfigureEvm,
    execute::{BlockExecutor, BlockExecutorFactory},
};
use reth_execution_types::StateUpdate;
use reth_primitives_traits::{Account, RecoveredBlock};
use reth_trie_common::bundle_state::{AccountInfoRevert, BundleState, RevertToSlot};
use serde::de::DeserializeOwned;
use std::{
    collections::{BTreeMap, HashMap},
    sync::Arc,
};
use tempo_chainspec::zone_verifier::PcrPolicy;
use tempo_evm::{ExecutorState, TempoBlockExecutor, TempoEvmConfig};
use tempo_precompiles::storage::StorageAction;
use tempo_primitives::{Block, TempoPrimitives, TempoTxEnvelope};

/// A block's execution records and resulting state.
#[derive(Debug)]
pub struct Executed {
    pub transactions: Vec<Transaction>,
    pub phases: Phases,
    pub bundle: BundleState,
    pub gas: u64,
}

type Updates = Arc<Mutex<Vec<StateUpdate>>>;

fn hooked(executor: &mut impl BlockExecutor) -> eyre::Result<Updates> {
    let updates = Updates::default();
    let sink = updates.clone();
    eyre::ensure!(
        executor.set_state_hook(move |update| sink.lock().push(update)),
        "executor does not support state hooks"
    );
    Ok(updates)
}

fn drain(updates: &Updates) -> Vec<StateUpdate> {
    std::mem::take(&mut *updates.lock())
}

/// Converts committed updates into ordered stored commits. New code comes from `contracts`
/// or the shared code cache.
fn delta(updates: Vec<StateUpdate>, contracts: &HashMap<B256, Bytes>) -> eyre::Result<Delta> {
    let mut delta = Delta::default();
    for update in updates {
        let mut commit = BTreeMap::new();
        for account in &update.accounts {
            let change = change_from_update(account, |hash| {
                contracts
                    .get(&hash)
                    .cloned()
                    .or_else(|| code::code_bytes(&hash.0))
                    .ok_or_else(|| eyre::eyre!("missing created code {hash}"))
            })?;
            eyre::ensure!(
                commit
                    .insert(account.address.into_array(), change)
                    .is_none(),
                "duplicate account in one state update"
            );
        }
        if !commit.is_empty() {
            delta.0.push(commit);
        }
    }
    Ok(delta)
}

fn contracts(bundle: &BundleState) -> HashMap<B256, Bytes> {
    bundle
        .contracts
        .iter()
        .map(|(hash, code)| (*hash, code.original_bytes()))
        .collect()
}

pub(crate) fn executor<'a, DB: Database + 'a>(
    config: &'a TempoEvmConfig,
    db: DB,
    block: &'a RecoveredBlock<Block>,
    record_actions: bool,
) -> eyre::Result<TempoBlockExecutor<'a>> {
    let env = config.evm_env(block.header())?;
    let mut evm = ConfigureEvm::evm_with_env(config, db, env);
    if record_actions {
        config.record_storage_actions(&mut evm);
    }
    let ctx = config.context_for_block(block.sealed_block())?;
    Ok(config.block_executor_factory().create_executor(evm, ctx))
}

/// Executes and commits `tx`, recording it with `before` and an empty delta: the caller fills
/// the delta from the state updates once created code is known.
fn transact<E: Evm>(
    executor: &mut E::Executor<'_>,
    tx: Recovered<&TempoTxEnvelope>,
    ordinal: u64,
    index: usize,
    before: Vec<u8>,
) -> eyre::Result<Transaction> {
    let hash = tx.tx_hash().0;
    let output = executor.execute_transaction_without_commit(tx)?;
    let r = &output.result().result;
    let outcome = Outcome {
        status: if r.status {
            OUTCOME_STATUS_SUCCESS
        } else {
            OUTCOME_STATUS_FAILED
        },
        reason: format!("{:?}", r.stop),
        created: r.created_address.map(|a| a.into_array()),
        gas: [
            r.total_gas_spent,
            r.refunded,
            r.floor_gas,
            r.state_gas_spent,
        ],
        charged_gas: r.tx_gas_used(),
        output: Some(r.output.to_vec()),
    };
    executor.commit_transaction(output)?;
    let receipt = executor.receipts().last().ok_or_eyre("missing receipt")?;
    Ok(Transaction {
        ordinal,
        index: index as u64,
        hash,
        before,
        after: boundary().serialize(&E::boundary(executor))?,
        outcome,
        receipt: alloy_rlp::encode(receipt),
        delta: Delta::default(),
    })
}

/// Executes a block once, recording each transaction's boundary, outcome, receipt and
/// committed changes. With `expected`, every record is checked against its stored digests.
/// Consensus post-execution rules (gas, receipts root, bloom, BAL hash) are always checked.
pub fn execute_block<E, C, DB>(
    evm: &E,
    consensus: &C,
    db: DB,
    block: &RecoveredBlock<Block>,
    first_tx: u64,
    expected: Option<(&[Case], &Phases)>,
) -> eyre::Result<Executed>
where
    E: Evm,
    C: FullConsensus<TempoPrimitives> + ?Sized,
    DB: Database,
{
    let mut executor = evm.executor(db, block)?;
    if block.header().block_access_list_hash().is_some() {
        executor.enable_block_access_list_builder();
    }
    let updates = hooked(&mut executor)?;
    executor.apply_pre_execution_changes()?;
    let pre = drain(&updates);
    let mut records = Vec::new();
    for (index, tx) in block.transactions_recovered().enumerate() {
        let before = boundary().serialize(&E::boundary(&executor))?;
        let record = transact::<E>(&mut executor, tx, first_tx + index as u64, index, before)?;
        records.push((record, drain(&updates)));
    }
    let (output, bal) = executor.finish_with_block_access_list()?;
    let post = drain(&updates);
    let contracts = contracts(&output.state);
    let phases = Phases {
        pre: delta(pre, &contracts)?,
        post: delta(post, &contracts)?,
    };
    let transactions = records
        .into_iter()
        .map(|(mut record, updates)| {
            record.delta = delta(updates, &contracts)?;
            Ok(record)
        })
        .collect::<eyre::Result<Vec<_>>>()?;
    if let Some((cases, expected_phases)) = expected {
        eyre::ensure!(
            cases.len() == transactions.len(),
            "transaction count mismatch"
        );
        eyre::ensure!(
            expected_phases.pre == phases.pre,
            "pre-execution delta mismatch"
        );
        eyre::ensure!(
            expected_phases.post == phases.post,
            "post-execution delta mismatch"
        );
        for (case, actual) in cases.iter().zip(&transactions) {
            case.check(actual)?;
        }
    }
    let bal_hash = bal.map(|bal| Bal::from(bal).compute_hash_with_buf(&mut Vec::new()));
    consensus.validate_block_post_execution(block, &output.result, None, bal_hash)?;
    let gas = transactions.iter().map(Transaction::gas_used).sum();
    Ok(Executed {
        transactions,
        phases,
        bundle: output.state,
        gas,
    })
}

/// Executes one transaction alone: a fresh executor over `view` (the state before it),
/// restored from its `before` boundary, without pre-execution changes. Returns its record; the
/// caller applies its delta to carry the state forward.
pub fn run_standalone<E: Evm>(
    evm: &E,
    block: &RecoveredBlock<Block>,
    view: &View<'_>,
    ordinal: u64,
    index: usize,
    before: &[u8],
) -> eyre::Result<Transaction> {
    let executor = evm.executor(view, block)?;
    Ok(standalone::<E>(executor, block, ordinal, index, before)?.0)
}

/// [`run_standalone`] on Tempo L1 with zone proofs checked against `pcrs`, also returning the storage
/// actions the transaction's precompiles took.
pub fn run_standalone_recording(
    config: &TempoEvmConfig,
    block: &RecoveredBlock<Block>,
    db: impl Database,
    index: usize,
    record: &Transaction,
    pcrs: Arc<PcrPolicy>,
) -> eyre::Result<(Transaction, Vec<StorageAction>)> {
    let mut executor = executor(config, db, block, true)?;
    executor.evm_mut().ext_mut().zone_verifier_pcrs = pcrs;
    standalone::<TempoEvmConfig>(executor, block, record.ordinal, index, &record.before)
}

/// Executes `block`'s transaction `index` alone on `executor`, restored from its `before`
/// boundary. Returns its record and the storage actions `executor` recorded, if it records them.
fn standalone<E: Evm>(
    mut executor: E::Executor<'_>,
    block: &RecoveredBlock<Block>,
    ordinal: u64,
    index: usize,
    before: &[u8],
) -> eyre::Result<(Transaction, Vec<StorageAction>)> {
    E::restore(&mut executor, boundary_state(before)?);
    let updates = hooked(&mut executor)?;
    let tx = block
        .transactions_recovered()
        .nth(index)
        .ok_or_eyre("transaction index out of range")?;
    let mut record = transact::<E>(&mut executor, tx, ordinal, index, before.to_vec())?;
    let actions = executor.evm().ext().actions.take().unwrap_or_default();
    let state = executor.into_state();
    record.delta = delta(drain(&updates), &contracts(&state))?;
    Ok((record, actions))
}

/// Applies `block`'s pre-execution changes alone over `view`, the state before the block.
/// Without `check_header`, skips the checks of the header's consensus context against state.
/// Returns the changes and the executor state they leave.
pub fn run_pre_block(
    config: &TempoEvmConfig,
    block: &RecoveredBlock<Block>,
    view: &View<'_>,
    check_header: bool,
) -> eyre::Result<(Delta, ExecutorState)> {
    let mut executor = executor(config, view, block, false)?;
    if !check_header {
        // The executor checks the header against state only for blocks with a proposer.
        let mut env = *executor.evm().block();
        env.ext.proposer_public_key = None;
        executor.evm_mut().set_block(env);
    }
    let updates = hooked(&mut executor)?;
    executor.apply_pre_execution_changes()?;
    let state = executor.executor_state();
    let bundle = executor.into_state();
    Ok((delta(drain(&updates), &contracts(&bundle))?, state))
}

/// Applies `block`'s post-execution changes alone over `view`, the state after its
/// transactions, from the executor `state` they left. Returns them.
pub fn run_post_block(
    config: &TempoEvmConfig,
    block: &RecoveredBlock<Block>,
    view: &View<'_>,
    state: ExecutorState,
) -> eyre::Result<Delta> {
    let mut executor = executor(config, view, block, false)?;
    executor.with_executor_state(state);
    let updates = hooked(&mut executor)?;
    let (output, _) = executor.finish_with_block_access_list()?;
    delta(drain(&updates), &contracts(&output.state))
}

/// Decodes a stored transaction boundary.
pub fn boundary_state<T: DeserializeOwned>(bytes: &[u8]) -> eyre::Result<T> {
    boundary()
        .deserialize(bytes)
        .wrap_err("invalid transaction boundary")
}

/// Runs the block's transactions standalone from their stored records alone: the state
/// before each one is restored from the pre phase and the earlier stored deltas, without
/// executing the block. `select` picks which transactions run; each one that runs is checked
/// against its record.
pub fn standalone_cases<E: Evm>(
    evm: &E,
    block: &RecoveredBlock<Block>,
    mut view: View<'_>,
    phases: &Phases,
    cases: &[Case],
    mut select: impl FnMut(&Case) -> bool,
) -> eyre::Result<()> {
    view.apply(&phases.pre)?;
    for (index, case) in cases.iter().enumerate() {
        if select(case) {
            let actual = run_standalone(evm, block, &view, case.ordinal, index, &case.before)?;
            case.check(&actual)?;
        }
        view.apply(&case.delta)?;
    }
    Ok(())
}

/// Decodes a stored block and checks it against its recorded hash and parent.
pub fn decode_block(
    input: &BlockInput,
    number: u64,
    parent: B256,
) -> eyre::Result<RecoveredBlock<Block>> {
    let block: Block = alloy_rlp::decode_exact(&input.rlp)?;
    eyre::ensure!(
        block.header.number() == number && block.header.parent_hash() == parent,
        "corpus block gap/order mismatch"
    );
    // The hash check below covers only the header; tie the body to it too.
    tempo_evm::consensus::validate_body_against_header(&block.body, &block.header)
        .map_err(|error| eyre::eyre!("block {number}: body does not match header: {error}"))?;
    eyre::ensure!(
        block.body.transactions.len() == input.senders.len(),
        "corpus sender count mismatch"
    );
    let block = RecoveredBlock::new_unhashed(
        block,
        input.senders.iter().copied().map(Address::from).collect(),
    );
    eyre::ensure!(
        block.hash().0 == input.hash,
        "corpus canonical hash mismatch"
    );
    Ok(block)
}

/// Checks a block's reverts against its historical changesets.
///
/// Reverts must match changeset entries exactly. A destroyed account may have extra changeset
/// slots (from the storage wipe) that are absent from reverts.
pub fn verify_changesets(
    bundle: &BundleState,
    changeset: &crate::types::ChangeSet,
    number: u64,
) -> eyre::Result<()> {
    let reverts = bundle.reverts.last().ok_or_eyre("missing block reverts")?;
    let mut accounts: HashMap<Address, Option<Account>> = changeset
        .accounts
        .iter()
        .map(|(address, info)| (Address::from(*address), info.as_ref().map(|i| i.account())))
        .collect();
    let mut storage: HashMap<Address, HashMap<B256, U256>> = HashMap::new();
    for ((address, key), value) in &changeset.storage {
        storage
            .entry(Address::from(*address))
            .or_default()
            .insert(B256::from(*key), U256::from_be_bytes(*value));
    }
    for (address, revert) in reverts {
        // `None` when the revert leaves the account alone, else the account it restores.
        let reverted = match &revert.account {
            AccountInfoRevert::DoNothing => None,
            AccountInfoRevert::DeleteIt => Some(None),
            AccountInfoRevert::RevertTo(info) => Some(Some(Account::from(info))),
        };
        match (reverted, accounts.remove(address)) {
            (None, None) => {}
            (None, Some(_)) => {
                eyre::bail!(
                    "block {number}: account {address} in changeset but revert is DoNothing"
                )
            }
            (Some(_), None) => {
                eyre::bail!("block {number}: account {address} reverted but not in changeset")
            }
            (Some(revert), Some(changeset)) => eyre::ensure!(
                revert == changeset,
                "block {number}: account {address} mismatch: revert={revert:?} changeset={changeset:?}"
            ),
        }
        let mut slots = storage.remove(address);
        for (key, slot) in &revert.storage {
            let key = B256::from(*key);
            let value = slots.as_mut().and_then(|s| s.remove(&key));
            match (slot, value) {
                // A slot of a destroyed and re-created account never read its original value.
                (RevertToSlot::Destroyed, _) => {}
                (RevertToSlot::Some(prev), Some(value)) => eyre::ensure!(
                    *prev == value,
                    "block {number}: {address} slot {key} mismatch: revert={prev} changeset={value}"
                ),
                (RevertToSlot::Some(_), None) => eyre::ensure!(
                    revert.wipe_storage,
                    "block {number}: {address} slot {key} reverted but not in changeset"
                ),
            }
        }
        if let Some(remaining) = slots.filter(|s| !s.is_empty()) {
            eyre::ensure!(
                revert.wipe_storage,
                "block {number}: {address} has {} unmatched changeset slots",
                remaining.len()
            );
        }
    }
    if let Some(address) = accounts.keys().next() {
        eyre::bail!("block {number}: account {address} in changeset but not in reverts");
    }
    // Storage-only changes have no account entry, so an address re-execution never touched
    // would otherwise go unchecked.
    if let Some((address, slots)) = storage.iter().find(|(_, slots)| !slots.is_empty()) {
        eyre::bail!(
            "block {number}: {address} has {} changeset slots but no revert",
            slots.len()
        );
    }
    Ok(())
}

/// Codec of a stored transaction boundary, an [`Evm::Boundary`]. A Tempo L1 boundary, an
/// [`ExecutorState`], is the section id byte followed by six big-endian counters, 49 bytes.
/// Trailing bytes are rejected.
///
/// [`ExecutorState`]: tempo_evm::ExecutorState
fn boundary() -> impl bincode::Options {
    bincode::DefaultOptions::new()
        .with_big_endian()
        .with_fixint_encoding()
        .reject_trailing_bytes()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{exec::db::tests::input, types::ChangeSet};
    use alloy_eips::eip2935::HISTORY_STORAGE_ADDRESS;
    use reth_chainspec::ForkCondition;
    use reth_trie_common::bundle_state::{AccountRevert, Reverts};
    use tempo_chainspec::{
        TempoChainSpec,
        hardfork::{TempoHardfork, TempoHardforks as _},
    };
    use tempo_primitives::{TempoConsensusContext, ed25519::PublicKey};

    #[test]
    fn pre_block_skips_header_checks_on_request() {
        let spec = TempoChainSpec::moderato();
        let ForkCondition::Timestamp(t14) = spec.tempo_fork_activation(TempoHardfork::T14) else {
            panic!("T14 activates at a timestamp");
        };
        let mut block = Block::default();
        block.header.inner.number = 1;
        block.header.inner.timestamp = t14;
        block.header.inner.parent_beacon_block_root = Some(B256::ZERO);
        block.header.inner.base_fee_per_gas = Some(0);
        block.header.consensus_context = Some(TempoConsensusContext {
            epoch: 0,
            view: 0,
            parent_view: 0,
            proposer: PublicKey::from_seed(1),
        });
        let block = RecoveredBlock::new_unhashed(block, vec![]);
        let config = TempoEvmConfig::new(Arc::new(spec));
        let view = View::new(input(&[], &[]));
        let error = |check_header| {
            run_pre_block(&config, &block, &view, check_header)
                .unwrap_err()
                .to_string()
        };
        assert_eq!(
            error(true),
            "uncaptured account 0xCcCCCCcC00000000000000000000000000000001"
        );
        assert_eq!(
            error(false),
            format!("uncaptured account {HISTORY_STORAGE_ADDRESS}")
        );
    }

    fn bundle(reverts: Vec<(Address, AccountRevert)>) -> BundleState {
        BundleState {
            reverts: Reverts::new(vec![reverts]),
            ..Default::default()
        }
    }

    #[test]
    fn changesets_check_storage_only_changes() {
        let mut changeset = ChangeSet::default();
        changeset
            .storage
            .insert(([1; 20], [2; 32]), U256::from(3).to_be_bytes());
        let revert = AccountRevert {
            storage: [(
                U256::from_be_bytes([2; 32]),
                RevertToSlot::Some(U256::from(3)),
            )]
            .into_iter()
            .collect(),
            ..Default::default()
        };
        verify_changesets(
            &bundle(vec![(Address::repeat_byte(1), revert)]),
            &changeset,
            7,
        )
        .unwrap();
        // An address re-execution never touched has no revert to match its slots.
        let err = verify_changesets(&bundle(vec![]), &changeset, 7).unwrap_err();
        assert!(err.to_string().contains("but no revert"), "{err}");
    }

    #[test]
    fn boundary_encoding_roundtrip() {
        for section in [0u8, 1, 3, 4] {
            let mut bytes = vec![section];
            // The third counter is the removed gas incentive slot, always zero.
            for value in [1, u64::MAX, 0, 4, 5, 6] {
                bytes.extend(value.to_be_bytes());
            }
            let state: ExecutorState = boundary().deserialize(&bytes).unwrap();
            assert_eq!(boundary().serialize(&state).unwrap(), bytes);
            assert!(
                boundary()
                    .deserialize::<ExecutorState>(&bytes[1..])
                    .is_err()
            );
            let mut trailing = bytes.clone();
            trailing.push(0);
            assert!(boundary().deserialize::<ExecutorState>(&trailing).is_err());
        }
        // 2 was the removed gas incentive section.
        for section in [2u8, 5] {
            let mut unknown = vec![section];
            unknown.extend([0; 48]);
            let err = boundary()
                .deserialize::<ExecutorState>(&unknown)
                .unwrap_err();
            assert!(
                err.to_string()
                    .contains("expected a block section id of 0, 1, 3 or 4"),
                "{err}"
            );
        }
        let mut incentive = vec![1u8];
        for value in [1u64, 2, 3, 4, 5, 6] {
            incentive.extend(value.to_be_bytes());
        }
        assert!(boundary().deserialize::<ExecutorState>(&incentive).is_err());
    }
}
