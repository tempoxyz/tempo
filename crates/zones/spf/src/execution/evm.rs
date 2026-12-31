//! Tempo EVM setup and Zone-block execution.

use std::borrow::Cow;

use alloy_consensus::{
    SignableTransaction, TxLegacy,
    transaction::{Recovered, SignerRecoverable as _},
};
use alloy_eips::{eip2718::Decodable2718 as _, eip4895::Withdrawals};
use alloy_primitives::{B256, Bytes, U256};
use alloy_sol_types::{ContractError, SolCall as _, SolInterface as _};
use evm2::{
    DatabaseError,
    evm::{CacheDB, Db},
    registry::HandlerError,
};
use reth_chainspec::EthereumHardforks as _;
use reth_evm::{
    BlockExecutionOutput, BlockExecutor as _, BlockExecutorFactory, BlockTransactionResult as _,
    ConfigureEvm as _, NextBlockEnvAttributes,
};
use reth_evm_ethereum::EthBlockExecutionCtx;
use tempo_contracts::zones::{
    DecryptionData, EnabledToken, IZoneInbox, IZoneOutbox, QueuedDeposit, SymmetricOpening,
    TempoState, ZONE_INBOX_ADDRESS, ZONE_OUTBOX_ADDRESS,
};
use tempo_evm::{TempoBlockExecutionCtx, TempoNextBlockEnvAttributes};
use tempo_primitives::{
    TempoHeader, TempoReceipt, TempoTxEnvelope,
    transaction::envelope::{TEMPO_SYSTEM_TX_SENDER, TEMPO_SYSTEM_TX_SIGNATURE},
};
use zone_evm::{ZoneBlockExecutor, ZoneEvmConfig};

use crate::{
    Error, TempoImport, VirtualAddressKeyInit, ZoneBlock,
    execution::database::{TempoWitnessDatabase, WitnessDatabase},
};

type ZoneState = CacheDB<Db<WitnessDatabase>>;
type WitnessExecutor<'a> = ZoneBlockExecutor<'a>;

/// Execution artifacts committed by one Zone block header.
#[derive(Debug)]
pub(crate) struct ExecutedZoneBlock {
    pub(crate) transactions: Vec<TempoTxEnvelope>,
    pub(crate) output: BlockExecutionOutput<TempoReceipt>,
    pub(crate) evm_env: tempo_evm::TempoEvmEnv,
}

/// Returns the expiring nonce entries (TIP-1173) of a block's executed transactions, in order.
pub(crate) fn expiring_nonce_entries(
    transactions: &[TempoTxEnvelope],
    spec: tempo_chainspec::hardfork::TempoHardfork,
) -> Result<Vec<tempo_evm::expiring_nonces::ExpiringNonce>, alloy_consensus::crypto::RecoveryError>
{
    let mut entries = Vec::new();
    for tx in transactions.iter().filter(|tx| tx.is_expiring_nonce()) {
        let sender = tx.recover_signer()?;
        if let Some(entry) = tempo_evm::expiring_nonces::ExpiringNonce::from_tx(tx, sender, spec) {
            entries.push(entry);
        }
    }
    Ok(entries)
}

pub(crate) struct BlockReplayContext<'a> {
    pub(crate) parent: &'a TempoHeader,
    pub(crate) block_index: usize,
}

/// Execute a complete Zone block in system-then-user order.
///
/// When a Tempo header is present, `ZoneInbox.advanceTempo` executes first.
/// That call invokes `TempoState.finalizeTempo`, then processes deposits and
/// enabled tokens. User transactions run only after that system transition.
pub(crate) fn execute_zone_block(
    zone_state: &mut ZoneState,
    evm_config: ZoneEvmConfig<TempoWitnessDatabase>,
    replay: BlockReplayContext<'_>,
    block: &ZoneBlock,
) -> Result<ExecutedZoneBlock, Error> {
    let BlockReplayContext {
        parent,
        block_index: zone_block_index,
    } = replay;
    let user_transactions = decode_user_transactions(zone_block_index, &block.transactions)?;
    let mut transactions = Vec::with_capacity(
        1 // advanceTempo system transaction
            + user_transactions.len()
            + usize::from(block.finalize_withdrawal_batch_count.is_some()),
    );
    let parent_number = block
        .number
        .checked_sub(1)
        .ok_or(Error::BlockNumberOverflow)?;
    if let Some(existing) = zone_state
        .cache
        .block_hashes
        .get(&U256::from(parent_number))
        && *existing != block.parent_hash
    {
        return Err(crate::WitnessDatabaseError::ConflictingBlockHash {
            number: parent_number,
            expected: *existing,
            actual: block.parent_hash,
        }
        .into());
    }
    zone_state
        .cache
        .block_hashes
        .insert(U256::from(parent_number), block.parent_hash);

    if parent.inner.base_fee_per_gas.is_none() {
        return Err(Error::MissingParentBaseFee {
            block_index: zone_block_index,
        });
    }

    let attributes = next_block_env_attributes(evm_config.chain_spec(), parent, block)?;
    let env = evm_config
        .next_evm_env(parent, &attributes)
        .map_err(|_| Error::EvmEnvironment)?;
    let chain_id = env.version.chain_id;
    let assembly_env = env.clone();
    let block_gas_limit = env.block.gas_limit.to::<u64>();
    let evm = BlockExecutorFactory::evm_with_env(&evm_config, &mut *zone_state, env);
    let mut executor = evm_config.create_executor(
        evm,
        next_block_execution_context(evm_config.chain_spec().as_ref(), block, block_gas_limit),
    );

    executor.apply_pre_execution_changes().map_err(|error| {
        map_block_execution_error(
            error,
            Error::BlockPreExecution {
                block_index: zone_block_index,
            },
        )
    })?;

    match &block.tempo_import {
        TempoImport::Full {
            header_rlp,
            deposits,
            decryptions,
            symmetric_openings,
            enabled_tokens,
        } => transactions.push(execute_advance_tempo(
            &mut executor,
            advance_tempo_calldata(
                header_rlp,
                deposits,
                decryptions,
                symmetric_openings.as_deref(),
                enabled_tokens,
            ),
            zone_block_index,
            chain_id,
        )?),
        TempoImport::CheckpointOnly { headers_rlp } => transactions.push(
            execute_advance_tempo_headers(&mut executor, headers_rlp, zone_block_index, chain_id)?,
        ),
    }
    if let Some(init) = block.virtual_address_key {
        transactions.push(execute_initialize_virtual_address_key(
            &mut executor,
            init,
            zone_block_index,
            chain_id,
        )?);
    }
    transactions.extend(execute_user_transactions(
        &mut executor,
        zone_block_index,
        user_transactions,
    )?);
    if let Some(count) = block.finalize_withdrawal_batch_count {
        transactions.push(execute_finalize_withdrawal_batch(
            &mut executor,
            count,
            block.number,
            block.finalize_withdrawal_batch_encrypted_senders.clone(),
            zone_block_index,
            chain_id,
        )?);
    }

    let output = executor.finish().map_err(|error| {
        map_block_execution_error(
            error,
            Error::BlockPostExecution {
                block_index: zone_block_index,
            },
        )
    })?;
    Ok(ExecutedZoneBlock {
        transactions,
        output,
        evm_env: assembly_env,
    })
}

/// Construct the same next-block attributes supplied by the production Zone
/// payload builder.
pub(crate) fn next_block_env_attributes(
    chain_spec: &zone_chainspec::ZoneChainSpec,
    parent: &TempoHeader,
    block: &ZoneBlock,
) -> Result<TempoNextBlockEnvAttributes, Error> {
    let block_gas_limit = parent.inner.gas_limit;

    Ok(TempoNextBlockEnvAttributes {
        inner: NextBlockEnvAttributes {
            timestamp: block.timestamp,
            suggested_fee_recipient: block.beneficiary,
            prev_randao: B256::ZERO,
            gas_limit: block_gas_limit,
            parent_beacon_block_root: chain_spec
                .is_cancun_active_at_timestamp(block.timestamp)
                .then_some(B256::ZERO),
            withdrawals: chain_spec
                .is_shanghai_active_at_timestamp(block.timestamp)
                .then_some(Withdrawals::default()),
            extra_data: Bytes::new(),
            slot_number: None,
        },
        general_gas_limit: 0,
        shared_gas_limit: 0,
        timestamp_millis_part: block.timestamp_millis_part,
        consensus_context: None,
    })
}

pub(crate) fn next_block_execution_context(
    chain_spec: &zone_chainspec::ZoneChainSpec,
    block: &ZoneBlock,
    _gas_limit: u64,
) -> TempoBlockExecutionCtx<'static> {
    TempoBlockExecutionCtx {
        inner: EthBlockExecutionCtx {
            parent_hash: block.parent_hash,
            parent_beacon_block_root: chain_spec
                .is_cancun_active_at_timestamp(block.timestamp)
                .then_some(B256::ZERO),
            ommers: &[],
            withdrawals: chain_spec
                .is_shanghai_active_at_timestamp(block.timestamp)
                .then_some(Cow::Borrowed(&[])),
            extra_data: Bytes::new(),
            tx_count_hint: None,
            slot_number: None,
        },
        general_gas_limit: 0,
        shared_gas_limit: 0,
        consensus_context: None,
        block_hash: None,
        expiring_nonce_root: None,
    }
}

/// Re-encodes a full import's `advanceTempo` call, using the symmetric overload when the block did.
fn advance_tempo_calldata(
    header: &Bytes,
    deposits: &[QueuedDeposit],
    decryptions: &[DecryptionData],
    symmetric_openings: Option<&[SymmetricOpening]>,
    enabled_tokens: &[EnabledToken],
) -> Vec<u8> {
    match symmetric_openings {
        None => IZoneInbox::advanceTempo_0Call {
            header: header.clone(),
            deposits: deposits.to_vec(),
            decryptions: decryptions.to_vec(),
            enabledTokens: enabled_tokens.to_vec(),
        }
        .abi_encode(),
        Some(symmetric_openings) => IZoneInbox::advanceTempo_1Call {
            header: header.clone(),
            deposits: deposits.to_vec(),
            decryptions: decryptions.to_vec(),
            symmetricOpenings: symmetric_openings.to_vec(),
            enabledTokens: enabled_tokens.to_vec(),
        }
        .abi_encode(),
    }
}

fn execute_advance_tempo(
    executor: &mut WitnessExecutor<'_>,
    calldata: Vec<u8>,
    block_index: usize,
    chain_id: u64,
) -> Result<TempoTxEnvelope, Error> {
    let transaction = TxLegacy {
        chain_id: Some(chain_id),
        nonce: 0,
        gas_price: 0,
        gas_limit: 0,
        to: ZONE_INBOX_ADDRESS.into(),
        value: U256::ZERO,
        input: calldata.into(),
    };
    let transaction = TempoTxEnvelope::Legacy(transaction.into_signed(TEMPO_SYSTEM_TX_SIGNATURE));
    let recovered = Recovered::new_unchecked(transaction.clone(), TEMPO_SYSTEM_TX_SENDER);

    execute_recovered_transaction(
        executor,
        recovered,
        Error::AdvanceTempoExecution { block_index },
        true,
    )?;
    Ok(transaction)
}

fn execute_advance_tempo_headers(
    executor: &mut WitnessExecutor<'_>,
    headers: &[Bytes],
    block_index: usize,
    chain_id: u64,
) -> Result<TempoTxEnvelope, Error> {
    let calldata = IZoneInbox::advanceTempoHeadersCall {
        headers: headers.to_vec(),
    }
    .abi_encode();
    let transaction = TxLegacy {
        chain_id: Some(chain_id),
        nonce: 0,
        gas_price: 0,
        gas_limit: 0,
        to: ZONE_INBOX_ADDRESS.into(),
        value: U256::ZERO,
        input: calldata.into(),
    };
    let transaction = TempoTxEnvelope::Legacy(transaction.into_signed(TEMPO_SYSTEM_TX_SIGNATURE));
    let recovered = Recovered::new_unchecked(transaction.clone(), TEMPO_SYSTEM_TX_SENDER);
    execute_recovered_transaction(
        executor,
        recovered,
        Error::AdvanceTempoExecution { block_index },
        true,
    )?;
    Ok(transaction)
}

fn execute_initialize_virtual_address_key(
    executor: &mut WitnessExecutor<'_>,
    init: VirtualAddressKeyInit,
    block_index: usize,
    chain_id: u64,
) -> Result<TempoTxEnvelope, Error> {
    let calldata = IZoneInbox::initializeVirtualAddressKeyCall {
        version: init.version,
        key: init.key,
    }
    .abi_encode();
    let transaction = TxLegacy {
        chain_id: Some(chain_id),
        nonce: 0,
        gas_price: 0,
        gas_limit: 0,
        to: ZONE_INBOX_ADDRESS.into(),
        value: U256::ZERO,
        input: calldata.into(),
    };
    let transaction = TempoTxEnvelope::Legacy(transaction.into_signed(TEMPO_SYSTEM_TX_SIGNATURE));
    let recovered = Recovered::new_unchecked(transaction.clone(), TEMPO_SYSTEM_TX_SENDER);
    execute_recovered_transaction(
        executor,
        recovered,
        Error::VirtualAddressKeyExecution { block_index },
        true,
    )?;
    Ok(transaction)
}

fn execute_finalize_withdrawal_batch(
    executor: &mut WitnessExecutor<'_>,
    count: U256,
    block_number: u64,
    encrypted_senders: Vec<Bytes>,
    block_index: usize,
    chain_id: u64,
) -> Result<TempoTxEnvelope, Error> {
    let calldata = IZoneOutbox::finalizeWithdrawalBatchCall {
        count,
        blockNumber: block_number,
        encryptedSenders: encrypted_senders,
    }
    .abi_encode();
    let transaction = TxLegacy {
        chain_id: Some(chain_id),
        nonce: 0,
        gas_price: 0,
        gas_limit: 0,
        to: ZONE_OUTBOX_ADDRESS.into(),
        value: U256::ZERO,
        input: calldata.into(),
    };
    let transaction = TempoTxEnvelope::Legacy(transaction.into_signed(TEMPO_SYSTEM_TX_SIGNATURE));
    let recovered = Recovered::new_unchecked(transaction.clone(), TEMPO_SYSTEM_TX_SENDER);

    execute_recovered_transaction(
        executor,
        recovered,
        Error::FinalizeWithdrawalBatchExecution { block_index },
        true,
    )?;
    Ok(transaction)
}

fn decode_user_transactions(
    block_index: usize,
    transactions: &[Bytes],
) -> Result<Vec<Recovered<TempoTxEnvelope>>, Error> {
    // Not using with_capacity because input is untrusted.
    let mut decoded = Vec::new();
    for (transaction_index, encoded_transaction) in transactions.iter().enumerate() {
        let transaction =
            TempoTxEnvelope::decode_2718_exact(encoded_transaction).map_err(|_| {
                Error::TransactionDecoding {
                    block_index,
                    transaction_index,
                }
            })?;
        if transaction.is_system_tx() {
            return Err(Error::SystemTransactionInUserList {
                block_index,
                transaction_index,
            });
        }
        decoded.push(transaction.try_into_recovered().map_err(|_| {
            Error::TransactionSignature {
                block_index,
                transaction_index,
            }
        })?);
    }
    Ok(decoded)
}

fn execute_user_transactions(
    executor: &mut WitnessExecutor<'_>,
    block_index: usize,
    transactions: Vec<Recovered<TempoTxEnvelope>>,
) -> Result<Vec<TempoTxEnvelope>, Error> {
    let mut executed = Vec::with_capacity(transactions.len());
    for (transaction_index, transaction) in transactions.into_iter().enumerate() {
        let envelope = transaction.clone_inner();
        execute_recovered_transaction(
            executor,
            transaction,
            Error::TransactionExecution {
                block_index,
                transaction_index,
            },
            false,
        )?;
        executed.push(envelope);
    }

    Ok(executed)
}

fn execute_recovered_transaction(
    executor: &mut WitnessExecutor<'_>,
    transaction: Recovered<TempoTxEnvelope>,
    execution_error: Error,
    require_success: bool,
) -> Result<(), Error> {
    let result = match executor.execute_transaction_without_commit(transaction) {
        Ok(result) => result,
        Err(error) => return Err(map_block_execution_error(error, execution_error)),
    };
    if require_success && !result.result().result.status {
        let tx_result = &result.result().result;
        return Err(match execution_error {
            Error::AdvanceTempoExecution { block_index } if tx_result.stop.is_revert() => {
                Error::AdvanceTempoRevert {
                    block_index,
                    reason: decode_advance_tempo_revert(&tx_result.output),
                    output: tx_result.output.clone(),
                }
            }
            error => error,
        });
    }
    executor
        .commit_transaction(result)
        .map_err(|error| map_block_execution_error(error, execution_error))?;
    Ok(())
}

fn decode_advance_tempo_revert(output: &Bytes) -> String {
    if output.is_empty() {
        return "empty revert data".to_owned();
    }
    if let Ok(error) = ContractError::<IZoneInbox::IZoneInboxErrors>::abi_decode(output.as_ref()) {
        return format!("{error:?}");
    }
    if let Ok(error) = ContractError::<TempoState::TempoStateErrors>::abi_decode(output.as_ref()) {
        return format!("{error:?}");
    }
    "unknown revert".to_owned()
}

fn map_block_execution_error(
    error: reth_evm::BlockExecutionError,
    execution_error: Error,
) -> Error {
    // Transaction execution reports fatal database failures as `HandlerError::Database`, while
    // block-level system calls report the `DatabaseError` itself.
    let database_error =
        error
            .as_internal()
            .and_then(|error| match error.downcast_evm::<HandlerError>() {
                Some(HandlerError::Database(error)) => Some(error),
                _ => error.downcast_other::<DatabaseError>(),
            });
    if let Some(error) =
        database_error.and_then(|error| error.downcast_ref::<crate::WitnessDatabaseError>())
    {
        return (*error).into();
    }

    execution_error
}

#[cfg(test)]
mod tests {
    use alloy_sol_types::SolError as _;

    use super::*;

    #[test]
    fn decodes_zone_inbox_advance_tempo_revert() {
        let output = Bytes::from(IZoneInbox::InvalidDepositQueueHash {}.abi_encode());

        assert!(decode_advance_tempo_revert(&output).contains("InvalidDepositQueueHash"));
    }

    #[test]
    fn decodes_tempo_state_advance_tempo_revert() {
        let output = Bytes::from(TempoState::InvalidParentHash {}.abi_encode());

        assert!(decode_advance_tempo_revert(&output).contains("InvalidParentHash"));
    }

    #[test]
    fn preserves_zone_witness_database_errors() {
        let witness_error = crate::WitnessDatabaseError::MissingCode {
            code_hash: B256::repeat_byte(0x11),
        };
        let database_error = DatabaseError::new(witness_error, true);
        let transaction_error = reth_evm::InternalBlockExecutionError::EVM {
            hash: B256::ZERO,
            error: evm2::AnyError::new(HandlerError::Database(database_error.clone())),
        };
        for error in [
            transaction_error.into(),
            reth_evm::BlockExecutionError::other(database_error),
        ] {
            assert!(matches!(
                map_block_execution_error(error, Error::BlockPreExecution { block_index: 0 }),
                Error::WitnessDatabase(error) if error == witness_error
            ));
        }
    }

    #[test]
    fn retains_unknown_advance_tempo_revert_data() {
        let output = Bytes::from_static(&[0xde, 0xad, 0xbe, 0xef]);
        let error = Error::AdvanceTempoRevert {
            block_index: 7,
            reason: decode_advance_tempo_revert(&output),
            output,
        };

        assert_eq!(
            error.to_string(),
            "advanceTempo reverted in zone block 7: unknown revert; data: 0xdeadbeef"
        );
    }

    #[test]
    fn advance_tempo_calldata_keeps_the_block_overload() {
        let calldata = |symmetric_openings| {
            super::advance_tempo_calldata(
                &Bytes::from_static(&[0xc0]),
                &[],
                &[],
                symmetric_openings,
                &[],
            )
        };

        assert!(calldata(None).starts_with(&IZoneInbox::advanceTempo_0Call::SELECTOR));

        let openings = [SymmetricOpening::default()];
        let decoded =
            IZoneInbox::advanceTempo_1Call::abi_decode(&calldata(Some(&openings))).unwrap();
        assert_eq!(decoded.symmetricOpenings, openings);

        // An empty list still replays the symmetric overload.
        assert!(calldata(Some(&[])).starts_with(&IZoneInbox::advanceTempo_1Call::SELECTOR));
    }
}
