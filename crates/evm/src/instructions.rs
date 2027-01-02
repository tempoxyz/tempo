//! Tempo opcode overrides.

use alloy_primitives::{Address, U256};
use evm2::{
    AnyError, EvmFeatures, ExecutionError, HostError,
    evm::SLoad,
    interpreter::{Gas, GasTracker, Host, InstrStop, InterpreterState, Result},
    precompiles::{PrecompileError, PrecompileHalt},
    version::{GasId, GasParams},
};
use evm2_macros::instruction;
use tempo_precompiles::{
    configurable_account::{CONFIGURABLE_ACCOUNT_CODE, shim},
    has_input_gas,
    storage::{
        SstoreTransitionFlags, StorageAction, StorageCtx, account_config_commitment,
        evm::EvmPrecompileStorageProvider,
    },
    storage_credits::{StorageCreditsBackend, sstore_storage_credits},
};

use crate::TempoEvmTypes;

/// Opcode returning the block timestamp in milliseconds before T1C.
#[instruction(EvmTypes = TempoEvmTypes, dynamic_gas)]
pub fn millis_timestamp(cx: _) -> Result<out> {
    if cx.state.host().config_spec_id().is_t1c() {
        return Err(InstrStop::OpcodeNotFound);
    }
    cx.gas.spend(2)?;
    let block = cx.state.host().block_env();
    *out = block.ext.timestamp_millis(block.timestamp);
}

struct StorageCreditsContext<'a, 'state, 'host> {
    gas: &'a mut Gas,
    state: &'a mut InterpreterState<'state, 'host, TempoEvmTypes>,
}

impl StorageCreditsBackend for StorageCreditsContext<'_, '_, '_> {
    type Error = HostError;

    fn gas_params(&self) -> &GasParams {
        self.state.gas_params()
    }

    fn gas_tracker(&mut self) -> &mut GasTracker {
        self.gas.tracker_mut()
    }

    fn sload(
        &mut self,
        address: Address,
        key: U256,
        skip_cold_load: bool,
    ) -> Result<SLoad, Self::Error> {
        // Credit writes read the balance first. Load its account metadata too so the
        // pending state carries it alongside slot changes into the block output.
        let host = self.state.host();
        host.load_account(&address, false, false)?;
        let value = host.sload(&address, &key, skip_cold_load)?;
        let actions = &host.ext().actions;
        if actions.is_enabled() {
            actions.record_always(StorageAction::CreditLoad(key, value.value));
        }
        Ok(value)
    }

    fn sstore(
        &mut self,
        address: Address,
        key: U256,
        value: U256,
        skip_cold_load: bool,
    ) -> Result<SstoreTransitionFlags, Self::Error> {
        let host = self.state.host();
        let result = host.sstore(&address, &key, &value, skip_cold_load)?;
        let actions = &host.ext().actions;
        if actions.is_enabled() {
            actions.record_always(StorageAction::CreditStore(key, result.present_value, value));
        }
        Ok(result.into())
    }

    fn tload(&mut self, address: Address, key: U256) -> U256 {
        self.state.host().tload(&address, &key)
    }

    fn tstore(&mut self, address: Address, key: U256, value: U256) -> Result<(), Self::Error> {
        self.state.host().tstore(&address, &key, &value);
        Ok(())
    }
}

/// SSTORE with Tempo's TIP-1060 storage-credit accounting.
#[instruction(EvmTypes = TempoEvmTypes, dynamic_gas)]
pub fn sstore(cx: _, [key, value]: [Word]) -> Result {
    if cx.state.is_static() {
        return Err(InstrStop::StateChangeDuringStaticCall);
    }

    let is_eip2200 = cx.state.feature(EvmFeatures::EIP2200);
    if is_eip2200 && cx.gas.remaining() <= cx.state.gas_params().get(GasId::CallStipend) {
        return Err(InstrStop::ReentrancySentryOOG);
    }

    cx.gas
        .spend(cx.state.gas_params().get(GasId::SstoreStatic))?;

    let skip_cold_load = cx.state.feature(EvmFeatures::EIP2929)
        && cx.gas.remaining() < cx.state.gas_params().get(GasId::ColdStorageAdditionalCost);
    let destination = cx.state.message().destination;
    let state_load = cx
        .state
        .host()
        .sstore(&destination, key, value, skip_cold_load)
        .map_err(|error| cx.state.fail(error))?;

    // Native actions omit the bytecode write, even when it triggers no credit accounting.
    cx.state.host().ext().actions.mark_unreplayable();
    if cx.state.host().config_spec_id().is_t7() {
        sstore_storage_credits(
            &mut StorageCreditsContext {
                gas: cx.gas,
                state: cx.state,
            },
            destination,
            None,
            &state_load,
        )
        .map_err(|error| cx.state.fail(error))?;
    }

    cx.gas.spend(
        cx.state
            .gas_params()
            .sstore_dynamic_gas(is_eip2200, &state_load),
    )?;

    if cx.state.feature(EvmFeatures::EIP8037) {
        cx.gas
            .spend_state(cx.state.gas_params().sstore_state_gas(&state_load))?;
        cx.gas
            .refill_reservoir(cx.state.gas_params().sstore_state_gas_refill(&state_load));
    }

    cx.gas
        .record_refund(cx.state.gas_params().sstore_refund(is_eip2200, &state_load));
    Ok(())
}

/// Executes the reserved one-byte account marker at T14. Other uses of 0xef stay invalid.
#[instruction(EvmTypes = TempoEvmTypes, dynamic_gas)]
pub fn configurable_account(cx: _) -> Result {
    let spec = cx.state.host().config_spec_id();
    if !spec.is_t14() || cx.state.message().code.original_bytes() != CONFIGURABLE_ACCOUNT_CODE {
        return Err(InstrStop::OpcodeNotFound);
    }
    let source = cx.state.message().code_address;
    let registered = cx
        .state
        .host()
        .read_account_info(&source)
        .map_err(|error| cx.state.fail(error))?
        .map_or(Ok(false), |info| {
            account_config_commitment(&info, spec).map(|commitment| !commitment.is_zero())
        })
        .map_err(|error| cx.state.fail(ExecutionError::Fatal(AnyError::new(error))))?;
    if !registered {
        return Err(InstrStop::OpcodeNotFound);
    }
    let account = cx.state.message().destination;
    if !has_input_gas(spec, cx.state.input().len(), cx.gas.tracker().remaining()) {
        return Err(InstrStop::PrecompileOOG);
    }
    let input = cx.state.input().to_vec();
    let mut storage =
        EvmPrecompileStorageProvider::new(cx.state.host(), cx.gas.tracker_mut(), spec, true);
    let (stop, output) = match StorageCtx::enter(&mut storage, || shim::call(account, &input)) {
        Ok(output) => (InstrStop::Return, output.into_bytes()),
        Err(PrecompileError::Revert(output)) => (InstrStop::Revert, output),
        Err(PrecompileError::Halt(PrecompileHalt::OutOfGas)) => {
            return Err(InstrStop::PrecompileOOG);
        }
        Err(PrecompileError::Halt(_)) => return Err(InstrStop::PrecompileError),
        Err(PrecompileError::Database(error)) => return Err(cx.state.fail(error)),
        Err(PrecompileError::Fatal(error)) => {
            return Err(cx.state.fail(ExecutionError::Fatal(error)));
        }
    };
    // Native dispatch returns data without charging EVM memory expansion.
    cx.state.memory().resize(0, output.len())?;
    cx.state.memory().set(0, &output);
    let output_len = u32::try_from(output.len()).map_err(|_| InstrStop::MemoryLimitOOG)?;
    cx.state.set_output(0..output_len);
    Err(stop)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{TempoBlockEnv, TempoEvmExt, TempoTxEnv, build_tempo_evm};
    use alloy_consensus::{SignableTransaction, TxLegacy, transaction::Recovered};
    use alloy_primitives::{Bytes, Signature, TxKind};
    use evm2::{
        ExecutionError,
        bytecode::Bytecode,
        evm::{AccountInfo, InMemoryDB, StateChangeSource, precompile::NoPrecompiles},
        interpreter::MessageExt,
    };
    use reth_execution_types::{BlockState, TransactionChanges};
    use tempo_chainspec::hardfork::TempoHardfork;
    use tempo_precompiles::{
        STORAGE_CREDITS_ADDRESS, storage::FeeHook, storage_credits::StorageCredits,
    };
    use tempo_primitives::TempoTxEnvelope;
    use test_case::test_case;

    #[test_case(0, 1, 1, 0)]
    #[test_case(1, 0, 0, 1)]
    #[test_case(1, 2, 1, 1)]
    fn bytecode_sstore_records_only_credit_accounting(
        initial_value: u8,
        new_value: u8,
        initial_credit: u64,
        expected_credit: u64,
    ) {
        let caller = Address::repeat_byte(0x11);
        let contract = Address::repeat_byte(0x22);
        let credit_slot = StorageCredits::slot(contract);
        let mut database = InMemoryDB::default();
        let credit_account =
            AccountInfo::default().with_code(Bytecode::new_raw(Bytes::from_static(&[0xef])));
        database.insert_account_info(&STORAGE_CREDITS_ADDRESS, credit_account.clone());
        database.insert_account_info(
            &contract,
            AccountInfo::default().with_code(Bytecode::new_raw(Bytes::from(vec![
                0x60, new_value, // PUSH1 new_value
                0x60, 0x00, // PUSH1 0
                0x55, // SSTORE
                0x00, // STOP
            ]))),
        );
        database.insert_account_storage(&contract, &U256::ZERO, &U256::from(initial_value));
        database.insert_account_storage(
            &STORAGE_CREDITS_ADDRESS,
            &credit_slot,
            &U256::from(initial_credit),
        );

        let mut evm = build_tempo_evm(
            TempoHardfork::T7,
            1,
            TempoBlockEnv::default(),
            database,
            NoPrecompiles::default(),
            TempoEvmExt::default(),
        );
        evm.ext_mut().actions.enable();
        let tx = TempoTxEnv::from(Recovered::new_unchecked(
            TempoTxEnvelope::Legacy(
                TxLegacy {
                    chain_id: Some(1),
                    nonce: 0,
                    gas_price: 0,
                    gas_limit: 1_000_000,
                    to: TxKind::Call(contract),
                    ..TxLegacy::default()
                }
                .into_signed(Signature::test_signature()),
            ),
            caller,
        ));

        let result = evm
            .transact(&Recovered::new_unchecked(tx, caller))
            .unwrap()
            .detach();
        assert!(result.result.status);
        let before = U256::from(initial_credit);
        let after = U256::from(expected_credit);
        let actions = &evm.ext().actions;
        let mut recorded = actions.take().unwrap();
        recorded.retain(|action| {
            action.address() == contract
                || action.address() == STORAGE_CREDITS_ADDRESS
                || matches!(action, StorageAction::Marker(_))
        });
        let load = StorageAction::CreditLoad(credit_slot, before);
        let expected: &[StorageAction] = match (initial_value, new_value) {
            (0, 1) => &[
                load,
                StorageAction::Marker(FeeHook::StorageCreditRefund),
                StorageAction::Sload(STORAGE_CREDITS_ADDRESS, credit_slot, before),
                StorageAction::Sstore(STORAGE_CREDITS_ADDRESS, credit_slot, before, after),
                StorageAction::Marker(FeeHook::End),
            ],
            (1, 0) => &[load, StorageAction::CreditStore(credit_slot, before, after)],
            _ => &[],
        };
        assert_eq!(recorded, expected);
        assert_eq!(actions.take_replay(), None);

        // Check the persisted block output: correct slot values alone do not guarantee that
        // the storage-owning precompile retains its account metadata across this conversion.
        let mut changes = TransactionChanges::default();
        result.pending_state.visit(&mut changes).unwrap();
        let mut block = BlockState::new();
        block.commit(&changes);
        let bundle = block.into_bundle();
        assert_eq!(
            bundle.storage(&contract, U256::ZERO),
            Some(U256::from(new_value)),
        );
        if initial_credit == expected_credit {
            assert!(bundle.account(&STORAGE_CREDITS_ADDRESS).is_none());
            return;
        }
        assert_eq!(
            bundle.storage(&STORAGE_CREDITS_ADDRESS, credit_slot),
            Some(after)
        );
        let account = bundle.account(&STORAGE_CREDITS_ADDRESS).unwrap();
        assert_eq!(account.info.as_ref().unwrap(), &credit_account);
        assert_eq!(account.original_info.as_ref().unwrap(), &credit_account);
    }

    #[test]
    fn sstore_reports_invalid_storage_credit_state() {
        let contract = Address::repeat_byte(0x22);
        let mut db = InMemoryDB::default();
        db.insert_account_info(&contract, AccountInfo::default());
        db.insert_account_info(&STORAGE_CREDITS_ADDRESS, AccountInfo::default());
        db.insert_account_storage(
            &STORAGE_CREDITS_ADDRESS,
            &StorageCredits::slot(contract),
            &U256::MAX,
        );
        let mut evm = build_tempo_evm(
            TempoHardfork::T7,
            1,
            TempoBlockEnv::default(),
            db,
            NoPrecompiles::default(),
            TempoEvmExt::default(),
        );
        let mut message = MessageExt {
            destination: contract,
            code_address: contract,
            gas_limit: 1_000_000,
            code: Bytecode::new_raw(Bytes::from_static(&[0x60, 0x01, 0x60, 0x00, 0x55, 0x00])),
            ..MessageExt::default()
        };
        let error = evm.execute_message(&mut message).unwrap_err();
        let ExecutionError::Fatal(error) = error else {
            panic!("expected fatal error")
        };
        assert_eq!(error.to_string(), "invalid storage credits state");
    }
}
