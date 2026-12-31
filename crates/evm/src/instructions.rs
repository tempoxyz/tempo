//! Tempo opcode overrides.

use alloy_primitives::{Address, U256};
use evm2::{
    AnyError, EvmFeatures, ExecutionError, HostError,
    constants::BLOCK_HASH_HISTORY,
    evm::SLoad,
    interpreter::{Gas, GasTracker, Host, InstrStop, InterpreterState, Result},
    precompiles::{PrecompileError, PrecompileHalt},
    version::{GasId, GasParams},
};
use evm2_macros::instruction;
use std::sync::OnceLock;
use tempo_chainspec::BENCHMARK_CHAIN_IDS;
use tempo_precompiles::{
    configurable_account::{CONFIGURABLE_ACCOUNT_CODE, shim},
    has_input_gas,
    storage::{
        SstoreTransitionFlags, StorageCtx, account_config_commitment,
        evm::EvmPrecompileStorageProvider,
    },
    storage_credits::{StorageCreditsBackend, sstore_storage_credits},
};
use tempo_primitives::TempoEvmKind;

use crate::TempoEvmTypes;

// TODO: remove after the pipelined builder benchmark.
static BENCH_LAGGED_BLOCKHASH: OnceLock<()> = OnceLock::new();

/// Enables lagged BLOCKHASH for this process on T16 and later benchmark L1 chains.
///
/// Call this at startup, before any block can execute. Every node on the benchmark
/// network must opt in, including nodes that only validate or replay blocks.
/// Repeated calls have no effect. Restart the process to restore standard behavior.
pub fn enable_bench_lagged_blockhash() {
    BENCH_LAGGED_BLOCKHASH.get_or_init(|| ());
}

/// Hides the immediate parent while benchmark workers execute ahead of its header.
/// The oldest visible block is still 256 blocks back.
#[instruction(EvmTypes = TempoEvmTypes)]
pub fn blockhash(cx: _, [number]: [Word]) -> Result<out> {
    let host = cx.state.host();
    let depth = host.block_env().number.checked_sub(*number);
    let hide_parent = depth == Some(U256::ONE)
        && host.config_spec_id().is_t16()
        && BENCHMARK_CHAIN_IDS.contains(&host.version().chain_id)
        && host.ext().kind == TempoEvmKind::L1
        && BENCH_LAGGED_BLOCKHASH.get().is_some();

    *out = if !hide_parent && depth.is_some_and(|d| !d.is_zero() && d <= BLOCK_HASH_HISTORY) {
        host.block_hash(number)
            .map_err(|error| cx.state.fail(error))?
            .into()
    } else {
        U256::ZERO
    };
}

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
        self.state.host().load_account(&address, false, false)?;
        self.state.host().sload(&address, &key, skip_cold_load)
    }

    fn sstore(
        &mut self,
        address: Address,
        key: U256,
        value: U256,
        skip_cold_load: bool,
    ) -> Result<SstoreTransitionFlags, Self::Error> {
        self.state
            .host()
            .sstore(&address, &key, &value, skip_cold_load)
            .map(Into::into)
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
    use crate::{
        TempoBlockEnv, TempoEvm, TempoEvmConfig, TempoEvmExt, TempoTxEnv, build_tempo_evm,
    };
    use alloy_consensus::{SignableTransaction, TxLegacy, transaction::Recovered};
    use alloy_primitives::{B256, Bytes, Signature, TxKind};
    use evm2::{
        ExecutionError,
        bytecode::Bytecode,
        evm::{AccountInfo, DbStats, InMemoryDB, StateChangeSource, precompile::NoPrecompiles},
        interpreter::{MessageExt, op},
    };
    use reth_evm::{BlockExecutorFactory, ConfigureEvm, precompile_cache::PrecompileCacheMap};
    use reth_execution_types::{BlockState, TransactionChanges};
    use tempo_chainspec::{
        constants::{mainnet::MAINNET_CHAIN_ID, moderato::MODERATO_CHAIN_ID},
        hardfork::TempoHardfork::{self, T15, T16},
        spec::DEV,
    };
    use tempo_precompiles::{STORAGE_CREDITS_ADDRESS, storage_credits::StorageCredits};
    use tempo_primitives::{
        TempoEvmKind::{L1, Zone},
        TempoHeader, TempoTxEnvelope,
    };
    use test_case::test_case;

    const HASH: B256 = B256::repeat_byte(0xab);

    fn read_blockhash(evm: &mut TempoEvm<'_>, number: U256) -> B256 {
        let mut code = vec![op::PUSH32];
        code.extend_from_slice(&number.to_be_bytes::<32>());
        code.extend([
            op::BLOCKHASH,
            op::PUSH0,
            op::MSTORE,
            op::PUSH1,
            32,
            op::PUSH0,
            op::RETURN,
        ]);
        let contract = Address::repeat_byte(0x22);
        let mut message = MessageExt {
            destination: contract,
            call_target: contract,
            code_address: contract,
            gas_limit: 1_000,
            code: Bytecode::new_raw(code.into()),
            ..Default::default()
        };
        let result = evm.execute_message(&mut message).unwrap();
        assert_eq!(result.stop, InstrStop::Return);
        // BLOCKHASH costs 20 gas whether or not it reads the database. The remaining
        // instructions and one word of memory expansion cost 16.
        assert_eq!(message.gas_limit - result.gas.remaining(), 36);
        B256::from_slice(&result.output)
    }

    #[test_case(0, U256::ZERO => B256::ZERO)]
    #[test_case(2, U256::ZERO => HASH)]
    #[test_case(257, U256::ZERO => B256::ZERO)]
    #[test_case(257, U256::ONE => HASH)]
    #[test_case(257, U256::from(255) => HASH)]
    #[test_case(257, U256::from(257) => B256::ZERO)]
    #[test_case(257, U256::from(258) => B256::ZERO)]
    #[test_case(257, U256::MAX => B256::ZERO)]
    fn blockhash_window(height: u64, number: U256) -> B256 {
        blockhash_at(T16, 1337, L1, height, number)
    }

    fn blockhash_at(
        spec: TempoHardfork,
        chain_id: u64,
        kind: TempoEvmKind,
        height: u64,
        number: U256,
    ) -> B256 {
        let mut db = DbStats::new(InMemoryDB::default());
        db.inner_mut().insert_block_hash(&number, &HASH);
        let mut evm = build_tempo_evm(
            spec,
            chain_id,
            TempoBlockEnv {
                number: U256::from(height),
                ..Default::default()
            },
            &mut db,
            NoPrecompiles::default(),
            TempoEvmExt {
                kind,
                ..Default::default()
            },
        );
        let hash = read_blockhash(&mut evm, number);
        drop(evm);
        assert_eq!(db.counts().get_block_hash, u64::from(hash != B256::ZERO));
        hash
    }

    #[test]
    fn blockhash_matches_across_worker_builder_and_validator() {
        // Only this test changes the process-wide setting or depends on the parent
        // hash of a benchmark chain. Check dev defaults before opting in.
        let parent = |spec, id, kind| blockhash_at(spec, id, kind, 1, U256::ZERO);
        assert_eq!(parent(T16, 1337, L1), HASH);
        enable_bench_lagged_blockhash();
        assert_eq!(parent(T16, 1337, L1), B256::ZERO);
        assert_eq!(parent(T16, 42429, L1), B256::ZERO);
        assert_eq!(parent(T15, 1337, L1), HASH);
        assert_eq!(parent(T16, 1337, Zone), HASH);
        assert_eq!(parent(T16, MAINNET_CHAIN_ID, L1), HASH);
        assert_eq!(parent(T16, MODERATO_CHAIN_ID, L1), HASH);
        assert_eq!(blockhash_at(T16, 1337, L1, 257, U256::ONE), HASH);
        assert_eq!(blockhash_at(T16, 1337, L1, 257, U256::ZERO), B256::ZERO);

        let config = TempoEvmConfig::new(DEV.clone());
        let mut header = TempoHeader::default();
        header.inner.number = 2;
        let env = config.evm_env(&header).unwrap();
        let mut db = InMemoryDB::default();
        db.insert_block_hash(&U256::ONE, &HASH);
        let grandparent = B256::repeat_byte(0xcd);
        db.insert_block_hash(&U256::ZERO, &grandparent);

        let mut worker = BlockExecutorFactory::evm_with_env(&config, db.clone(), env.clone());
        config.record_storage_actions(&mut worker);
        let mut builder = ConfigureEvm::evm_with_env(&config, db.clone(), env.clone());

        // Compare interpreted payload execution against a compiled import when JIT is enabled.
        #[cfg(feature = "jit")]
        let (config, backend) = {
            let backend = crate::jit::JitBackend::new(crate::jit::RuntimeConfig {
                blocking: true,
                ..crate::jit::runtime_config(env.spec)
            })
            .unwrap();
            let factory = crate::TempoEvmFactory::default()
                .with_jit(backend.clone(), crate::jit::JitMetrics::default());
            (config.with_evm_factory(factory).with_jit_support(), backend)
        };
        let mut validator =
            config.evm_with_precompile_cache(db, env, PrecompileCacheMap::default(), false);
        for evm in [&mut worker, &mut builder, &mut validator] {
            assert_eq!(read_blockhash(evm, U256::ONE), B256::ZERO);
            assert_eq!(read_blockhash(evm, U256::ZERO), grandparent);
        }
        #[cfg(feature = "jit")]
        {
            let stats = backend.stats();
            assert!(
                stats.lookup_hits >= 2,
                "both calls must run compiled: {stats:?}"
            );
            assert_eq!(stats.compilations_failed, 0);
        }
    }

    #[test]
    fn sstore_consumes_tip1060_storage_credit() {
        assert_sstore_storage_credit(0, 1, 1, 0);
    }

    #[test]
    fn sstore_mints_tip1060_storage_credit() {
        assert_sstore_storage_credit(1, 0, 0, 1);
    }

    fn assert_sstore_storage_credit(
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

        // Check the persisted block output: correct slot values alone do not guarantee that
        // the storage-owning precompile retains its account metadata across this conversion.
        let mut changes = TransactionChanges::default();
        result.pending_state.visit(&mut changes).unwrap();
        let mut block = BlockState::new();
        block.commit(&changes);
        let bundle = block.into_bundle();
        assert_eq!(
            bundle.storage(&STORAGE_CREDITS_ADDRESS, credit_slot),
            Some(U256::from(expected_credit)),
        );
        assert_eq!(
            bundle.storage(&contract, U256::ZERO),
            Some(U256::from(new_value)),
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
