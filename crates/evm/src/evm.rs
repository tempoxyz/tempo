use crate::{ProtocolFeeManager, TempoEvmEnv, TempoEvmExt, TempoEvmTypes, TempoFeeManager};
use evm2::evm::precompile::PrecompileProvider;
use reth_evm::precompile_cache::{
    CachedPrecompileProvider, PrecompileCacheMap, PrecompileCachePolicy,
};
use std::sync::Arc;
use tempo_chainspec::hardfork::TempoHardfork;
use tempo_precompiles::TempoPrecompiles;

/// Tempo's EVM is EVM2 with the Tempo type family.
pub type TempoEvm<'a> = evm2::Evm<'a, TempoEvmTypes>;

/// Total gas Tempo system calls are allowed to use.
pub const SYSTEM_CALL_GAS_LIMIT: u64 = 250_000_000;

/// Builds precompiles using the EVM environment and shared Tempo accounting state.
pub type PrecompilesBuilder =
    fn(&TempoEvmEnv, &TempoEvmExt) -> Box<dyn PrecompileProvider<TempoEvmTypes>>;

/// Configuration copied into each Tempo EVM instance.
#[derive(Clone, Debug)]
pub struct TempoEvmFactory {
    fee_manager: Arc<dyn ProtocolFeeManager>,
    /// Builds the precompiles in place of the built-in [`TempoPrecompiles`], if set.
    precompiles_builder: Option<PrecompilesBuilder>,
    #[cfg(feature = "jit")]
    jit: Option<(crate::jit::JitBackend, crate::jit::JitMetrics)>,
    #[cfg(feature = "jit")]
    jit_support: bool,
}

impl Default for TempoEvmFactory {
    fn default() -> Self {
        Self {
            fee_manager: Arc::new(TempoFeeManager::new()),
            precompiles_builder: None,
            #[cfg(feature = "jit")]
            jit: None,
            #[cfg(feature = "jit")]
            jit_support: false,
        }
    }
}

impl TempoEvmFactory {
    /// Creates a factory with precompiles built from its environment and shared accounting state.
    pub fn new_with_precompiles(builder: PrecompilesBuilder) -> Self {
        Self {
            precompiles_builder: Some(builder),
            ..Default::default()
        }
    }

    pub(crate) fn precompiles(
        &self,
        env: &TempoEvmEnv,
        ext: &TempoEvmExt,
    ) -> Box<dyn PrecompileProvider<TempoEvmTypes>> {
        match self.precompiles_builder {
            Some(builder) => builder(env, ext),
            None => Box::new(TempoPrecompiles::new(
                env.spec,
                ext.actions.clone(),
                ext.non_creditable_slots.clone(),
            )),
        }
    }

    /// Builds precompiles whose Ethereum precompile results are cached in `cache_map`.
    ///
    /// Tempo's own precompiles are never cached. Precompiles from a custom builder are not cached
    /// either, since it may install stateful precompiles at Ethereum precompile addresses.
    pub(crate) fn cached_precompiles(
        &self,
        env: &TempoEvmEnv,
        ext: &TempoEvmExt,
        cache_map: PrecompileCacheMap<TempoHardfork>,
        metrics_enabled: bool,
    ) -> Box<dyn PrecompileProvider<TempoEvmTypes>> {
        if self.precompiles_builder.is_some() {
            return self.precompiles(env, ext);
        }
        // The base table holds only Ethereum precompiles, whose results depend only on their
        // input and the hardfork.
        let base = CachedPrecompileProvider::new(
            TempoPrecompiles::base_precompiles(env.spec),
            cache_map,
            env.spec,
            PrecompileCachePolicy::All,
            metrics_enabled,
        );
        Box::new(TempoPrecompiles::with_base(
            base,
            env.spec,
            ext.actions.clone(),
            ext.non_creditable_slots.clone(),
        ))
    }

    /// Uses a custom protocol fee implementation for subsequently created EVMs.
    pub fn with_fee_manager(mut self, fee_manager: impl ProtocolFeeManager + 'static) -> Self {
        self.fee_manager = Arc::new(fee_manager);
        self
    }

    pub(crate) fn evm_ext(&self, mut ext: TempoEvmExt) -> TempoEvmExt {
        ext.fee_manager = self.fee_manager.clone();
        ext
    }
}

#[cfg(feature = "jit")]
impl TempoEvmFactory {
    /// Uses `backend` for compiled execution in EVMs created with JIT support enabled, recording
    /// pauses and resumes in `metrics`.
    ///
    /// The backend must be created from [`crate::jit::runtime_config`]. It runs only frames with
    /// that configuration's gas schedule and opcode table; others stay on the interpreter.
    pub fn with_jit(
        mut self,
        backend: crate::jit::JitBackend,
        metrics: crate::jit::JitMetrics,
    ) -> Self {
        self.jit = Some((backend, metrics));
        self
    }

    /// Returns the JIT backend, if configured.
    pub fn jit_backend(&self) -> Option<&crate::jit::JitBackend> {
        self.jit.as_ref().map(|(backend, _)| backend)
    }

    pub(crate) fn set_jit_support(&mut self, enabled: bool) {
        self.jit_support = enabled;
    }

    /// Installs compiled execution if JIT support is enabled for this factory.
    pub(crate) fn configure_jit(&self, evm: &mut TempoEvm<'_>) {
        if self.jit_support
            && let Some(backend) = self.jit_backend()
        {
            evm.set_interpreter_runner(evm2_jit::evm2_evm::JitInterpreterRunner::new(
                backend.clone(),
            ));
        }
    }
}

#[cfg(feature = "jit")]
impl reth_evm::JitBackend for TempoEvmFactory {
    fn set_enabled(&self, enabled: bool) -> Result<(), String> {
        let Some(backend) = self.jit_backend() else {
            return Err("JIT backend is not configured".to_string());
        };
        backend.set_enabled(enabled).map_err(|err| err.to_string())
    }

    fn pause(&self) {
        if let Some((backend, metrics)) = &self.jit {
            let was_paused = backend.is_paused();
            backend.pause();
            let is_paused = backend.is_paused();
            if !was_paused && is_paused {
                metrics.pauses_total.increment(1);
            }
            metrics.paused.set(f64::from(u8::from(is_paused)));
        }
    }

    fn resume(&self) {
        if let Some((backend, metrics)) = &self.jit {
            let was_paused = backend.is_paused();
            backend.resume();
            let is_paused = backend.is_paused();
            if was_paused && !is_paused {
                metrics.resumes_total.increment(1);
            }
            metrics.paused.set(f64::from(u8::from(is_paused)));
        }
    }

    fn clear(&self) {
        if let Some(backend) = self.jit_backend() {
            backend.clear_all();
        }
    }
}

impl reth_evm_ethereum::EvmFactory for TempoEvmFactory {
    type Types = TempoEvmTypes;
    type SpecId = tempo_chainspec::hardfork::TempoHardfork;

    fn spec_id(&self, spec: evm2::SpecId) -> Self::SpecId {
        spec.into()
    }

    fn tx_registry(
        &self,
        spec: Self::SpecId,
    ) -> evm2::registry::TxRegistry<Self::Types, evm2::TxResult<Self::Types>> {
        crate::tempo_tx_registry(spec.into())
    }

    fn configure_evm(&self, evm: &mut TempoEvm<'_>) {
        let spec = evm.config_spec_id();
        let mut ext = core::mem::take(evm.ext_mut());
        ext.fee_manager = self.fee_manager.clone();
        let env = TempoEvmEnv::new_with_version(spec, *evm.block(), *evm.version());
        let precompiles = self.precompiles(&env, &ext);
        *evm.ext_mut() = ext;
        evm.set_precompiles(precompiles);
        #[cfg(feature = "jit")]
        self.configure_jit(evm);
    }
}

#[cfg(test)]
mod portal_diff;
#[cfg(test)]
mod tests;

#[cfg(test)]
mod runtime_tests {
    use super::{
        portal_diff::initialize_zone_factory,
        tests::{TestEvmExt, configured_evm, create_evm, legacy_tx_env},
        *,
    };
    use crate::{TempoBlockEnv, TempoInvalidTransaction, TempoTxEnv};
    use alloy_consensus::{SignableTransaction, TxLegacy, transaction::Recovered};
    use alloy_primitives::{Address, B256, Bytes, TxKind, U256, keccak256};
    use alloy_signer::SignerSync;
    use alloy_signer_local::PrivateKeySigner;
    use alloy_sol_types::{SolCall, SolError, SolEvent, SolValue};
    use evm2::{
        bytecode::Bytecode,
        evm::{
            AccountInfo, DynDatabase, InMemoryDB, PendingState, StateChangeSink, StateChangeSource,
            StorageChange, SystemTx,
        },
        interpreter::{InstrStop, op as opcode},
        version::GasId,
    };
    use indexmap::IndexMap;
    use proptest::prelude::*;
    use reth_evm::BlockExecutorFactory;
    use std::collections::BTreeMap;
    use tempo_chainspec::hardfork::TempoHardfork;
    use tempo_contracts::{
        MULTICALL3_ADDRESS, Multicall3,
        precompiles::{
            IAccountKeychain, IZoneFactory, IZoneVerifier, ZONE_FACTORY_ADDRESS,
            ZONE_MESSENGER_ADDRESS, ZONE_PORTAL_IMPL_ADDRESS, ZONE_VERIFIER_ADDRESS,
        },
        zones::{
            BlockTransition, DepositQueueTransition,
            SwapAndDepositRouter as TestWithdrawalReceiver, T13_ZONE_VERIFIER_RUNTIME,
            T15_ZONE_PORTAL_RUNTIME, TokenEnablementTransition, ZONE_MESSENGER_RUNTIME,
            ZONE_PORTAL_RUNTIME, ZoneMessenger as IZoneMessenger, ZonePortal as IZonePortal,
            legacySubmitBatchCall,
        },
    };
    use tempo_precompiles::{
        ACCOUNT_KEYCHAIN_ADDRESS, NONCE_PRECOMPILE_ADDRESS, PATH_USD_ADDRESS,
        STORAGE_CREDITS_ADDRESS, TIP_FEE_MANAGER_ADDRESS, TIP403_REGISTRY_ADDRESS,
        account_keychain::AccountKeychain,
        error::TempoPrecompileError,
        storage::{ContractStorage, StorageAction, StorageCtx, StorageKey},
        storage_credits::StorageCredits,
        test_util::{
            KeychainSetup, TIP20Setup, set_empty_compound_transfer_policy,
            set_empty_receive_policies,
        },
        tip_fee_manager::{
            IFeeManager, TipFeeManager,
            amm::{Pool, PoolKey, compute_amount_out},
            slots as fee_manager_slots,
        },
        tip20::{
            BURN_AT_ROLE, ITIP20, TIP20Token,
            rewards::__packing_user_reward_info as user_reward_info_slots, slots as tip20_slots,
        },
        tip403_registry::slots as tip403_registry_slots,
        zone_factory::{ZONE_CREATION_GAS, ZoneFactory, portal_address},
    };
    use tempo_primitives::{
        AASigned, TempoAddressExt, TempoTransaction, TempoTxEnvelope,
        transaction::{Call, KeychainSignature, PrimitiveSignature, TempoSignature, envelope},
    };

    fn runtime_returning_selector(selector: [u8; 4]) -> Bytecode {
        const SELECTOR_SHIFT_BITS: u8 = 224;
        const ABI_WORD_BYTES: u8 = 32;

        let mut code = vec![opcode::PUSH4];
        code.extend_from_slice(&selector);
        code.extend_from_slice(&[
            opcode::PUSH1,
            SELECTOR_SHIFT_BITS,
            opcode::SHL,
            opcode::PUSH0,
            opcode::MSTORE,
            opcode::PUSH1,
            ABI_WORD_BYTES,
            opcode::PUSH0,
            opcode::RETURN,
        ]);
        Bytecode::new_raw(code.into())
    }

    fn system_tx_env(to: TxKind, input: Bytes) -> TempoTxEnv {
        let tx = TxLegacy {
            chain_id: Some(1),
            to,
            input,
            ..Default::default()
        };
        let tx = tx.into_signed(envelope::TEMPO_SYSTEM_TX_SIGNATURE);
        Recovered::new_unchecked(TempoTxEnvelope::Legacy(tx), Address::ZERO).into()
    }

    #[test]
    fn can_execute_system_tx() {
        let mut evm = create_evm();
        let result = evm
            .transact_detach(system_tx_env(TxKind::Call(Address::ZERO), Bytes::new()))
            .unwrap();

        assert!(result.result.status);
    }

    #[test]
    fn test_transact_raw() {
        let mut evm = create_evm();

        let tx = legacy_tx_env(
            Address::repeat_byte(0x01),
            0,
            TxKind::Call(Address::repeat_byte(0x02)),
            Bytes::new(),
            21_000,
        );

        let result = evm.transact_detach(tx);
        assert!(result.is_ok());

        let result = result.unwrap();
        assert!(result.result.status);
        assert_eq!(result.result.tx_gas_used(), 21_000);
    }

    #[test]
    fn test_transact_raw_system_tx() {
        let mut evm = create_evm();

        // System transaction
        let tx = system_tx_env(TxKind::Call(Address::repeat_byte(0x01)), Bytes::new());

        let result = evm.transact_detach(tx);
        assert!(result.is_ok());

        let result = result.unwrap();
        assert!(result.result.status);
        // System transactions should not consume gas
        assert_eq!(result.result.tx_gas_used(), 0);
    }

    #[test]
    fn test_transact_raw_system_tx_must_be_call() {
        let mut evm = create_evm();

        // System transaction with Create kind
        let tx = system_tx_env(TxKind::Create, Bytes::new());

        let result = evm.transact_detach(tx);
        assert!(result.is_err());

        let err = result.unwrap_err();
        assert!(matches!(
            err.external_ref::<TempoInvalidTransaction>(),
            Some(TempoInvalidTransaction::SystemTransactionMustBeCall)
        ));
    }

    #[test]
    fn test_transact_raw_system_tx_failed() {
        let contract_addr = Address::repeat_byte(0xaa);
        let mut evm = create_evm();
        // Deploy a contract that always reverts: PUSH1 0x00 PUSH1 0x00 REVERT (0x60006000fd)
        let revert_code = Bytes::from_static(&[0x60, 0x00, 0x60, 0x00, 0xfd]);
        evm.overlay_db_mut().insert_account_info(
            &contract_addr,
            AccountInfo::default().with_code(Bytecode::new_raw(revert_code)),
        );

        // System transaction that will fail with call to contract that reverts
        let tx = system_tx_env(TxKind::Call(contract_addr), Bytes::new());

        let result = evm.transact_detach(tx);
        assert!(result.is_err());

        let err = result.unwrap_err();
        assert!(matches!(
            err.external_ref::<TempoInvalidTransaction>(),
            Some(TempoInvalidTransaction::SystemTransactionFailed(_))
        ));
    }

    #[test]
    fn test_transact_system_call() {
        let mut evm = create_evm();

        let caller = Address::repeat_byte(0x01);
        let contract = Address::repeat_byte(0x02);
        let data = Bytes::from_static(&[0x01, 0x02, 0x03]);

        let result = evm.system_call(SystemTx::new(contract, data).with_caller(caller));
        assert!(result.is_ok());

        let result = result.unwrap().discard();
        assert!(result.status);
    }

    #[test]
    fn zone_factory_created_portal_executes_deployed_runtime() {
        let owner = Address::repeat_byte(0x11);
        let admin = Address::repeat_byte(0x22);
        let sequencer = Address::repeat_byte(0x33);
        // Returns 42 for every call. The portal proxy should delegate to this deployed runtime.
        let logic_runtime = Bytecode::new_raw(Bytes::from_static(&[
            0x60, 0x2a, 0x60, 0x00, 0x52, 0x60, 0x20, 0x60, 0x00, 0xf3,
        ]));
        let mut db = InMemoryDB::default();
        db.insert_account_info(
            &ZONE_PORTAL_IMPL_ADDRESS,
            AccountInfo::default().with_code(logic_runtime),
        );
        initialize_zone_factory(&mut db, owner);
        let mut evm = configured_evm(TempoHardfork::T10, 0, false, db);

        StorageCtx::enter_evm(&mut evm, || TIP20Setup::path_usd(admin).apply()).unwrap();

        let result = evm
            .system_call(
                SystemTx::new(
                    ZONE_FACTORY_ADDRESS,
                    IZoneFactory::createZoneCall {
                        params: IZoneFactory::CreateZoneParams {
                            initialToken: PATH_USD_ADDRESS,
                            accessMode: true,
                            gatewayMode: true,
                            allowedAccounts: vec![admin],
                            zoneGateways: vec![Address::repeat_byte(0x44)],
                            admin,
                            sequencers: vec![sequencer],
                            threshold: 1,
                            rpcUrl: "https://zone.example".to_string(),
                        },
                    }
                    .abi_encode()
                    .into(),
                )
                .with_caller(owner),
            )
            .unwrap()
            .commit();
        assert!(result.status, "createZone failed: {result:?}");
        assert!(result.tx_gas_used() >= ZONE_CREATION_GAS);
        assert!(result.execution_gas_spent() >= ZONE_CREATION_GAS);
        let created = IZoneFactory::createZoneCall::abi_decode_returns(&result.output).unwrap();

        let result = evm
            .system_call(SystemTx::new(created.portal, Bytes::new()).with_caller(Address::ZERO))
            .unwrap()
            .discard();
        assert!(result.status, "portal call failed: {result:?}");
        assert_eq!(U256::from_be_slice(&result.output), U256::from(42));
    }

    #[test]
    fn zone_portal_dispatches_natively_from_t16() {
        for (spec, native) in [(TempoHardfork::T15, false), (TempoHardfork::T16, true)] {
            // The proxy returns 42; the precompile returns the actual admin.
            let runtime =
                Bytes::from_static(&[0x60, 0x2a, 0x60, 0x00, 0x52, 0x60, 0x20, 0x60, 0x00, 0xf3]);
            let (mut evm, portal, admin) = portal_diff::evm_with_zone(spec, runtime, &[]);
            let result = evm
                .system_call(
                    SystemTx::new(portal, IZonePortal::adminCall {}.abi_encode().into())
                        .with_caller(Address::ZERO),
                )
                .unwrap()
                .discard();
            assert!(result.status, "admin() failed at {spec:?}: {result:?}");
            let expected = if native {
                U256::from_be_slice(admin.as_slice())
            } else {
                U256::from(42)
            };
            assert_eq!(U256::from_be_slice(&result.output), expected, "{spec:?}");
        }
    }

    #[test]
    fn native_zone_portal_reaches_precompiles_through_nested_calls() {
        let (mut evm, portal, admin) =
            portal_diff::evm_with_zone(TempoHardfork::T16, T15_ZONE_PORTAL_RUNTIME, &[]);
        // Even an empty queue queries the token pause state and TIP-403 sender policy.
        let drained = evm
            .system_call(
                SystemTx::new(
                    portal,
                    IZonePortal::processQueuedWithdrawalsCall {
                        token: PATH_USD_ADDRESS,
                        maxEntries: U256::ONE,
                    }
                    .abi_encode()
                    .into(),
                )
                .with_caller(admin),
            )
            .unwrap()
            .commit();
        assert!(drained.status, "drain failed: {drained:?}");
        assert_eq!(
            IZonePortal::processQueuedWithdrawalsCall::abi_decode_returns(&drained.output).unwrap(),
            U256::ZERO
        );
        let result = evm
            .system_call(
                SystemTx::new(
                    portal,
                    IZonePortal::claimRefundCall {
                        token: PATH_USD_ADDRESS,
                    }
                    .abi_encode()
                    .into(),
                )
                .with_caller(admin),
            )
            .unwrap()
            .commit();
        assert!(result.status, "claimRefund failed: {result:?}");
        assert_eq!(
            IZonePortal::claimRefundCall::abi_decode_returns(&result.output).unwrap(),
            0
        );

        // An account outside the allowlist is rejected with the portal's own error.
        let outsider = Address::repeat_byte(0x55);
        let result = evm
            .system_call(
                SystemTx::new(
                    portal,
                    IZonePortal::claimRefundCall {
                        token: PATH_USD_ADDRESS,
                    }
                    .abi_encode()
                    .into(),
                )
                .with_caller(outsider),
            )
            .unwrap()
            .discard();
        assert!(!result.status);
        assert_eq!(
            result.output.as_ref(),
            IZonePortal::AccountNotAllowed { account: outsider }
                .abi_encode()
                .as_slice()
        );
    }

    /// Runs one script of portal calls and records each call's status, output and logs.
    ///
    /// Before T16 the calls reach the T15 Solidity runtime through the ERC-1167 proxy; from T16
    /// they reach the native portal. Gas is not compared: the native portal prices differently.
    fn run_portal_script(
        spec: TempoHardfork,
    ) -> Vec<(&'static str, bool, Bytes, Vec<alloy_primitives::Log>)> {
        let owner = Address::repeat_byte(0x11);
        let admin = Address::repeat_byte(0x22);
        let sequencer = Address::repeat_byte(0x33);
        let gateway = Address::repeat_byte(0x44);
        let depositor = Address::repeat_byte(0x55);
        let outsider = Address::repeat_byte(0x66);
        let new_admin = Address::repeat_byte(0x77);

        let mut db = InMemoryDB::default();
        for account in tempo_contracts::zones::t15_zone_factory_state(owner) {
            let mut info = AccountInfo::default().with_code(Bytecode::new_raw(account.code));
            if account.address == ZONE_FACTORY_ADDRESS {
                info = AccountInfo::default()
                    .with_code(Bytecode::new_raw(Bytes::from_static(&[0xef])));
            }
            db.insert_account_info(&account.address, info);
            if let Some((slot, value)) = account.storage {
                db.insert_account_storage(&account.address, &slot, &value);
            }
        }
        db.insert_account_info(
            &tempo_contracts::precompiles::STORAGE_CREDITS_ADDRESS,
            AccountInfo::default().with_code(Bytecode::new_raw(Bytes::from_static(&[0xef]))),
        );
        let mut evm = configured_evm(spec, 0, false, db);
        let second_token =
            StorageCtx::enter_evm(&mut evm, || -> Result<_, TempoPrecompileError> {
                TIP20Setup::path_usd(admin)
                    .with_issuer(admin)
                    .with_mint(depositor, U256::from(1_000_000))
                    .apply()?;
                Ok(TIP20Setup::create("Second Token", "SECOND", admin)
                    .with_salt(B256::repeat_byte(0x5e))
                    .apply()?
                    .address())
            })
            .unwrap();

        let mut call = |to: Address, input: Vec<u8>, caller: Address| {
            let result = evm
                .system_call(SystemTx::new(to, input.into()).with_caller(caller))
                .unwrap()
                .commit();
            (result.status, result.output, result.logs)
        };

        let create = call(
            ZONE_FACTORY_ADDRESS,
            IZoneFactory::createZoneCall {
                params: IZoneFactory::CreateZoneParams {
                    initialToken: PATH_USD_ADDRESS,
                    accessMode: true,
                    gatewayMode: true,
                    allowedAccounts: vec![depositor],
                    zoneGateways: vec![gateway],
                    admin,
                    sequencers: vec![sequencer],
                    threshold: 1,
                    rpcUrl: "https://zone.example".to_string(),
                },
            }
            .abi_encode(),
            owner,
        );
        assert!(create.0, "createZone failed at {spec:?}");
        let portal = IZoneFactory::createZoneCall::abi_decode_returns(&create.1)
            .unwrap()
            .portal;

        // The sequencer's encryption key, with its proof of possession over this portal.
        let key = PrivateKeySigner::from_bytes(&B256::repeat_byte(0x42)).unwrap();
        let compressed = key.credential().verifying_key().to_encoded_point(true);
        let y_parity = compressed.as_bytes()[0];
        let x = B256::from_slice(&compressed.as_bytes()[1..]);
        let pop = key
            .sign_hash_sync(&keccak256(
                (portal, x, U256::from(y_parity)).abi_encode_params(),
            ))
            .unwrap();
        let deposit = |token: Address, amount: u128, refund: Address| {
            IZonePortal::depositCall {
                token,
                amount,
                keyIndex: U256::ZERO,
                encrypted: tempo_contracts::zones::DepositPayload {
                    // The secp256k1 generator's X coordinate, a valid point.
                    ephemeralPubkeyX: B256::from(alloy_primitives::uint!(
                        0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798_U256
                    )),
                    ephemeralPubkeyYParity: 0x02,
                    ciphertext: Bytes::from(vec![0xab; 64]),
                    nonce: Default::default(),
                    tag: Default::default(),
                },
                tempoRefundRecipient: refund,
            }
            .abi_encode()
        };
        let selector = |signature: &str| keccak256(signature)[..4].to_vec();

        let steps: Vec<(&'static str, Address, Vec<u8>, Address)> = vec![
            (
                "admin",
                portal,
                IZonePortal::adminCall {}.abi_encode(),
                outsider,
            ),
            (
                "zoneId",
                portal,
                IZonePortal::zoneIdCall {}.abi_encode(),
                outsider,
            ),
            (
                "isSequencer",
                portal,
                IZonePortal::isSequencerCall { account: sequencer }.abi_encode(),
                outsider,
            ),
            (
                "sequencerAt out of range",
                portal,
                IZonePortal::sequencerAtCall {
                    index: U256::from(1),
                }
                .abi_encode(),
                outsider,
            ),
            (
                "tokenConfig",
                portal,
                IZonePortal::tokenConfigCall {
                    token: PATH_USD_ADDRESS,
                }
                .abi_encode(),
                outsider,
            ),
            (
                "tokenEnablementHash",
                portal,
                IZonePortal::tokenEnablementHashCall {}.abi_encode(),
                outsider,
            ),
            (
                "MAX_SEQUENCERS",
                portal,
                selector("MAX_SEQUENCERS()"),
                outsider,
            ),
            (
                "PAUSE_DURATION",
                portal,
                selector("PAUSE_DURATION()"),
                outsider,
            ),
            (
                "ABDICATION_DELAY",
                portal,
                selector("ABDICATION_DELAY()"),
                outsider,
            ),
            (
                "sequencerEncryptionKey unset",
                portal,
                IZonePortal::sequencerEncryptionKeyCall {}.abi_encode(),
                outsider,
            ),
            (
                "unknown selector",
                portal,
                vec![0xde, 0xad, 0xbe, 0xef],
                outsider,
            ),
            (
                "setZoneGasRate not admin",
                portal,
                IZonePortal::setZoneGasRateCall { newZoneGasRate: 1 }.abi_encode(),
                outsider,
            ),
            (
                "setZoneGasRate",
                portal,
                IZonePortal::setZoneGasRateCall { newZoneGasRate: 2 }.abi_encode(),
                admin,
            ),
            (
                "setBouncebackGas",
                portal,
                IZonePortal::setBouncebackGasCall {
                    newBouncebackGas: 50_000,
                }
                .abi_encode(),
                admin,
            ),
            (
                "setMaxTempoGasRate",
                portal,
                IZonePortal::setMaxTempoGasRateCall {
                    newMaxTempoGasRate: 3,
                }
                .abi_encode(),
                admin,
            ),
            (
                "setPauseGuardian",
                portal,
                IZonePortal::setPauseGuardianCall {
                    account: outsider,
                    allowed: true,
                }
                .abi_encode(),
                admin,
            ),
            (
                "setGateway on account",
                portal,
                IZonePortal::setGatewayCall {
                    account: depositor,
                    allowed: true,
                }
                .abi_encode(),
                admin,
            ),
            (
                "setRpcUrl not sequencer",
                portal,
                IZonePortal::setRpcUrlCall {
                    rpcUrl: "https://x".into(),
                }
                .abi_encode(),
                admin,
            ),
            (
                "setRpcUrl",
                portal,
                IZonePortal::setRpcUrlCall {
                    rpcUrl: "https://new.example".into(),
                }
                .abi_encode(),
                sequencer,
            ),
            (
                "enableToken before cursor",
                portal,
                IZonePortal::enableTokenCall {
                    token: second_token,
                }
                .abi_encode(),
                admin,
            ),
            (
                "initialize not factory",
                portal,
                IZonePortal::initializeCall {
                    zoneId: 9,
                    initialToken: PATH_USD_ADDRESS,
                    accessMode: false,
                    gatewayMode: false,
                    allowedAccounts: vec![],
                    zoneGateways: vec![],
                    messenger: ZONE_MESSENGER_ADDRESS,
                    admin,
                    sequencers: vec![sequencer],
                    threshold: 1,
                    verifier: Address::ZERO,
                    rpcUrl: String::new(),
                }
                .abi_encode(),
                outsider,
            ),
            (
                "deliverWithdrawal not self",
                portal,
                IZonePortal::deliverWithdrawalCall {
                    token: PATH_USD_ADDRESS,
                    target: gateway,
                    amount: 1,
                    senderTag: B256::ZERO,
                    senderOrg: 0,
                    gasLimit: 1,
                    data: Bytes::new(),
                }
                .abi_encode(),
                sequencer,
            ),
            (
                "deposit without key",
                portal,
                deposit(PATH_USD_ADDRESS, 1_000_000, depositor),
                depositor,
            ),
            (
                "setSequencerEncryptionKey bad proof",
                portal,
                IZonePortal::setSequencerEncryptionKeyCall {
                    x,
                    yParity: y_parity,
                    popV: 27 + u8::from(pop.v()),
                    popR: pop.r().into(),
                    popS: (pop.s() ^ U256::from(1)).into(),
                }
                .abi_encode(),
                sequencer,
            ),
            (
                "setSequencerEncryptionKey",
                portal,
                IZonePortal::setSequencerEncryptionKeyCall {
                    x,
                    yParity: y_parity,
                    popV: 27 + u8::from(pop.v()),
                    popR: pop.r().into(),
                    popS: pop.s().into(),
                }
                .abi_encode(),
                sequencer,
            ),
            (
                "sequencerEncryptionKey",
                portal,
                IZonePortal::sequencerEncryptionKeyCall {}.abi_encode(),
                outsider,
            ),
            (
                "isEncryptionKeyValid",
                portal,
                IZonePortal::isEncryptionKeyValidCall {
                    keyIndex: U256::ZERO,
                }
                .abi_encode(),
                outsider,
            ),
            (
                "deposit zero refund recipient",
                portal,
                deposit(PATH_USD_ADDRESS, 1_000_000, Address::ZERO),
                depositor,
            ),
            (
                "deposit not allowed",
                portal,
                deposit(PATH_USD_ADDRESS, 1_000_000, outsider),
                outsider,
            ),
            (
                "deposit without allowance",
                portal,
                deposit(PATH_USD_ADDRESS, 500_000, depositor),
                depositor,
            ),
            (
                "approve portal",
                PATH_USD_ADDRESS,
                ITIP20::approveCall {
                    spender: portal,
                    amount: U256::from(1_000_000),
                }
                .abi_encode(),
                depositor,
            ),
            (
                "deposit too small",
                portal,
                deposit(PATH_USD_ADDRESS, 1, depositor),
                depositor,
            ),
            (
                "deposit",
                portal,
                deposit(PATH_USD_ADDRESS, 500_000, depositor),
                depositor,
            ),
            (
                "deposit second token",
                portal,
                deposit(second_token, 500_000, depositor),
                depositor,
            ),
            (
                "currentDepositQueueHash",
                portal,
                IZonePortal::currentDepositQueueHashCall {}.abi_encode(),
                outsider,
            ),
            (
                "depositCount",
                portal,
                IZonePortal::depositCountCall {}.abi_encode(),
                outsider,
            ),
            (
                "claimRefund not allowed",
                portal,
                IZonePortal::claimRefundCall {
                    token: PATH_USD_ADDRESS,
                }
                .abi_encode(),
                outsider,
            ),
            (
                "claimRefund nothing parked",
                portal,
                IZonePortal::claimRefundCall {
                    token: PATH_USD_ADDRESS,
                }
                .abi_encode(),
                depositor,
            ),
            (
                "processWithdrawals not sequencer",
                portal,
                IZonePortal::processWithdrawalsCall {
                    withdrawals: vec![],
                    remainingQueue: B256::ZERO,
                }
                .abi_encode(),
                admin,
            ),
            (
                "processWithdrawals empty",
                portal,
                IZonePortal::processWithdrawalsCall {
                    withdrawals: vec![],
                    remainingQueue: B256::ZERO,
                }
                .abi_encode(),
                sequencer,
            ),
            (
                "submitBatch wrong block hash",
                portal,
                tempo_contracts::zones::submitBatchCall {
                    tempoBlockNumber: 0,
                    recentTempoBlockNumber: 0,
                    blockTransition: BlockTransition {
                        prevBlockHash: B256::repeat_byte(1),
                        nextBlockHash: B256::ZERO,
                    },
                    depositQueueTransition: DepositQueueTransition {
                        prevProcessedHash: B256::ZERO,
                        nextProcessedHash: B256::ZERO,
                        prevDepositNumber: 0,
                        nextDepositNumber: 0,
                    },
                    tokenEnablementTransition: TokenEnablementTransition {
                        prevProcessedTokenCount: 0,
                        nextProcessedTokenCount: 0,
                    },
                    withdrawalQueueHash: B256::ZERO,
                    verifierConfig: Bytes::new(),
                    proof: Bytes::new(),
                    nextZoneHeight: U256::ZERO,
                    signatures: Vec::new(),
                }
                .abi_encode(),
                sequencer,
            ),
            (
                "pause not guardian",
                portal,
                IZonePortal::pauseCall {}.abi_encode(),
                depositor,
            ),
            (
                "pause",
                portal,
                IZonePortal::pauseCall {}.abi_encode(),
                outsider,
            ),
            (
                "deposit while paused",
                portal,
                deposit(PATH_USD_ADDRESS, 500_000, depositor),
                depositor,
            ),
            (
                "areDepositsActive while paused",
                portal,
                IZonePortal::areDepositsActiveCall {
                    token: PATH_USD_ADDRESS,
                }
                .abi_encode(),
                outsider,
            ),
            (
                "resume",
                portal,
                IZonePortal::resumeCall {}.abi_encode(),
                admin,
            ),
            (
                "abdicate",
                portal,
                IZonePortal::abdicateCall {
                    capability: IZonePortal::Capability::AccessPolicy,
                }
                .abi_encode(),
                admin,
            ),
            (
                "abdicationEffectiveAt",
                portal,
                IZonePortal::abdicationEffectiveAtCall {
                    capability: IZonePortal::Capability::AccessPolicy,
                }
                .abi_encode(),
                outsider,
            ),
            (
                "transferAdmin",
                portal,
                IZonePortal::transferAdminCall {
                    newAdmin: new_admin,
                }
                .abi_encode(),
                admin,
            ),
            (
                "acceptAdmin wrong account",
                portal,
                IZonePortal::acceptAdminCall {}.abi_encode(),
                outsider,
            ),
            (
                "acceptAdmin",
                portal,
                IZonePortal::acceptAdminCall {}.abi_encode(),
                new_admin,
            ),
            (
                "setLeader",
                portal,
                IZonePortal::setLeaderCall {
                    newLeader: sequencer,
                    expectedEpoch: 1,
                }
                .abi_encode(),
                new_admin,
            ),
            (
                "setSequencerSet unchanged",
                portal,
                IZonePortal::setSequencerSetCall {
                    newSequencers: vec![sequencer],
                    newThreshold: 1,
                }
                .abi_encode(),
                new_admin,
            ),
        ];

        steps
            .into_iter()
            .map(|(name, to, input, caller)| {
                let (status, output, logs) = call(to, input, caller);
                (name, status, output, logs)
            })
            .collect()
    }

    #[test]
    fn native_zone_portal_matches_solidity_runtime() {
        let solidity = run_portal_script(TempoHardfork::T15);
        let native = run_portal_script(TempoHardfork::T16);
        assert_eq!(solidity.len(), native.len());
        for (expected, actual) in solidity.iter().zip(&native) {
            assert_eq!(
                expected, actual,
                "step {:?} differs (left: Solidity at T15, right: native at T16)",
                expected.0
            );
        }
        // The script must exercise both outcomes, or it compares nothing useful.
        assert!(native.iter().any(|step| step.1));
        assert!(native.iter().any(|step| !step.1));
        assert!(
            native
                .iter()
                .any(|(name, status, ..)| *name == "deposit" && *status)
        );
    }

    proptest! {
        #[test]
        fn native_zone_portal_differential(
            limit in 1u128..500,
            amount in 1u128..1000,
            org in prop_oneof![Just(0u64),1u64..1000],
            memo in any::<[u8;32]>(),
            nonce in 0u64..3,
            actions in prop::collection::vec((0u8..13,0u16..1000,any::<bool>()),1..25)
        ) {
            portal_diff::compare_portals(limit, amount, org, memo, nonce, actions);
        }
    }

    #[test]
    fn native_zone_portal_virtual_deposit_gas_floor_and_rollback() {
        let (mut evm, portal, admin) =
            portal_diff::evm_with_zone(TempoHardfork::T16, T15_ZONE_PORTAL_RUNTIME, &[]);
        let deposit = IZonePortal::depositVirtualCall {
            originator: admin,
            grossAmount: 1_000_000,
            destination: tempo_contracts::zones::ZoneDepositAddress {
                zone_id: 1,
                version: 1,
                ciphertext: [1; 6].into(),
            }
            .encode(),
            hasMemo: false,
            memo: B256::ZERO,
        };
        let tx = |gas| {
            SystemTx::new(portal, deposit.abi_encode().into())
                .with_caller(PATH_USD_ADDRESS)
                .with_gas_limit(gas)
        };
        let short = evm.system_call(tx(800_000)).unwrap().commit();
        assert!(!short.status);
        assert_eq!(
            short.output,
            IZonePortal::DepositGasFloorNotMet {}.abi_encode()
        );
        let funded = evm.system_call(tx(2_000_000)).unwrap().commit();
        assert!(funded.status);
        assert!(funded.tx_gas_used() >= 900_000);
        let count = evm
            .system_call(SystemTx::new(
                portal,
                IZonePortal::depositCountCall {}.abi_encode().into(),
            ))
            .unwrap()
            .discard();
        assert_eq!(
            IZonePortal::depositCountCall::abi_decode_returns(&count.output).unwrap(),
            1
        );
    }

    #[test]
    fn tip20_transfer_to_zone_deposit_address_queues_virtual_deposit() {
        let owner = Address::repeat_byte(0x11);
        let admin = Address::repeat_byte(0x22);
        let sequencer = Address::repeat_byte(0x33);
        let alice = Address::repeat_byte(0xa1);
        let amount = U256::from(1_000_000u64);
        let mut db = InMemoryDB::default();
        db.insert_account_info(
            &ZONE_PORTAL_IMPL_ADDRESS,
            AccountInfo::default().with_code(Bytecode::new_raw(
                tempo_contracts::zones::T15_ZONE_PORTAL_RUNTIME,
            )),
        );
        initialize_zone_factory(&mut db, owner);
        // The portal's deposit checkpoints call the TIP-1060 precompile, which Solidity only calls
        // when it has code.
        db.insert_account_info(
            &tempo_contracts::precompiles::STORAGE_CREDITS_ADDRESS,
            AccountInfo::default().with_code(Bytecode::new_raw(Bytes::from_static(&[0xef]))),
        );
        let mut evm = configured_evm(TempoHardfork::T15, 0, false, db);
        StorageCtx::enter_evm(&mut evm, || {
            TIP20Setup::path_usd(admin)
                .with_issuer(admin)
                .with_mint(alice, amount * U256::from(2))
                .apply()
        })
        .unwrap();

        let result = evm
            .system_call(
                SystemTx::new(
                    ZONE_FACTORY_ADDRESS,
                    IZoneFactory::createZoneCall {
                        params: IZoneFactory::CreateZoneParams {
                            initialToken: PATH_USD_ADDRESS,
                            accessMode: false,
                            gatewayMode: false,
                            allowedAccounts: vec![],
                            zoneGateways: vec![],
                            admin,
                            sequencers: vec![sequencer],
                            threshold: 1,
                            rpcUrl: "https://zone.example".to_string(),
                        },
                    }
                    .abi_encode()
                    .into(),
                )
                .with_caller(owner),
            )
            .unwrap()
            .commit();
        assert!(result.status, "createZone failed: {result:?}");
        let created = IZoneFactory::createZoneCall::abi_decode_returns(&result.output).unwrap();
        let destination = tempo_contracts::zones::ZoneDepositAddress {
            zone_id: created.zoneId,
            version: 1,
            ciphertext: [1, 2, 3, 4, 5, 6].into(),
        }
        .encode();
        let transfer = ITIP20::transferCall {
            to: destination,
            amount,
        }
        .abi_encode();
        let balance = |evm: &mut TempoEvm<'static>, account| {
            StorageCtx::enter_evm(evm, || {
                TIP20Token::from_address(PATH_USD_ADDRESS)?
                    .balance_of(ITIP20::balanceOfCall { account })
            })
            .unwrap()
        };

        let result = evm
            .system_call(SystemTx::new(PATH_USD_ADDRESS, transfer.into()).with_caller(alice))
            .unwrap()
            .commit();
        assert!(result.status, "transfer failed: {result:?}");
        assert_eq!(balance(&mut evm, alice), amount);
        assert_eq!(balance(&mut evm, destination), U256::ZERO);
        let queued = result
            .logs
            .iter()
            .find_map(|log| IZonePortal::VirtualDepositMade::decode_log(log).ok())
            .expect("portal queued the deposit");
        assert_eq!(queued.originator, alice);
        assert_eq!(queued.destination, destination);
        assert_eq!(queued.depositNumber, 1);
        assert_eq!(
            balance(&mut evm, created.portal) + balance(&mut evm, admin),
            amount
        );

        // A deposit address for a zone that does not exist reverts with ZoneUnregistered.
        let unregistered = tempo_contracts::zones::ZoneDepositAddress {
            zone_id: created.zoneId + 1,
            version: 1,
            ciphertext: [1, 2, 3, 4, 5, 6].into(),
        }
        .encode();
        let result = evm
            .system_call(
                SystemTx::new(
                    PATH_USD_ADDRESS,
                    ITIP20::transferCall {
                        to: unregistered,
                        amount,
                    }
                    .abi_encode()
                    .into(),
                )
                .with_caller(alice),
            )
            .unwrap()
            .commit();
        assert!(!result.status);
        assert_eq!(
            result.output.as_ref(),
            ITIP20::ZoneUnregistered {
                zoneId: created.zoneId + 1
            }
            .abi_encode()
        );
        assert_eq!(balance(&mut evm, alice), amount);

        // A zero-amount transfer to a deposit address reverts: it needs no allowance, so it could
        // name any account as the originator.
        let result = evm
            .system_call(
                SystemTx::new(
                    PATH_USD_ADDRESS,
                    ITIP20::transferCall {
                        to: destination,
                        amount: U256::ZERO,
                    }
                    .abi_encode()
                    .into(),
                )
                .with_caller(alice),
            )
            .unwrap()
            .commit();
        assert!(!result.status);
        assert_eq!(
            result.output.as_ref(),
            ITIP20::InvalidAmount {}.abi_encode()
        );

        // Mints to deposit addresses revert.
        let result = evm
            .system_call(
                SystemTx::new(
                    PATH_USD_ADDRESS,
                    ITIP20::mintCall {
                        to: destination,
                        amount,
                    }
                    .abi_encode()
                    .into(),
                )
                .with_caller(admin),
            )
            .unwrap()
            .commit();
        assert!(!result.status);
    }

    #[test]
    fn test_zone_verifier_runtime_is_shadowed_at_t13() {
        let calldata = IZoneVerifier::verifyCall {
            zoneId: 1,
            tempoBlockNumber: 1,
            anchorBlockNumber: 1,
            anchorBlockHash: B256::ZERO,
            expectedWithdrawalBatchIndex: 0,
            nextZoneHeight: U256::ZERO,
            blockTransition: BlockTransition {
                prevBlockHash: B256::ZERO,
                nextBlockHash: B256::ZERO,
            },
            depositQueueTransition: DepositQueueTransition {
                prevProcessedHash: B256::ZERO,
                nextProcessedHash: B256::ZERO,
                prevDepositNumber: 0,
                nextDepositNumber: 0,
            },
            tokenEnablementTransition: TokenEnablementTransition {
                prevProcessedTokenCount: 0,
                nextProcessedTokenCount: 0,
            },
            withdrawalQueueHash: B256::ZERO,
            verifierConfig: Bytes::new(),
            proof: Bytes::new(),
        }
        .abi_encode();

        let execute = |spec| {
            let mut db = InMemoryDB::default();
            db.insert_account_info(
                &ZONE_VERIFIER_ADDRESS,
                AccountInfo::default().with_code(Bytecode::new_legacy(T13_ZONE_VERIFIER_RUNTIME)),
            );
            let mut evm = configured_evm(spec, 0, false, db);
            let result = evm
                .system_call(SystemTx::new(
                    ZONE_VERIFIER_ADDRESS,
                    calldata.clone().into(),
                ))
                .unwrap()
                .discard();
            assert!(result.status, "Zone verifier call failed: {result:?}");
            IZoneVerifier::verifyCall::abi_decode_returns(&result.output).unwrap()
        };

        assert!(execute(TempoHardfork::T10));
        assert!(execute(TempoHardfork::T11));
        assert!(execute(TempoHardfork::T12));
        assert!(!execute(TempoHardfork::T13));
    }

    #[test]
    fn zone_portal_runtime_commits_subsequent_token_enablements() {
        let owner = Address::repeat_byte(0x11);
        let admin = Address::repeat_byte(0x22);
        let sequencer = Address::repeat_byte(0x33);
        let portal_runtime = Bytecode::new_raw(ZONE_PORTAL_RUNTIME);
        let mut db = InMemoryDB::default();
        db.insert_account_info(
            &ZONE_PORTAL_IMPL_ADDRESS,
            AccountInfo::default().with_code(portal_runtime),
        );
        initialize_zone_factory(&mut db, owner);
        let mut evm = configured_evm(TempoHardfork::T10, 0, false, db);

        let second_token =
            StorageCtx::enter_evm(&mut evm, || -> Result<_, TempoPrecompileError> {
                TIP20Setup::path_usd(admin).apply()?;
                Ok(TIP20Setup::create("Second Token", "SECOND", admin)
                    .apply()?
                    .address())
            })
            .unwrap();

        let create = evm
            .system_call(
                SystemTx::new(
                    ZONE_FACTORY_ADDRESS,
                    IZoneFactory::createZoneCall {
                        params: IZoneFactory::CreateZoneParams {
                            initialToken: PATH_USD_ADDRESS,
                            accessMode: true,
                            gatewayMode: true,
                            allowedAccounts: vec![],
                            zoneGateways: vec![],
                            admin,
                            sequencers: vec![sequencer],
                            threshold: 1,
                            rpcUrl: "https://zone.example".to_string(),
                        },
                    }
                    .abi_encode()
                    .into(),
                )
                .with_caller(owner),
            )
            .unwrap()
            .commit();
        assert!(create.status, "createZone failed: {create:?}");
        let created = IZoneFactory::createZoneCall::abi_decode_returns(&create.output).unwrap();

        let sequencer_status = evm
            .system_call(
                SystemTx::new(
                    created.portal,
                    IZonePortal::isSequencerCall { account: sequencer }
                        .abi_encode()
                        .into(),
                )
                .with_caller(Address::ZERO),
            )
            .unwrap()
            .discard();
        assert!(
            sequencer_status.status,
            "isSequencer failed: {sequencer_status:?}"
        );
        assert!(
            IZonePortal::isSequencerCall::abi_decode_returns(&sequencer_status.output).unwrap()
        );

        let account = Address::repeat_byte(0x55);
        let set_account = evm
            .system_call(
                SystemTx::new(
                    created.portal,
                    IZonePortal::setAllowedAccountCall {
                        account,
                        allowed: true,
                    }
                    .abi_encode()
                    .into(),
                )
                .with_caller(admin),
            )
            .unwrap()
            .commit();
        assert!(
            set_account.status,
            "setAllowedAccount failed: {set_account:?}"
        );

        let account_role = evm
            .system_call(
                SystemTx::new(
                    created.portal,
                    IZonePortal::hasRoleCall {
                        account,
                        role: IZonePortal::Role::Account,
                    }
                    .abi_encode()
                    .into(),
                )
                .with_caller(Address::ZERO),
            )
            .unwrap()
            .discard();
        assert!(account_role.status, "hasRole failed: {account_role:?}");
        assert!(IZonePortal::hasRoleCall::abi_decode_returns(&account_role.output).unwrap());

        for call in [
            IZonePortal::pausedCall {}.abi_encode(),
            IZonePortal::pauseExpiryCall {}.abi_encode(),
            IZonePortal::abdicationEffectiveAtCall {
                capability: IZonePortal::Capability::PausePortal,
            }
            .abi_encode(),
        ] {
            let result = evm
                .system_call(SystemTx::new(created.portal, call.into()).with_caller(Address::ZERO))
                .unwrap()
                .discard();
            assert!(result.status, "pause ABI call failed: {result:?}");
            assert_eq!(U256::from_be_slice(&result.output), U256::ZERO);
        }

        let pause = evm
            .system_call(
                SystemTx::new(
                    created.portal,
                    IZonePortal::pauseCall {}.abi_encode().into(),
                )
                .with_caller(sequencer),
            )
            .unwrap()
            .commit();
        assert!(pause.status, "pause failed: {pause:?}");

        let submit = evm
            .system_call(
                SystemTx::new(
                    created.portal,
                    legacySubmitBatchCall {
                        tempoBlockNumber: 0,
                        recentTempoBlockNumber: 0,
                        blockTransition: BlockTransition {
                            prevBlockHash: B256::repeat_byte(1),
                            nextBlockHash: B256::ZERO,
                        },
                        depositQueueTransition: DepositQueueTransition {
                            prevProcessedHash: B256::ZERO,
                            nextProcessedHash: B256::ZERO,
                            prevDepositNumber: 0,
                            nextDepositNumber: 0,
                        },
                        withdrawalQueueHash: B256::ZERO,
                        verifierConfig: Bytes::new(),
                        proof: Bytes::new(),
                        nextZoneHeight: U256::ZERO,
                        signatures: Vec::new(),
                    }
                    .abi_encode()
                    .into(),
                )
                .with_caller(sequencer),
            )
            .unwrap()
            .discard();
        assert_eq!(submit.stop, InstrStop::Revert);
        assert_eq!(submit.output.as_ref(), IZonePortal::InvalidProof::SELECTOR);

        let resume = evm
            .system_call(
                SystemTx::new(
                    created.portal,
                    IZonePortal::resumeCall {}.abi_encode().into(),
                )
                .with_caller(admin),
            )
            .unwrap()
            .commit();
        assert!(resume.status, "resume failed: {resume:?}");

        let paused = evm
            .system_call(
                SystemTx::new(
                    created.portal,
                    IZonePortal::pausedCall {}.abi_encode().into(),
                )
                .with_caller(Address::ZERO),
            )
            .unwrap()
            .discard();
        assert!(paused.status, "paused failed after resume: {paused:?}");
        assert_eq!(U256::from_be_slice(&paused.output), U256::ZERO);

        let enable = evm
            .system_call(
                SystemTx::new(
                    created.portal,
                    IZonePortal::enableTokenCall {
                        token: second_token,
                    }
                    .abi_encode()
                    .into(),
                )
                .with_caller(admin),
            )
            .unwrap()
            .commit();
        assert!(enable.status, "enableToken failed: {enable:?}");

        let commitment = evm
            .system_call(
                SystemTx::new(
                    created.portal,
                    IZonePortal::tokenEnablementHashCall {}.abi_encode().into(),
                )
                .with_caller(Address::ZERO),
            )
            .unwrap()
            .discard();
        assert!(
            commitment.status,
            "tokenEnablementHash failed: {commitment:?}"
        );
        let actual =
            IZonePortal::tokenEnablementHashCall::abi_decode_returns(&commitment.output).unwrap();
        let initial = keccak256(
            (B256::ZERO, PATH_USD_ADDRESS, "pathUSD", "pathUSD", "USD").abi_encode_params(),
        );
        let expected =
            keccak256((initial, second_token, "Second Token", "SECOND", "USD").abi_encode_params());
        assert_eq!(actual, expected);
    }

    #[test]
    fn zone_messenger_runtime_authorizes_registered_callback_gateway() {
        let owner = Address::repeat_byte(0x11);
        let admin = Address::repeat_byte(0x22);
        let sequencer = Address::repeat_byte(0x33);
        let gateway = Address::repeat_byte(0x44);
        let mut db = InMemoryDB::default();
        for (address, runtime) in [
            (ZONE_PORTAL_IMPL_ADDRESS, ZONE_PORTAL_RUNTIME),
            (ZONE_MESSENGER_ADDRESS, ZONE_MESSENGER_RUNTIME),
        ] {
            db.insert_account_info(
                &address,
                AccountInfo::default().with_code(Bytecode::new_raw(runtime)),
            );
        }
        let callback_runtime =
            runtime_returning_selector(TestWithdrawalReceiver::onWithdrawalReceivedCall::SELECTOR);
        db.insert_account_info(&gateway, AccountInfo::default().with_code(callback_runtime));
        initialize_zone_factory(&mut db, owner);
        let mut evm = configured_evm(TempoHardfork::T10, 0, false, db);

        StorageCtx::enter_evm(&mut evm, || {
            TIP20Setup::path_usd(admin)
                .with_issuer(admin)
                .with_mint(ZONE_MESSENGER_ADDRESS, U256::from(100))
                .apply()
        })
        .unwrap();

        let create = evm
            .system_call(
                SystemTx::new(
                    ZONE_FACTORY_ADDRESS,
                    IZoneFactory::createZoneCall {
                        params: IZoneFactory::CreateZoneParams {
                            initialToken: PATH_USD_ADDRESS,
                            accessMode: false,
                            gatewayMode: true,
                            allowedAccounts: vec![],
                            zoneGateways: vec![gateway],
                            admin,
                            sequencers: vec![sequencer],
                            threshold: 1,
                            rpcUrl: "https://zone.example".to_string(),
                        },
                    }
                    .abi_encode()
                    .into(),
                )
                .with_caller(owner),
            )
            .unwrap()
            .commit();
        assert!(create.status, "createZone failed: {create:?}");
        let created = IZoneFactory::createZoneCall::abi_decode_returns(&create.output).unwrap();

        let relay = evm
            .system_call(
                SystemTx::new(
                    ZONE_MESSENGER_ADDRESS,
                    IZoneMessenger::relayMessageCall {
                        zoneId: created.zoneId,
                        token: PATH_USD_ADDRESS,
                        senderTag: B256::ZERO,
                        target: gateway,
                        amount: 1,
                        gasLimit: 100_000,
                        data: Bytes::new(),
                    }
                    .abi_encode()
                    .into(),
                )
                .with_caller(created.portal),
            )
            .unwrap()
            .discard();
        assert!(
            relay.status,
            "registered gateway callback failed: {relay:?}"
        );
    }

    #[test]
    fn zone_factory_creation_oog_below_minimum_reverts_state() {
        let owner = Address::repeat_byte(0x11);
        let admin = Address::repeat_byte(0x22);
        let sequencer = Address::repeat_byte(0x33);
        let mut db = InMemoryDB::default();
        initialize_zone_factory(&mut db, owner);
        let mut evm = configured_evm(TempoHardfork::T10, 0, false, db);

        StorageCtx::enter_evm(&mut evm, || TIP20Setup::path_usd(admin).apply()).unwrap();

        let input = IZoneFactory::createZoneCall {
            params: IZoneFactory::CreateZoneParams {
                initialToken: PATH_USD_ADDRESS,
                accessMode: true,
                gatewayMode: true,
                allowedAccounts: vec![admin],
                zoneGateways: vec![Address::repeat_byte(0x44)],
                admin,
                sequencers: vec![sequencer],
                threshold: 1,
                rpcUrl: "https://zone.example".to_string(),
            },
        }
        .abi_encode();

        let result = evm
            .transact_commit(legacy_tx_env(
                owner,
                0,
                TxKind::Call(ZONE_FACTORY_ADDRESS),
                input.into(),
                ZONE_CREATION_GAS - 1,
            ))
            .unwrap();
        assert!(result.stop.is_out_of_gas(), "expected OOG, got: {result:?}");
        assert_eq!(result.tx_gas_used(), ZONE_CREATION_GAS - 1);

        StorageCtx::enter_evm(&mut evm, || {
            let factory = ZoneFactory::new();
            assert_eq!(factory.next_zone_id()?, 1);
            assert!(!factory.is_zone_portal(portal_address(1))?);
            Ok::<_, TempoPrecompileError>(())
        })
        .unwrap();
    }

    #[derive(Default)]
    struct StorageState {
        reconstructed: BTreeMap<(Address, U256), U256>,
        first_loads: BTreeMap<(Address, U256), U256>,
    }

    impl StorageState {
        fn apply_sload_value(
            &mut self,
            key: (Address, U256),
            value: U256,
            action: &str,
            hardfork: TempoHardfork,
        ) -> U256 {
            match self.reconstructed.get(&key) {
                Some(current) => {
                    let (address, slot) = key;
                    assert_eq!(
                        *current, value,
                        "{action} SLOAD value must match reconstructed current value for {address:?}:{slot:?} on {hardfork:?}",
                    );
                    *current
                }
                None => {
                    self.first_loads.insert(key, value);
                    self.reconstructed.insert(key, value);
                    value
                }
            }
        }
    }

    fn assert_storage_actions_reconstruct_evm_state(
        actions: &[StorageAction],
        state: &PendingState,
        hardfork: TempoHardfork,
    ) {
        let mut storage_state = StorageState::default();

        for action in actions {
            match *action {
                StorageAction::Sload(address, slot, value) => {
                    let key = (address, slot);
                    storage_state.apply_sload_value(key, value, "SLOAD", hardfork);
                }
                StorageAction::FeeTokenBalanceCheck(
                    address,
                    slot,
                    balance,
                    required,
                    sufficient,
                ) => {
                    let current = storage_state.apply_sload_value(
                        (address, slot),
                        balance,
                        "FeeTokenBalanceCheck",
                        hardfork,
                    );
                    assert_eq!(current >= required, sufficient);
                }
                StorageAction::Sstore(address, slot, sload_value, value) => {
                    let key = (address, slot);
                    storage_state.apply_sload_value(key, sload_value, "SSTORE", hardfork);
                    storage_state.reconstructed.insert(key, value);
                }
                StorageAction::Sinc(address, slot, sload_value, delta) => {
                    let key = (address, slot);
                    let current =
                        storage_state.apply_sload_value(key, sload_value, "SINC", hardfork);
                    let value = current.checked_add(delta).unwrap_or_else(|| {
                        panic!("SINC overflow for {address:?}:{slot:?} on {hardfork:?}")
                    });
                    storage_state.reconstructed.insert(key, value);
                }
                StorageAction::Sdec(address, slot, sload_value, delta) => {
                    let key = (address, slot);
                    let current =
                        storage_state.apply_sload_value(key, sload_value, "SDEC", hardfork);
                    let value = current.checked_sub(delta).unwrap_or_else(|| {
                        panic!("SDEC underflow for {address:?}:{slot:?} on {hardfork:?}")
                    });
                    storage_state.reconstructed.insert(key, value);
                }
                StorageAction::FeeAmmSwap(slot, sload_value, amount_in) => {
                    let key = (action.address(), slot);
                    let current =
                        storage_state.apply_sload_value(key, sload_value, "FeeAmmSwap", hardfork);
                    let mut pool = Pool::decode_from_slot(current);
                    pool.apply_swap(
                        amount_in,
                        compute_amount_out(amount_in).expect("compute_amount_out should not fail"),
                    )
                    .unwrap_or_else(|err| {
                        panic!(
                            "FeeAmmSwap invalid for {:?}:{slot:?} on {hardfork:?}: {err}",
                            action.address()
                        )
                    });
                    storage_state
                        .reconstructed
                        .insert(key, pool.encode_to_slot().unwrap());
                }
                StorageAction::Marker(_) => {}
                StorageAction::FeeAmmLiquidityCheck(
                    slot,
                    sload_value,
                    amount_out,
                    has_enough_liquidity,
                ) => {
                    let key = (action.address(), slot);
                    let current = storage_state.apply_sload_value(
                        key,
                        sload_value,
                        "FeeAmmLiquidityCheck",
                        hardfork,
                    );
                    let pool = Pool::decode_from_slot(current);
                    assert_eq!(
                        pool.has_enough_reserve_validator_token(amount_out),
                        has_enough_liquidity,
                        "FeeAmmLiquidityCheck mismatch for {:?}:{slot:?} on {hardfork:?}",
                        action.address(),
                    );
                }
                StorageAction::ConfigCommitment(..) => {}
            }
        }

        #[derive(Default)]
        struct StorageChanges(Vec<StorageChange>);

        impl StateChangeSink for StorageChanges {
            type Error = core::convert::Infallible;

            fn storage(&mut self, change: StorageChange) -> Result<(), Self::Error> {
                self.0.push(change);
                Ok(())
            }

            fn storage_read(
                &mut self,
                address: Address,
                key: U256,
                value: U256,
            ) -> Result<(), Self::Error> {
                self.0.push(StorageChange {
                    address,
                    key,
                    original: value,
                    current: value,
                });
                Ok(())
            }
        }

        let mut state_changes = StorageChanges::default();
        state.visit(&mut state_changes).unwrap();
        for storage_slot in state_changes.0 {
            let address = storage_slot.address;
            let slot = storage_slot.key;
            let key = (address, slot);
            let original_value = storage_state.first_loads.get(&key).unwrap_or_else(|| {
                        panic!(
                            "EVM output storage cell {address:?}:{slot:?} was not loaded in StorageActions on {hardfork:?}",
                        )
                    });
            assert_eq!(
                *original_value, storage_slot.original,
                "reconstructed original value mismatch for {address:?}:{slot:?} on {hardfork:?}",
            );

            let reconstructed_value = storage_state.reconstructed.get(&key).unwrap_or_else(|| {
                        panic!(
                            "EVM output storage cell {address:?}:{slot:?} was not reconstructed from StorageActions on {hardfork:?}",
                        )
                    });
            assert_eq!(
                *reconstructed_value, storage_slot.current,
                "reconstructed present value mismatch for {address:?}:{slot:?} on {hardfork:?}",
            );
        }
    }

    struct StorageActionSnapshotLabels {
        addresses: BTreeMap<Address, &'static str>,
        slots: BTreeMap<(Address, U256), &'static str>,
        tip20_slots: BTreeMap<U256, &'static str>,
    }

    fn snapshot_storage_actions(
        actions: &[StorageAction],
        labels: &StorageActionSnapshotLabels,
    ) -> Vec<String> {
        actions
            .iter()
            .map(|action| match *action {
                StorageAction::Sload(address, slot, value) => {
                    format!(
                        "Sload({}, {}, {value})",
                        labels.address(address),
                        labels.slot(address, slot)
                    )
                }
                StorageAction::FeeTokenBalanceCheck(address, slot, balance, required, sufficient) => {
                    format!(
                        "FeeTokenBalanceCheck({}, {}, {balance}, {required}, {sufficient})",
                        labels.address(address),
                        labels.slot(address, slot)
                    )
                }
                StorageAction::Sstore(address, slot, sload_value, value) => {
                    format!(
                        "Sstore({}, {}, {sload_value}, {value})",
                        labels.address(address),
                        labels.slot(address, slot)
                    )
                }
                StorageAction::Sinc(address, slot, sload_value, delta) => {
                    format!(
                        "Sinc({}, {}, {sload_value}, {delta})",
                        labels.address(address),
                        labels.slot(address, slot)
                    )
                }
                StorageAction::Sdec(address, slot, sload_value, delta) => {
                    format!(
                        "Sdec({}, {}, {sload_value}, {delta})",
                        labels.address(address),
                        labels.slot(address, slot)
                    )
                }
                StorageAction::FeeAmmSwap(slot, sload_value, amount_in) => {
                    format!(
                        "FeeAmmSwap({}, {}, {sload_value}, {amount_in})",
                        labels.address(action.address()),
                        labels.slot(action.address(), slot),
                    )
                }
                StorageAction::Marker(marker) => format!("FeeHook::{marker:?}"),
                StorageAction::FeeAmmLiquidityCheck(
                    slot,
                    slot_value,
                    amount_out,
                    has_enough_liquidity,
                ) => {
                    format!(
                        "FeeAmmLiquidityCheck({}, {}, {slot_value}, {amount_out}, {has_enough_liquidity})",
                        labels.address(action.address()),
                        labels.slot(action.address(), slot),
                    )
                }
                StorageAction::ConfigCommitment(address, before, after) => {
                    format!("ConfigCommitment({}, {before}, {after})", labels.address(address))
                }
            })
            .collect()
    }

    impl StorageActionSnapshotLabels {
        fn address(&self, address: Address) -> String {
            self.addresses
                .get(&address)
                .copied()
                .map(str::to_string)
                .unwrap_or_else(|| format!("{address:?}"))
        }

        fn slot(&self, address: Address, slot: U256) -> String {
            if address.is_tip20() {
                self.tip20_slots.get(&slot)
            } else {
                self.slots.get(&(address, slot))
            }
            .copied()
            .map(str::to_string)
            .unwrap_or_else(|| slot.to_string())
        }
    }

    #[test]
    fn test_tip20_full_evm_storage_actions() {
        for (hardfork, with_policies) in TempoHardfork::VARIANTS
            .iter()
            .flat_map(|hardfork| [(hardfork, false), (hardfork, true)])
        {
            // Keep the existing cases since T5 and compare policy-heavy payments across T14.
            if !hardfork.is_t5() || (with_policies && !hardfork.is_t13()) {
                continue;
            }

            let sender = Address::repeat_byte(0x01);
            let recipient = Address::repeat_byte(0x02);
            let beneficiary = Address::repeat_byte(0x03);
            let starting_balance = U256::from(1_000_000);
            let transfer_amount = U256::from(100);
            let gas_limit = 1_000_000;
            let gas_price = 1_000_000_000u64;
            let amm_liquidity_reserve = 500_000u128;
            let amm_liquidity = U256::from(amm_liquidity_reserve);

            let mut evm = configured_evm(*hardfork, 0, false, InMemoryDB::default());
            evm.set_block(TempoBlockEnv {
                beneficiary,
                basefee: U256::from(gas_price),
                gas_limit: U256::from(30_000_000),
                ..Default::default()
            });

            let (fee_token, two_hop_fee_token) =
                StorageCtx::enter_evm_without_tip1060_accounting(&mut evm, || {
                    TIP20Setup::path_usd(sender)
                        .with_issuer(sender)
                        .with_mint(sender, starting_balance)
                        .apply()?;
                    let fee_token = TIP20Setup::create("FeeToken", "FEE", sender)
                        .with_salt(B256::ZERO)
                        .with_issuer(sender)
                        .with_mint(sender, starting_balance)
                        .with_mint(recipient, starting_balance)
                        .apply()?;
                    let two_hop_fee_token = TIP20Setup::create("TwoHopFeeToken", "2HOP", sender)
                        .with_salt(B256::repeat_byte(0x01))
                        .quote_token(fee_token.address())
                        .with_issuer(sender)
                        .with_mint(sender, starting_balance)
                        .apply()?;

                    let mut fee_manager = TipFeeManager::new();
                    fee_manager.set_user_token(
                        sender,
                        IFeeManager::setUserTokenCall {
                            token: fee_token.address(),
                        },
                    )?;
                    fee_manager.mint(
                        sender,
                        fee_token.address(),
                        PATH_USD_ADDRESS,
                        amm_liquidity,
                        sender,
                    )?;
                    let two_hop_first_pool_id =
                        PoolKey::new(two_hop_fee_token.address(), fee_token.address()).get_id();
                    let two_hop_first_pool_slot =
                        U256::from_be_bytes::<32>(two_hop_first_pool_id.into())
                            .mapping_slot(fee_manager_slots::POOLS);
                    StorageCtx.sstore(
                        TIP_FEE_MANAGER_ADDRESS,
                        two_hop_first_pool_slot,
                        Pool {
                            reserve_user_token: 0,
                            reserve_validator_token: amm_liquidity_reserve,
                        }
                        .encode_to_slot()?,
                    )?;

                    if with_policies {
                        // Separate compound policies keep fee checks from warming the
                        // payment token's policy. Empty blacklists still read every list.
                        for address in [PATH_USD_ADDRESS, fee_token.address()] {
                            set_empty_compound_transfer_policy(sender, address)?;
                        }
                        set_empty_receive_policies(sender, &[recipient])?;
                    }

                    Ok::<(Address, Address), tempo_precompiles::error::TempoPrecompileError>((
                        fee_token.address(),
                        two_hop_fee_token.address(),
                    ))
                })
                .expect("TIP20 setup should succeed");
            evm.state_mut().commit_transaction();
            evm.state_mut().clear_transaction_state();
            evm.ext_mut().actions.enable();
            reth_evm_ethereum::EvmFactory::configure_evm(&TempoEvmFactory::default(), &mut evm);
            let actions = evm.ext().actions.clone();
            assert_eq!(actions.take(), Some(vec![]));

            let sender_balance_slot = sender.mapping_slot(tip20_slots::BALANCES);
            let fee_manager_balance_slot =
                TIP_FEE_MANAGER_ADDRESS.mapping_slot(tip20_slots::BALANCES);
            let recipient_balance_slot = recipient.mapping_slot(tip20_slots::BALANCES);
            let sender_reward_info_slot = sender.mapping_slot(tip20_slots::USER_REWARD_INFO);
            let recipient_reward_info_slot = recipient.mapping_slot(tip20_slots::USER_REWARD_INFO);
            let validator_token_slot =
                beneficiary.mapping_slot(fee_manager_slots::VALIDATOR_TOKENS);
            let user_token_slot = sender.mapping_slot(fee_manager_slots::USER_TOKENS);
            let collected_fees_slot = PATH_USD_ADDRESS
                .mapping_slot(beneficiary.mapping_slot(fee_manager_slots::COLLECTED_FEES));
            let pool_id = PoolKey::new(fee_token, PATH_USD_ADDRESS).get_id();
            let pool_slot =
                U256::from_be_bytes::<32>(pool_id.into()).mapping_slot(fee_manager_slots::POOLS);
            let pending_pool_reservation_slot = U256::from_be_bytes::<32>(pool_id.into())
                .mapping_slot(fee_manager_slots::PENDING_FEE_SWAP_RESERVATION);
            let two_hop_direct_pool_id = PoolKey::new(two_hop_fee_token, PATH_USD_ADDRESS).get_id();
            let two_hop_direct_pool_slot = U256::from_be_bytes::<32>(two_hop_direct_pool_id.into())
                .mapping_slot(fee_manager_slots::POOLS);
            let two_hop_first_pool_id = PoolKey::new(two_hop_fee_token, fee_token).get_id();
            let two_hop_first_pool_slot = U256::from_be_bytes::<32>(two_hop_first_pool_id.into())
                .mapping_slot(fee_manager_slots::POOLS);
            let two_hop_first_pending_pool_reservation_slot =
                U256::from_be_bytes::<32>(two_hop_first_pool_id.into())
                    .mapping_slot(fee_manager_slots::PENDING_FEE_SWAP_RESERVATION);
            let receive_policy_config_slot =
                recipient.mapping_slot(tip403_registry_slots::RECEIVE_POLICIES);
            let nonce_key = U256::from(42);
            let sender_nonce_key_slot = nonce_key
                .mapping_slot(sender.mapping_slot(tempo_precompiles::nonce::slots::NONCES));

            #[rustfmt::skip]
            let labels = StorageActionSnapshotLabels {
                addresses: BTreeMap::from([
                    (PATH_USD_ADDRESS, "PATH_USD"),
                    (fee_token, "FEE_TOKEN"),
                    (two_hop_fee_token, "TWO_HOP_FEE_TOKEN"),
                    (TIP_FEE_MANAGER_ADDRESS, "TIP_FEE_MANAGER"),
                    (TIP403_REGISTRY_ADDRESS, "TIP403_REGISTRY"),
                    (STORAGE_CREDITS_ADDRESS, "STORAGE_CREDITS"),
                    (NONCE_PRECOMPILE_ADDRESS, "NONCE_MANAGER"),
                ]),
                slots: BTreeMap::from([
                    ((TIP_FEE_MANAGER_ADDRESS, validator_token_slot), "validatorTokens[beneficiary]"),
                    ((TIP_FEE_MANAGER_ADDRESS, user_token_slot), "userTokens[sender]"),
                    ((TIP_FEE_MANAGER_ADDRESS, collected_fees_slot), "collectedFees[beneficiary][PATH_USD]"),
                    ((TIP_FEE_MANAGER_ADDRESS, pool_slot), "pools[FEE_TOKEN][PATH_USD]"),
                    ((TIP_FEE_MANAGER_ADDRESS, pending_pool_reservation_slot), "pendingFeeSwapReservation[FEE_TOKEN][PATH_USD]"),
                    ((TIP_FEE_MANAGER_ADDRESS, two_hop_direct_pool_slot), "pools[TWO_HOP_FEE_TOKEN][PATH_USD]"),
                    ((TIP_FEE_MANAGER_ADDRESS, two_hop_first_pool_slot), "pools[TWO_HOP_FEE_TOKEN][FEE_TOKEN]"),
                    ((TIP_FEE_MANAGER_ADDRESS, two_hop_first_pending_pool_reservation_slot), "pendingFeeSwapReservation[TWO_HOP_FEE_TOKEN][FEE_TOKEN]"),
                    ((TIP403_REGISTRY_ADDRESS, receive_policy_config_slot), "receivePolicies[recipient]"),
                    ((STORAGE_CREDITS_ADDRESS, StorageCredits::slot(PATH_USD_ADDRESS)), "storageCredits[PATH_USD]"),
                    ((STORAGE_CREDITS_ADDRESS, StorageCredits::slot(fee_token)), "storageCredits[FEE_TOKEN]"),
                    ((STORAGE_CREDITS_ADDRESS, StorageCredits::slot(two_hop_fee_token)), "storageCredits[TWO_HOP_FEE_TOKEN]"),
                    ((NONCE_PRECOMPILE_ADDRESS, sender_nonce_key_slot), "nonces[sender][42]"),
                ]),
                tip20_slots: BTreeMap::from([
                    (tip20_slots::CURRENCY, "currency"),
                    (tip20_slots::QUOTE_TOKEN, "quoteToken"),
                    (tip20_slots::TRANSFER_POLICY_ID, "transferPolicyId"),
                    (tip20_slots::PAUSED, "paused"),
                    (tip20_slots::GLOBAL_REWARD_PER_TOKEN, "globalRewardPerToken"),
                    (sender_balance_slot, "balances[sender]"),
                    (fee_manager_balance_slot, "balances[FeeManager]"),
                    (recipient_balance_slot, "balances[recipient]"),
                    (sender_reward_info_slot + user_reward_info_slots::REWARD_RECIPIENT, "userRewardInfo[sender].rewardRecipient"),
                    (sender_reward_info_slot + user_reward_info_slots::REWARD_PER_TOKEN, "userRewardInfo[sender].rewardPerToken"),
                    (sender_reward_info_slot + user_reward_info_slots::REWARD_BALANCE, "userRewardInfo[sender].rewardBalance"),
                    (recipient_reward_info_slot + user_reward_info_slots::REWARD_RECIPIENT, "userRewardInfo[recipient].rewardRecipient"),
                    (recipient_reward_info_slot + user_reward_info_slots::REWARD_PER_TOKEN, "userRewardInfo[recipient].rewardPerToken"),
                    (recipient_reward_info_slot + user_reward_info_slots::REWARD_BALANCE, "userRewardInfo[recipient].rewardBalance"),
                ]),
            };

            let run_transfer = |evm: &mut TempoEvm<'_>,
                                caller: Address,
                                to: Address,
                                amount: U256,
                                nonce: u64,
                                nonce_key: U256,
                                fee_token: Address|
             -> eyre::Result<Vec<String>> {
                let calldata: Bytes = ITIP20::transferCall { to, amount }.abi_encode().into();
                let tx: TempoTxEnv = Recovered::new_unchecked(
                    TempoTxEnvelope::AA(AASigned::new_unhashed(
                        TempoTransaction {
                            chain_id: 1,
                            fee_token: Some(fee_token),
                            max_priority_fee_per_gas: u128::from(gas_price),
                            max_fee_per_gas: u128::from(gas_price),
                            gas_limit,
                            calls: vec![Call::new(PATH_USD_ADDRESS, calldata)],
                            nonce_key,
                            nonce,
                            ..Default::default()
                        },
                        TempoSignature::Primitive(PrimitiveSignature::Secp256k1(
                            alloy_primitives::Signature::test_signature(),
                        )),
                    )),
                    caller,
                )
                .into();
                let result = evm
                    .transact(&Recovered::new_unchecked(tx, caller))?
                    .detach();
                assert!(result.result.status, "hardfork: {hardfork:?}");
                if with_policies {
                    insta::with_settings!({
                        snapshot_path => "snapshots",
                        prepend_module_to_snapshot => false,
                    }, {
                        insta::assert_snapshot!(
                            format!(
                                "tempo_evm__evm__tests__policy_payment_gas_{}",
                                hardfork.name()
                            ),
                            result.result.tx_gas_used()
                        );
                    });
                }
                let actions = actions
                    .take()
                    .expect("storage action recording should be enabled");
                assert_storage_actions_reconstruct_evm_state(
                    &actions,
                    &result.pending_state,
                    *hardfork,
                );
                evm.commit_source(&result.pending_state);
                Ok(snapshot_storage_actions(&actions, &labels))
            };

            if with_policies {
                let snapshot = IndexMap::from([(
                    "policy_payment",
                    run_transfer(
                        &mut evm,
                        sender,
                        recipient,
                        transfer_amount,
                        0,
                        U256::ZERO,
                        fee_token,
                    )
                    .unwrap(),
                )]);
                insta::with_settings!({
                    snapshot_path => "snapshots",
                    prepend_module_to_snapshot => false,
                }, {
                    insta::assert_yaml_snapshot!(
                        format!("tempo_evm__evm__tests__policy_payment_{}", hardfork.name()),
                        snapshot
                    );
                });
                continue;
            }
            let snapshot = IndexMap::from([
                // TIP-20 transfer with sequential protocol nonce and a fee token that requires going through feeAMM to pay fees.
                (
                    "direct_first_transfer",
                    run_transfer(
                        &mut evm,
                        sender,
                        recipient,
                        transfer_amount,
                        0,
                        U256::ZERO,
                        fee_token,
                    )
                    .unwrap(),
                ),
                // Same as first transfer. Now we expect a lot of storage actions to change from SLOAD+SSTORE into SINC/SDEC, because recipient
                // and fee balances are no longer zero.
                (
                    "direct_second_transfer",
                    run_transfer(
                        &mut evm,
                        sender,
                        recipient,
                        transfer_amount,
                        1,
                        U256::ZERO,
                        fee_token,
                    )
                    .unwrap(),
                ),
                // Same as second transfer, but different fee token that requires a two-hop path.
                (
                    "twohop_first_transfer",
                    run_transfer(
                        &mut evm,
                        sender,
                        recipient,
                        transfer_amount,
                        2,
                        U256::ZERO,
                        two_hop_fee_token,
                    )
                    .unwrap(),
                ),
                // Same as third transfer.
                (
                    "twohop_second_transfer",
                    run_transfer(
                        &mut evm,
                        sender,
                        recipient,
                        transfer_amount,
                        3,
                        U256::ZERO,
                        two_hop_fee_token,
                    )
                    .unwrap(),
                ),
                // TIP-20 transfer with a 2D nonce.
                (
                    "2d_nonce_first_transfer",
                    run_transfer(
                        &mut evm,
                        sender,
                        recipient,
                        transfer_amount,
                        0,
                        nonce_key,
                        fee_token,
                    )
                    .unwrap(),
                ),
                (
                    "2d_nonce_second_transfer",
                    run_transfer(
                        &mut evm,
                        sender,
                        recipient,
                        transfer_amount,
                        1,
                        nonce_key,
                        fee_token,
                    )
                    .unwrap(),
                ),
                // Clear sender balance, minting a storage credit for PATH_USD.
                ("clear_balance_transfer", {
                    let sender_balance = evm
                        .overlay_db_mut()
                        .get_storage(&PATH_USD_ADDRESS, &sender_balance_slot)
                        .expect("sender balance slot should be available");
                    run_transfer(
                        &mut evm,
                        sender,
                        recipient,
                        sender_balance,
                        4,
                        U256::ZERO,
                        fee_token,
                    )
                    .unwrap()
                }),
                // Recreate sender balance, consuming the PATH_USD storage credit through an SSTORE.
                (
                    "recreate_balance_transfer",
                    run_transfer(
                        &mut evm,
                        recipient,
                        sender,
                        transfer_amount,
                        0,
                        U256::ZERO,
                        fee_token,
                    )
                    .unwrap(),
                ),
            ]);
            insta::with_settings!({
                snapshot_path => "snapshots",
                prepend_module_to_snapshot => false,
            }, {
                insta::assert_yaml_snapshot!(
                    format!(
                        "tempo_evm__evm__tests__tip20_full_evm_storage_actions_{}",
                        hardfork.name()
                    ),
                    snapshot
                );
            });
        }
    }

    // ==================== TIP-1000 EVM Configuration Tests ====================

    /// Test that TempoEvm applies custom gas params through the production EVM factory.
    /// This verifies the [TIP-1000] gas parameter override mechanism.
    ///
    /// [TIP-1000]: <https://docs.tempo.xyz/protocol/tips/tip-1000>
    #[test]
    fn test_tempo_evm_applies_gas_params() {
        // Create EVM with T1 hardfork to get TIP-1000 gas params
        let evm = configured_evm(TempoHardfork::T1, 0, false, InMemoryDB::default());

        // Verify gas params were applied (check a known T1 override)
        // T1 has tx_eip7702_per_empty_account_cost = 12,500
        let gas_params = &evm.version().gas_params;
        assert_eq!(
            gas_params.get(evm2::version::GasId::TxEip7702PerEmptyAccountCost),
            12_500,
            "T1 should have EIP-7702 per empty account cost of 12,500"
        );
    }

    /// The factory must preserve the resolved environment's nondefault gas cap.
    #[test]
    fn test_tempo_evm_respects_gas_cap() {
        let spec = TempoHardfork::T1A;
        let mut version = *crate::tempo_execution_config(spec, 1).version();
        let cap = spec.tx_gas_limit_cap().unwrap();
        assert_ne!(version.tx_gas_limit_cap, cap);
        version.tx_gas_limit_cap = cap;
        let evm = crate::TempoEvmConfig::moderato().evm_with_env(
            InMemoryDB::default(),
            crate::TempoEvmEnv {
                spec,
                version,
                block: TempoBlockEnv::default(),
            },
        );
        assert_eq!(evm.version().tx_gas_limit_cap, cap);
    }

    /// Test that gas params differ between T0 and T1 hardforks.
    #[test]
    fn test_tempo_evm_gas_params_differ_t0_vs_t1() {
        // Create T0 and T1 EVMs
        let t0 = configured_evm(TempoHardfork::T0, 0, false, InMemoryDB::default());
        let t1 = configured_evm(TempoHardfork::T1, 0, false, InMemoryDB::default());

        // T0 should have default EIP-7702 cost (25,000)
        // T1 should have reduced cost (12,500)
        let t0_eip7702_cost = t0
            .version()
            .gas_params
            .get(evm2::version::GasId::TxEip7702PerEmptyAccountCost);
        let t1_eip7702_cost = t1
            .version()
            .gas_params
            .get(evm2::version::GasId::TxEip7702PerEmptyAccountCost);

        assert_eq!(t0_eip7702_cost, 25_000, "T0 should have default 25,000");
        assert_eq!(t1_eip7702_cost, 12_500, "T1 should have reduced 12,500");
        assert_ne!(
            t0_eip7702_cost, t1_eip7702_cost,
            "Gas params should differ between T0 and T1"
        );
    }

    /// Test that T1 has significantly higher state creation costs.
    #[test]
    fn test_tempo_evm_t1_state_creation_costs() {
        let evm = configured_evm(TempoHardfork::T1, 0, false, InMemoryDB::default());
        let gas_params = &evm.version().gas_params;

        // Verify TIP-1000 state creation cost increases
        assert_eq!(
            gas_params.get(GasId::SstoreSetWithoutLoadCost),
            250_000,
            "T1 SSTORE set cost should be 250,000"
        );
        assert_eq!(
            gas_params.get(GasId::TxCreateCost),
            500_000,
            "T1 TX create cost should be 500,000"
        );
        assert_eq!(
            gas_params.get(GasId::Create),
            500_000,
            "T1 CREATE opcode cost should be 500,000"
        );
        assert_eq!(
            gas_params.get(GasId::NewAccountCost),
            250_000,
            "T1 new account cost should be 250,000"
        );
        assert_eq!(
            gas_params.get(GasId::CodeDepositCost),
            1_000,
            "T1 code deposit cost should be 1,000 per byte"
        );
    }

    struct BurnAtFixture {
        evm: TempoEvm<'static>,
        holder: Address,
        key: PrivateKeySigner,
        token: Address,
        nonce: u64,
    }

    impl BurnAtFixture {
        fn new(balance: u64) -> eyre::Result<Self> {
            let holder = Address::repeat_byte(0x11);
            let key = PrivateKeySigner::random();
            let mut evm = configured_evm(TempoHardfork::T12, 0, false, InMemoryDB::default());
            let token =
                StorageCtx::enter_evm(&mut evm, || -> tempo_precompiles::error::Result<_> {
                    TIP20Setup::path_usd(holder).with_issuer(holder).apply()?;
                    let token = TIP20Setup::create("Token", "TKN", holder)
                        .with_issuer(holder)
                        .with_role(MULTICALL3_ADDRESS, BURN_AT_ROLE)
                        .with_mint(holder, U256::from(balance))
                        .apply()?;
                    KeychainSetup::new(holder)
                        .key(
                            key.address(),
                            IAccountKeychain::KeyRestrictions::unrestricted().limit(
                                token.address(),
                                U256::from(100),
                                0,
                            ),
                        )
                        .acting_as(key.address())
                        .apply()?;
                    Ok(token.address())
                })?;
            evm.state_mut().commit_transaction();
            evm.state_mut().clear_transaction_state();
            evm.overlay_db_mut().insert_account_info(
                &MULTICALL3_ADDRESS,
                AccountInfo::default()
                    .with_code(Bytecode::new_raw(Multicall3::DEPLOYED_BYTECODE.clone())),
            );
            Ok(Self {
                evm,
                holder,
                key,
                token,
                nonce: 0,
            })
        }

        fn burn_call(&self, amount: U256) -> Multicall3::Call3 {
            Multicall3::Call3 {
                target: self.token,
                allowFailure: false,
                callData: ITIP20::burnAtCall {
                    from: self.holder,
                    amount,
                }
                .abi_encode()
                .into(),
            }
        }

        fn transact(
            &mut self,
            calls: Vec<Multicall3::Call3>,
        ) -> eyre::Result<evm2::TxResult<TempoEvmTypes>> {
            let data: Bytes = Multicall3::aggregate3Call { calls }.abi_encode().into();
            let transaction = TempoTransaction {
                chain_id: 1,
                fee_token: Some(PATH_USD_ADDRESS),
                gas_limit: 1_000_000,
                nonce: self.nonce,
                calls: vec![Call::new(MULTICALL3_ADDRESS, data)],
                ..Default::default()
            };
            let signature = self.key.sign_hash_sync(&KeychainSignature::signing_hash(
                transaction.signature_hash(),
                self.holder,
            ))?;
            let tx: TempoTxEnv = Recovered::new_unchecked(
                TempoTxEnvelope::AA(AASigned::new_unhashed(
                    transaction,
                    TempoSignature::Keychain(KeychainSignature::new(
                        self.holder,
                        PrimitiveSignature::Secp256k1(signature),
                    )),
                )),
                self.holder,
            )
            .into();
            let result = self.evm.transact_detach(tx)?;
            self.evm
                .overlay_db_mut()
                .commit_pending(&result.pending_state);
            self.nonce += 1;
            Ok(result.result)
        }

        fn assert_state(&mut self, balance: u64, remaining_limit: u64) -> eyre::Result<()> {
            StorageCtx::enter_evm(&mut self.evm, || -> tempo_precompiles::error::Result<()> {
                let token = TIP20Token::from_address(self.token)?;
                assert_eq!(
                    token.balance_of(ITIP20::balanceOfCall {
                        account: self.holder
                    })?,
                    U256::from(balance)
                );
                assert_eq!(token.total_supply()?, U256::from(balance));
                assert_eq!(
                    AccountKeychain::new().get_remaining_limit(
                        IAccountKeychain::getRemainingLimitCall {
                            account: self.holder,
                            keyId: self.key.address(),
                            token: self.token,
                        },
                    )?,
                    U256::from(remaining_limit),
                );
                Ok(())
            })?;
            self.evm.state_mut().clear_transaction_state();
            Ok(())
        }
    }

    #[test]
    fn burn_at_bridge_success_charges_access_key_and_emits_events() -> eyre::Result<()> {
        let mut fixture = BurnAtFixture::new(40)?;
        let amount = U256::from(20);
        let result = fixture.transact(vec![fixture.burn_call(amount)])?;
        assert!(result.status, "{result:?}");
        let logs: Vec<_> = result
            .logs
            .iter()
            .filter(|log| log.address == fixture.token)
            .collect();
        assert_eq!(logs.len(), 2);
        let transfer = ITIP20::Transfer::decode_log(logs[0])?;
        assert_eq!(transfer.data.from, fixture.holder);
        assert_eq!(transfer.data.to, Address::ZERO);
        assert_eq!(transfer.data.amount, amount);
        assert_eq!(
            logs[1].topics(),
            &[
                ITIP20::BurnAt::SIGNATURE_HASH,
                MULTICALL3_ADDRESS.into_word(),
                fixture.holder.into_word(),
                B256::from(amount),
            ],
        );
        assert!(logs[1].data.data.is_empty());
        let spends: Vec<_> = result
            .logs
            .iter()
            .filter(|log| log.address == ACCOUNT_KEYCHAIN_ADDRESS)
            .filter_map(|log| IAccountKeychain::AccessKeySpend::decode_log(log).ok())
            .filter(|log| log.data.token == fixture.token)
            .collect();
        assert_eq!(spends.len(), 1);
        assert_eq!(spends[0].data.amount, amount);
        fixture.assert_state(20, 80)
    }

    #[test]
    fn burn_at_bridge_insufficient_balance_reverts_transaction() -> eyre::Result<()> {
        let mut fixture = BurnAtFixture::new(40)?;
        let result = fixture.transact(vec![fixture.burn_call(U256::from(50))])?;
        assert!(result.stop.is_revert(), "{result:?}");
        assert!(result.logs.is_empty());
        fixture.assert_state(40, 100)
    }

    #[test]
    fn burn_at_bridge_caught_failure_restores_access_key_limit() -> eyre::Result<()> {
        let mut fixture = BurnAtFixture::new(40)?;
        let result = fixture.transact(vec![Multicall3::Call3 {
            allowFailure: true,
            ..fixture.burn_call(U256::from(50))
        }])?;
        assert!(result.status, "{result:?}");
        let calls = Multicall3::aggregate3Call::abi_decode_returns(&result.output)?;
        assert_eq!(calls.len(), 1);
        assert!(!calls[0].success);
        assert_eq!(
            calls[0].returnData.as_ref(),
            ITIP20::InsufficientBalance {
                available: U256::from(40),
                required: U256::from(50),
                token: fixture.token,
            }
            .abi_encode(),
        );
        assert!(result.logs.iter().all(|log| log.address != fixture.token));
        assert!(
            result
                .logs
                .iter()
                .filter_map(|log| IAccountKeychain::AccessKeySpend::decode_log(log).ok())
                .all(|log| log.data.token != fixture.token)
        );
        fixture.assert_state(40, 100)
    }

    #[test]
    fn burn_at_bridge_enclosing_revert_restores_burn_and_access_key_limit() -> eyre::Result<()> {
        let mut fixture = BurnAtFixture::new(40)?;
        let result = fixture.transact(vec![
            fixture.burn_call(U256::from(20)),
            fixture.burn_call(U256::MAX),
        ])?;
        assert!(result.stop.is_revert(), "{result:?}");
        assert!(result.logs.is_empty());
        fixture.assert_state(40, 100)
    }

    #[test]
    fn burn_at_bridge_rejects_spending_limit_with_sufficient_balance() -> eyre::Result<()> {
        let mut fixture = BurnAtFixture::new(200)?;
        let setup = fixture.transact(vec![fixture.burn_call(U256::from(20))])?;
        assert!(setup.status, "{setup:?}");
        fixture.assert_state(180, 80)?;
        let result = fixture.transact(vec![Multicall3::Call3 {
            allowFailure: true,
            ..fixture.burn_call(U256::from(81))
        }])?;
        assert!(result.status, "{result:?}");
        let calls = Multicall3::aggregate3Call::abi_decode_returns(&result.output)?;
        assert_eq!(calls.len(), 1);
        assert!(!calls[0].success);
        assert_eq!(
            calls[0].returnData.as_ref(),
            IAccountKeychain::SpendingLimitExceeded::SELECTOR
        );
        assert!(result.logs.iter().all(|log| log.address != fixture.token));
        assert!(
            result
                .logs
                .iter()
                .filter_map(|log| IAccountKeychain::AccessKeySpend::decode_log(log).ok())
                .all(|log| log.data.token != fixture.token)
        );
        fixture.assert_state(180, 80)
    }

    #[test]
    fn burn_at_bridge_zero_amount_emits_events_without_charging_limit() -> eyre::Result<()> {
        let mut fixture = BurnAtFixture::new(40)?;
        let result = fixture.transact(vec![fixture.burn_call(U256::ZERO)])?;
        assert!(result.status, "{result:?}");
        let logs: Vec<_> = result
            .logs
            .iter()
            .filter(|log| log.address == fixture.token)
            .collect();
        assert_eq!(logs.len(), 2);
        let transfer = ITIP20::Transfer::decode_log(logs[0])?;
        assert_eq!(transfer.data.from, fixture.holder);
        assert_eq!(transfer.data.to, Address::ZERO);
        assert_eq!(transfer.data.amount, U256::ZERO);
        let burn = ITIP20::BurnAt::decode_log(logs[1])?;
        assert_eq!(burn.data.burner, MULTICALL3_ADDRESS);
        assert_eq!(burn.data.from, fixture.holder);
        assert_eq!(burn.data.amount, U256::ZERO);
        let spends: Vec<_> = result
            .logs
            .iter()
            .filter(|log| log.address == ACCOUNT_KEYCHAIN_ADDRESS)
            .filter_map(|log| IAccountKeychain::AccessKeySpend::decode_log(log).ok())
            .filter(|log| log.data.token == fixture.token)
            .collect();
        assert_eq!(spends.len(), 1);
        assert_eq!(spends[0].data.amount, U256::ZERO);
        fixture.assert_state(40, 100)
    }
}

#[cfg(test)]
mod factory_tests {
    use super::*;
    use crate::{TempoBlockEnv, TempoEvmConfig, test_utils::test_chainspec};
    use evm2::evm::{InMemoryDB, precompile::NoPrecompiles};
    use reth_chainspec::EthChainSpec;
    use reth_evm::BlockExecutorFactory;
    use reth_evm_ethereum::EvmFactory;
    use tempo_precompiles::PATH_USD_ADDRESS;

    #[test]
    fn custom_precompiles_survive_factory_configuration() {
        let chainspec = test_chainspec();
        let env = TempoEvmEnv::new(
            Default::default(),
            TempoBlockEnv::default(),
            chainspec.chain_id(),
        );
        let default =
            TempoEvmConfig::new(chainspec.clone()).evm_with_env(InMemoryDB::default(), env.clone());
        assert!(default.precompiles().contains(&PATH_USD_ADDRESS));
        let factory =
            TempoEvmFactory::new_with_precompiles(|_, _| Box::new(NoPrecompiles::default()));
        let config = TempoEvmConfig::new(chainspec).with_evm_factory(factory.clone());
        let mut evm = config.evm_with_env(InMemoryDB::default(), env);
        assert!(!evm.precompiles().contains(&PATH_USD_ADDRESS));
        factory.configure_evm(&mut evm);
        assert!(!evm.precompiles().contains(&PATH_USD_ADDRESS));
    }
}
