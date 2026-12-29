//! Zone runtime EVM and its private execution policies.

#[cfg(test)]
mod cold_access;
pub(crate) mod contract_creation;
mod validation;

pub(crate) use contract_creation::zone_execution_config;
pub use validation::validate_transaction;

use alloy_consensus::transaction::Recovered;
use alloy_primitives::B256;
use evm2::{
    AnyError, TxResult,
    registry::{AnyTxHandler, HandlerError, HandlerResult, TxHandler, TxRegistry, TxRequest},
};
use tempo_chainspec::hardfork::TempoHardfork;
use tempo_evm::{ExecutionContext, TempoEvmTypes, TempoTxEnv, tempo_tx_registry};
use zone_precompiles::{
    L1State, L1StorageReader, tempo_state::TEMPO_BLOCK_NUMBER_SLOT, tx_context,
};
use zone_primitives::constants::{CONTRACT_DEPLOYER_ALLOWLIST, TEMPO_STATE_ADDRESS};

use crate::database::validate_journal;

/// Wraps Tempo's handlers with Zone transaction validation and transaction-local L1 context.
pub(crate) fn zone_tx_registry<L1: L1StorageReader>(
    spec: TempoHardfork,
    l1: L1State<L1>,
) -> TxRegistry<TempoEvmTypes, TxResult<TempoEvmTypes>> {
    let tempo = tempo_tx_registry(spec.into());
    let mut zone = TxRegistry::new();

    for type_id in [0, 1, 2, 4, 0x76] {
        let Some(handler) = tempo.get_by_type(type_id) else {
            continue;
        };
        zone.register(
            type_id,
            |tx: &TempoTxEnv| Some(tx),
            ZoneTxHandler {
                inner: handler,
                l1: l1.clone(),
            },
        );
    }

    zone
}

/// Applies Zone policies and context around either phase of a Tempo handler.
struct ZoneTxHandler<L1> {
    inner: AnyTxHandler<TempoEvmTypes, TxResult<TempoEvmTypes>>,
    l1: L1State<L1>,
}

impl<L1: L1StorageReader> ZoneTxHandler<L1> {
    fn enter(
        &self,
        request: &mut TxRequest<'_, '_, TempoEvmTypes, TempoTxEnv>,
    ) -> HandlerResult<ZoneTxContext<L1>> {
        self.l1.reset_transaction_state();
        crate::validate_transaction(request.envelope, CONTRACT_DEPLOYER_ALLOWLIST)?;

        // The accepted EVM overlay sits above L1OverlayDB. Snapshot its checkpoint
        // here so mirrored reads cannot fall back to the backing database's old value.
        let initial_anchor = request
            .host
            .state_mut()
            .storage_slot_untracked(&TEMPO_STATE_ADDRESS, &TEMPO_BLOCK_NUMBER_SLOT)?;
        // The accepted cache keys mirrored slots without their anchor. That is sound because a
        // Zone EVM executes one block, whose committed opening advanceTempo is its only anchor change.
        self.l1.begin_transaction(initial_anchor);

        let tx_hash = match request.envelope.execution_context() {
            ExecutionContext::Transaction { tx_hash } => tx_hash,
            ExecutionContext::Simulation => B256::repeat_byte(0xff),
        };
        let fee_payer = request
            .envelope
            .fee_payer()
            .unwrap_or_else(|_| request.tx.signer());
        Ok(ZoneTxContext {
            l1: self.l1.clone(),
            _transaction: tx_context::set_current_transaction(tx_hash, fee_payer),
        })
    }
}

impl<L1: L1StorageReader> TxHandler<TempoEvmTypes, TempoTxEnv, TxResult<TempoEvmTypes>>
    for ZoneTxHandler<L1>
{
    fn validate(
        &self,
        mut request: TxRequest<'_, '_, TempoEvmTypes, TempoTxEnv>,
    ) -> HandlerResult<()> {
        let _context = self.enter(&mut request)?;
        let transaction = Recovered::new_unchecked(request.envelope, request.tx.signer());
        self.inner.validate(transaction, request.host)
    }

    fn execute(
        &self,
        mut request: TxRequest<'_, '_, TempoEvmTypes, TempoTxEnv>,
    ) -> HandlerResult<TxResult<TempoEvmTypes>> {
        let _context = self.enter(&mut request)?;
        let transaction = Recovered::new_unchecked(request.envelope, request.tx.signer());
        let result = self.inner.execute(transaction, request.host)?;
        validate_journal(request.host.state(), request.host.config_spec_id())
            .map_err(|error| HandlerError::Fatal(AnyError::new(error)))?;
        Ok(result)
    }
}

struct ZoneTxContext<L1: L1StorageReader> {
    l1: L1State<L1>,
    _transaction: tx_context::TransactionContextGuard,
}

impl<L1: L1StorageReader> Drop for ZoneTxContext<L1> {
    fn drop(&mut self) {
        self.l1.reset_transaction_state();
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::{ZoneBlockExecutor, ZoneDbError, ZoneEvm, ZoneEvmConfig};
    use alloy_consensus::{SignableTransaction, TxEip7702, TxLegacy, transaction::Recovered};
    use alloy_primitives::{Address, B256, Bytes, Signature, TxKind, U256};
    use alloy_signer::SignerSync;
    use alloy_signer_local::PrivateKeySigner;
    use alloy_sol_types::{SolCall, SolError, SolStruct, eip712_domain, sol};
    use evm2::{
        PendingState, TxResult,
        bytecode::Bytecode,
        evm::{AccountInfo, InMemoryDB, precompile::NoPrecompiles},
        interpreter::InstrStop,
        registry::{HandlerError, TxRegistry, TxRequest, handler},
    };
    use reth_chainspec::EthChainSpec;
    use reth_evm::{BlockExecutor, BlockExecutorFactory, ConfigureEvm};
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };
    use tempo_chainspec::{hardfork::TempoHardfork, spec::DEV};
    use tempo_contracts::{
        precompiles::{CONFIGURABLE_ACCOUNT_ADDRESS, IConfigurableAccount},
        zones::IZoneOutbox,
    };
    use tempo_evm::{
        ResolvedFeeToken, TempoEvmEnv, TempoEvmTypes, TempoInvalidTransaction, TempoTxEnv,
    };
    use tempo_precompiles::{
        DEFAULT_FEE_TOKEN, PATH_USD_ADDRESS, TIP403_REGISTRY_ADDRESS,
        storage::{StorageCtx, StorageKey},
        tip20::{
            ITIP20,
            slots::{BALANCES, NAME, TRANSFER_POLICY_ID, TRANSFER_POLICY_ID_OFFSET},
        },
        tip403_registry::ALLOW_ALL_POLICY_ID,
    };
    use tempo_primitives::{
        TempoEvmKind, TempoTxEnvelope,
        transaction::{
            Authorization, TempoSignature, TempoSignedAuthorization, TempoTransaction,
            envelope::{TEMPO_SYSTEM_TX_SENDER, TEMPO_SYSTEM_TX_SIGNATURE},
        },
    };
    use test_case::test_case;
    use zone_chainspec::ZoneChainSpec;
    use zone_precompiles::{
        ADVANCE_TEMPO_SELECTOR, ZONE_FEE_MANAGER_ADDRESS, test_utils::MockL1Reader,
        zone_fee_manager,
    };
    use zone_primitives::constants::{ZONE_INBOX_ADDRESS, ZONE_OUTBOX_ADDRESS, zone_chain_id};

    /// A dev Zone EVM config that reads Tempo through `l1`.
    pub(crate) fn config(l1: MockL1Reader) -> ZoneEvmConfig<MockL1Reader> {
        let mut genesis = DEV.genesis().clone();
        genesis.config.chain_id = zone_chain_id(DEV.chain_id(), 1).unwrap();
        ZoneEvmConfig::new(
            std::sync::Arc::new(ZoneChainSpec::from_genesis(genesis).unwrap()),
            l1,
            Address::ZERO,
        )
    }

    /// A zone environment at `spec` that charges no fees, with a 30M block gas limit.
    pub(crate) fn fee_free_env(spec: TempoHardfork) -> TempoEvmEnv {
        let mut env = TempoEvmEnv {
            spec,
            ..Default::default()
        };
        env.version = tempo_chainspec::gas_params::version(evm2::SpecId::from(spec), spec, false);
        tempo_chainspec::gas_params::apply_zone(&mut env.version, spec);
        env.version.features.remove(evm2::EvmFeatures::FEE_CHARGE);
        env.block.gas_limit = U256::from(30_000_000);
        env
    }

    /// A zone database whose fee manager defaults to pathUSD, holding `sender` at nonce 1.
    pub(crate) fn sender_db(sender: Address) -> InMemoryDB {
        let mut db = InMemoryDB::default();
        db.insert_account_info(&ZONE_FEE_MANAGER_ADDRESS, AccountInfo::default());
        db.insert_account_storage(
            &ZONE_FEE_MANAGER_ADDRESS,
            &zone_fee_manager::slots::DEFAULT_FEE_TOKEN,
            &U256::from_be_slice(tempo_precompiles::DEFAULT_FEE_TOKEN.as_slice()),
        );
        db.insert_account_info(&sender, AccountInfo::default().with_nonce(1));
        db
    }

    pub(super) fn test_evm(db: InMemoryDB) -> ZoneEvm<'static> {
        let spec = TempoHardfork::T7;
        let mut env = TempoEvmEnv {
            spec,
            ..Default::default()
        };
        env.version = tempo_chainspec::gas_params::version(evm2::SpecId::OSAKA, spec, false);
        env.block.gas_limit = U256::from(30_000_000);
        BlockExecutorFactory::evm_with_env(&config(MockL1Reader::default()), db, env)
    }

    pub(super) fn transaction(
        caller: Address,
        envelope: impl Into<TempoTxEnvelope>,
    ) -> Recovered<TempoTxEnv> {
        Recovered::new_unchecked(
            Recovered::new_unchecked(envelope.into(), caller).into(),
            caller,
        )
    }

    fn storage_write(address: Address, slot: U256) -> PendingState {
        let mut state = PendingState::default();
        state.insert_account(
            address,
            Some(AccountInfo::default()),
            Some(AccountInfo::default()),
        );
        state.insert_storage(address, slot, U256::ZERO, U256::ONE);
        state
    }

    fn transactions_with_authorization_lists() -> [Recovered<TempoTxEnv>; 2] {
        let authorization = Authorization {
            chain_id: U256::ZERO,
            address: Address::ZERO,
            nonce: 0,
        };
        let eip7702 = TempoTxEnvelope::Eip7702(
            TxEip7702 {
                authorization_list: vec![
                    authorization
                        .clone()
                        .into_signed(Signature::test_signature()),
                ],
                ..Default::default()
            }
            .into_signed(Signature::test_signature()),
        );
        let tempo = TempoTxEnvelope::AA(
            TempoTransaction {
                tempo_authorization_list: vec![TempoSignedAuthorization::new_unchecked(
                    authorization,
                    TempoSignature::default(),
                )],
                ..Default::default()
            }
            .into_signed(TempoSignature::default()),
        );
        [
            transaction(Address::ZERO, eip7702),
            transaction(Address::ZERO, tempo),
        ]
    }

    /// The handler's own storage contexts over a zone EVM follow zone rules too, not only zone
    /// precompile calls.
    #[test]
    fn handler_storage_contexts_follow_zone_rules() {
        let mut evm = BlockExecutorFactory::evm_with_env(
            &config(MockL1Reader::default()),
            InMemoryDB::default(),
            TempoEvmEnv::default(),
        );
        assert_eq!(
            StorageCtx::enter_evm(&mut evm, || StorageCtx::default().kind()),
            TempoEvmKind::Zone
        );
    }

    #[test]
    fn pool_validation_rejects_authorization_lists() {
        for tx in transactions_with_authorization_lists() {
            let result = test_evm(InMemoryDB::default())
                .validate_tx(&tx)
                .unwrap_err();
            assert!(matches!(
                result.external_ref::<TempoInvalidTransaction>(),
                Some(TempoInvalidTransaction::CallsValidation(
                    "authorization lists are not supported"
                ))
            ));
        }
    }

    #[test]
    fn block_execution_rejects_authorization_lists() {
        for tx in transactions_with_authorization_lists() {
            let mut evm = test_evm(InMemoryDB::default());
            let err = evm
                .transact(&tx)
                .expect_err("authorization list must be rejected before execution");
            assert!(matches!(
                err.external_ref::<TempoInvalidTransaction>(),
                Some(TempoInvalidTransaction::CallsValidation(
                    "authorization lists are not supported"
                ))
            ));
        }
    }

    #[test_case(TempoHardfork::T7, TIP403_REGISTRY_ADDRESS, U256::ZERO)]
    #[test_case(TempoHardfork::T16, PATH_USD_ADDRESS, NAME)]
    fn sanitizes_all_completed_execution_results(
        spec: TempoHardfork,
        address: Address,
        slot: U256,
    ) {
        for stop in [InstrStop::Stop, InstrStop::Revert, InstrStop::NotActivated] {
            let mut evm = test_evm(InMemoryDB::default());
            let mut registry = TxRegistry::new();
            // Inject completed execution state, retaining the production block-executor guard.
            registry.register(
                0,
                |tx: &TempoTxEnv| Some(tx),
                handler(
                    |_: &mut TxRequest<'_, '_, TempoEvmTypes, TempoTxEnv>| Ok(()),
                    move |request: TxRequest<'_, '_, TempoEvmTypes, TempoTxEnv>, ()| {
                        request
                            .host
                            .state_mut()
                            .set_pending_state(storage_write(address, slot));
                        Ok(TxResult::<TempoEvmTypes> {
                            status: stop == InstrStop::Stop,
                            stop,
                            ..Default::default()
                        })
                    },
                ),
            );
            evm.set_execution_config(
                super::zone_execution_config(spec, *evm.version()),
                spec,
                registry,
                NoPrecompiles::default(),
            );
            let config = config(MockL1Reader::default());
            let block = Default::default();
            let ctx = config.context_for_block(&block).unwrap();
            let mut executor = ZoneBlockExecutor::new(evm, ctx, config.chain_spec());
            let tx = Recovered::new_unchecked(
                TempoTxEnvelope::Legacy(
                    TxLegacy {
                        to: ZONE_INBOX_ADDRESS.into(),
                        input: (&ADVANCE_TEMPO_SELECTOR).into(),
                        ..Default::default()
                    }
                    .into_signed(TEMPO_SYSTEM_TX_SIGNATURE),
                ),
                TEMPO_SYSTEM_TX_SENDER,
            );
            let result = executor.execute_transaction_without_commit(tx).unwrap_err();
            assert!(matches!(
                result
                    .as_internal()
                    .and_then(|error| error.downcast_other::<ZoneDbError>()),
                Some(ZoneDbError::L1Write { address: a, slot: s }) if (*a, *s) == (address, slot)
            ));
        }
    }

    /// From T16, execution fails on a write to a token's name that `TIP20Rules` let through.
    #[test_case(TempoHardfork::T15, false)]
    #[test_case(TempoHardfork::T16, true)]
    fn transactions_cannot_write_token_names_from_t16(spec: TempoHardfork, rejected: bool) {
        let mut evm = test_evm(InMemoryDB::default());
        let l1 = evm
            .database_as::<crate::L1OverlayDB<InMemoryDB, MockL1Reader>>()
            .unwrap()
            .l1_state()
            .clone();
        let mut inner = TxRegistry::new();
        inner.register(
            0,
            |tx: &TempoTxEnv| Some(tx),
            handler(
                |_: &mut TxRequest<'_, '_, TempoEvmTypes, TempoTxEnv>| Ok(()),
                |request: TxRequest<'_, '_, TempoEvmTypes, TempoTxEnv>, ()| {
                    let mut name = request
                        .host
                        .state_mut()
                        .storage_slot(&PATH_USD_ADDRESS, NAME)?;
                    name.set(U256::ONE);
                    Ok(TxResult::<TempoEvmTypes>::default())
                },
            ),
        );
        let mut registry = TxRegistry::new();
        registry.register(
            0,
            |tx: &TempoTxEnv| Some(tx),
            ZoneTxHandler {
                inner: inner.get_by_type(0).unwrap(),
                l1,
            },
        );
        evm.set_execution_config(
            super::zone_execution_config(spec, *evm.version()),
            spec,
            registry,
            NoPrecompiles::default(),
        );

        let tx = transaction(
            Address::ZERO,
            TxLegacy {
                to: PATH_USD_ADDRESS.into(),
                ..Default::default()
            }
            .into_signed(Signature::test_signature()),
        );
        let error = evm.transact(&tx).err().map(|error| error.to_string());
        let l1_write = ZoneDbError::L1Write {
            address: PATH_USD_ADDRESS,
            slot: NAME,
        };
        let expected = HandlerError::Fatal(AnyError::new(l1_write)).to_string();
        assert_eq!(error, rejected.then_some(expected));
    }

    #[test]
    fn validation_sets_and_clears_l1_context() {
        let spec = TempoHardfork::T7;
        let mut db = InMemoryDB::default();
        db.insert_account_storage(
            &TEMPO_STATE_ADDRESS,
            &TEMPO_BLOCK_NUMBER_SLOT,
            &U256::from(42),
        );
        let mut evm = test_evm(db);
        let l1 = evm
            .database_as::<crate::L1OverlayDB<InMemoryDB, MockL1Reader>>()
            .unwrap()
            .l1_state()
            .clone();
        let preparations = Arc::new(AtomicUsize::new(0));
        let mut inner = TxRegistry::new();
        let observed_l1 = l1.clone();
        let observed_preparations = preparations.clone();
        inner.register(
            0,
            |tx: &TempoTxEnv| Some(tx),
            handler(
                move |request: &mut TxRequest<'_, '_, TempoEvmTypes, TempoTxEnv>| {
                    assert_eq!(observed_l1.initial_anchor(), Some(U256::from(42)));
                    request.host.ext_mut().resolved_fee_token =
                        Some(ResolvedFeeToken::Selected(Address::ZERO));
                    if observed_preparations.fetch_add(1, Ordering::SeqCst) == 1 {
                        return Err(HandlerError::Fatal("injected preparation failure".into()));
                    }
                    Ok(())
                },
                |_, ()| -> HandlerResult<TxResult<TempoEvmTypes>> {
                    panic!("pool validation must not execute user calls")
                },
            ),
        );
        let mut registry = TxRegistry::new();
        registry.register(
            0,
            |tx: &TempoTxEnv| Some(tx),
            ZoneTxHandler {
                inner: inner.get_by_type(0).unwrap(),
                l1: l1.clone(),
            },
        );
        evm.set_execution_config(
            super::zone_execution_config(spec, *evm.version()),
            spec,
            registry,
            NoPrecompiles::default(),
        );
        let tx = transaction(
            Address::repeat_byte(0xab),
            TxLegacy {
                to: Address::ZERO.into(),
                ..Default::default()
            }
            .into_signed(Signature::test_signature()),
        );
        for fails in [false, true, false] {
            let result = evm.validate_tx(&tx);
            assert_eq!(result.is_err(), fails);
            assert_eq!(l1.initial_anchor(), None);
            assert_eq!(l1.get_anchor(), None);
        }
        assert_eq!(preparations.load(Ordering::SeqCst), 3);
    }

    #[test]
    fn l1_read_gas_is_independent_of_discarded_attempt() {
        let sender = Address::repeat_byte(0x01);
        let tx = transaction(
            sender,
            TxLegacy {
                nonce: 1,
                gas_price: 20_000_000_000_000,
                gas_limit: 1_000_000,
                to: TxKind::Call(ZONE_OUTBOX_ADDRESS),
                input: IZoneOutbox::setMaxWithdrawalsPerBlockCall {
                    _maxWithdrawalsPerBlock: 0,
                }
                .abi_encode()
                .into(),
                ..Default::default()
            }
            .into_signed(Signature::test_signature()),
        );
        let precompile = AccountInfo::default().with_code(evm2::bytecode::Bytecode::new_raw(
            alloy_primitives::Bytes::from_static(&[0xef]),
        ));

        // Gas of [discarded, retry, fresh replay]. T13 fee txs keep their cache-dependent gas.
        for (hardfork, is_fee, expected) in [
            (TempoHardfork::T13, false, [28_658; 3]),
            (TempoHardfork::T13, true, [26_558, 28_658, 26_558]),
            (TempoHardfork::T14, false, [41_258; 3]),
            (TempoHardfork::T14, true, [41_258; 3]),
            (TempoHardfork::T15, false, [41_258; 3]),
            (TempoHardfork::T15, true, [41_258; 3]),
        ] {
            let l1 = MockL1Reader::default();
            l1.seed_active_sequencer(Address::ZERO, 0, sender);
            let make_evm = || {
                let mut db = sender_db(sender);
                db.insert_account_info(&DEFAULT_FEE_TOKEN, precompile.clone());
                db.insert_account_info(&TIP403_REGISTRY_ADDRESS, precompile.clone());
                db.insert_account_storage(
                    &DEFAULT_FEE_TOKEN,
                    &TRANSFER_POLICY_ID,
                    &(U256::from(ALLOW_ALL_POLICY_ID) << (TRANSFER_POLICY_ID_OFFSET * 8)),
                );
                db.insert_account_storage(
                    &DEFAULT_FEE_TOKEN,
                    &sender.mapping_slot(BALANCES),
                    &U256::from(u64::MAX),
                );
                let mut env = fee_free_env(hardfork);
                env.version
                    .features
                    .remove(evm2::EvmFeatures::BALANCE_CHECK);
                if is_fee {
                    env.version.features.insert(evm2::EvmFeatures::FEE_CHARGE);
                }
                BlockExecutorFactory::evm_with_env(&config(l1.clone()), db, env)
            };
            let (mut builder, mut replay) = (make_evm(), make_evm());

            // Discarding keeps the host cache warm but resets the selected L1 anchor.
            let results = [
                builder.transact(&tx).unwrap().discard(),
                builder.transact(&tx).unwrap().discard(),
                replay.transact(&tx).unwrap().discard(),
            ];
            assert!(results.iter().all(|result| result.status));
            assert_eq!(results.map(|result| result.tx_gas_used()), expected);
        }
    }

    #[test]
    fn configurable_account_precompile_reads_tempo_and_rejects_writes() {
        let (sender, account) = (Address::repeat_byte(0x01), Address::repeat_byte(0x04));
        let commitment = B256::repeat_byte(7);
        let l1 = MockL1Reader::default();
        l1.insert_commitment(account, 0, commitment);
        let mut evm = BlockExecutorFactory::evm_with_env(
            &config(l1),
            sender_db(sender),
            fee_free_env(TempoHardfork::T14),
        );
        let mut call = |input: Vec<u8>| {
            let tx = TxLegacy {
                nonce: 1,
                gas_limit: 1_000_000,
                to: TxKind::Call(CONFIGURABLE_ACCOUNT_ADDRESS),
                input: input.into(),
                ..Default::default()
            };
            evm.transact(&transaction(
                sender,
                tx.into_signed(Signature::test_signature()),
            ))
            .unwrap()
            .discard()
        };

        let read = call(IConfigurableAccount::getConfigCommitmentCall { account }.abi_encode());
        assert!(read.status, "{read:?}");
        assert_eq!(read.output[..], commitment[..]);

        for input in [
            IConfigurableAccount::updateConfigCall {
                current: IConfigurableAccount::ConfigurableAccountConfig {
                    salt: B256::ZERO,
                    version: 0,
                    threshold: 1,
                    owners: vec![],
                },
                threshold: 1,
                owners: vec![],
            }
            .abi_encode(),
            IConfigurableAccount::upgradeAccountCall {
                threshold: 1,
                owners: vec![],
            }
            .abi_encode(),
        ] {
            let rejected = call(input);
            assert_eq!(rejected.stop, InstrStop::Revert);
            assert_eq!(
                rejected.output,
                IConfigurableAccount::UnsupportedOnZone {}.abi_encode()
            );
        }
    }

    /// A rename on Tempo reaches a token's reads and permits once the Zone's checkpoint passes it.
    #[test_case(1, "Old Dollar", "OLD", "New Dollar")]
    #[test_case(2, "New Dollar", "NEW", "Old Dollar")]
    fn token_name_symbol_and_permits_follow_the_tempo_checkpoint_from_t16(
        checkpoint: u64,
        name: &'static str,
        symbol: &str,
        other_name: &'static str,
    ) {
        sol! {
            struct Permit {
                address owner;
                address spender;
                uint256 value;
                uint256 nonce;
                uint256 deadline;
            }
        }

        let (sender, token) = (Address::repeat_byte(0x01), PATH_USD_ADDRESS);
        let owner = PrivateKeySigner::random();
        let l1 = MockL1Reader::default();
        l1.insert_token_name_and_symbol(token, 1, "Old Dollar", "OLD");
        l1.insert_token_name_and_symbol(token, 2, "New Dollar", "NEW");

        let env = fee_free_env(TempoHardfork::T16);
        let chain_id = env.version.chain_id;
        let domain = |name: &'static str| {
            eip712_domain! {
                name: name,
                version: "1",
                chain_id: chain_id,
                verifying_contract: token,
            }
        };
        let permit = |name| {
            let permit = Permit {
                owner: owner.address(),
                spender: Address::repeat_byte(0x02),
                value: U256::ONE,
                nonce: U256::ZERO,
                deadline: U256::MAX,
            };
            let signature = owner
                .sign_hash_sync(&permit.eip712_signing_hash(&domain(name)))
                .unwrap();
            ITIP20::permitCall {
                owner: permit.owner,
                spender: permit.spender,
                value: permit.value,
                deadline: permit.deadline,
                v: 27 + u8::from(signature.v()),
                r: signature.r().into(),
                s: signature.s().into(),
            }
        };

        let mut db = sender_db(sender);
        db.insert_account_storage(
            &TEMPO_STATE_ADDRESS,
            &TEMPO_BLOCK_NUMBER_SLOT,
            &U256::from(checkpoint),
        );
        db.insert_account_info(
            &token,
            AccountInfo::default().with_code(Bytecode::new_raw(Bytes::from_static(&[0xef]))),
        );
        let mut evm = BlockExecutorFactory::evm_with_env(&config(l1), db, env);
        let mut call = |input: Vec<u8>| {
            let tx = TxLegacy {
                nonce: 1,
                gas_limit: 1_000_000,
                to: TxKind::Call(token),
                input: input.into(),
                ..Default::default()
            };
            let tx = transaction(sender, tx.into_signed(Signature::test_signature()));
            evm.transact(&tx).unwrap().discard()
        };

        let result = call(ITIP20::nameCall {}.abi_encode());
        assert_eq!(
            ITIP20::nameCall::abi_decode_returns(&result.output).unwrap(),
            name
        );
        let result = call(ITIP20::symbolCall {}.abi_encode());
        assert_eq!(
            ITIP20::symbolCall::abi_decode_returns(&result.output).unwrap(),
            symbol
        );
        let result = call(ITIP20::DOMAIN_SEPARATORCall {}.abi_encode());
        assert_eq!(result.output[..], domain(name).separator()[..]);

        let result = call(permit(name).abi_encode());
        assert!(result.status, "{result:?}");
        let result = call(permit(other_name).abi_encode());
        assert_eq!(result.stop, InstrStop::Revert);
        assert_eq!(result.output, ITIP20::InvalidSignature {}.abi_encode());
    }
}
