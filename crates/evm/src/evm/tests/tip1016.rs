use super::*;
use alloy_consensus::TxEip7702;
use alloy_eips::eip7702::SignedAuthorization;
use alloy_signer::SignerSync;
use alloy_signer_local::PrivateKeySigner;
use evm2::TxResult;
use reth_evm::BlockExecutorFactory;
use test_case::{test_case, test_matrix};

const CALLER: Address = Address::repeat_byte(0x71);
const CONTRACT: Address = Address::repeat_byte(0x72);

/// Ported from the revm TIP-1016 branch. Calling the just-deployed contract
/// proves CREATE succeeded before the later call rolls the entire batch back.
#[test]
fn test_t17_aa_failed_batch_refunds_rolled_back_create_state_gas() -> eyre::Result<()> {
    let signer = P256KeyPair::random();
    let created = signer.address.create(1);
    let batch = signer.sign_tx(
        TxBuilder::new()
            .nonce(1)
            .create(&bytes!("600580600b6000396000f360006000fd"))
            .call(created, &[])
            .gas_limit(5_000_000)
            .build(),
    )?;
    for cap in [100_000, 16_777_216] {
        let run = |zero_create_state_gas| -> eyre::Result<u64> {
            let mut evm = evm(cap);
            fund_account_with_nonce(&mut evm, signer.address, 1);
            if zero_create_state_gas {
                let mut version = *evm.version();
                version.gas_params[evm2::version::GasId::CreateState] = 0;
                let precompiles = tempo_precompiles::TempoPrecompiles::<TempoEvmTypes>::new(
                    TempoHardfork::T17,
                    evm.ext().actions.clone(),
                    evm.ext().non_creditable_slots.clone(),
                );
                evm.set_execution_config(
                    ExecutionConfig::for_spec_and_version(TempoHardfork::T17, version),
                    TempoHardfork::T17,
                    tempo_tx_registry(SpecId::OSAKA),
                    precompiles,
                );
            }
            let result = evm.transact_commit(
                Recovered::new_unchecked(TempoTxEnvelope::AA(batch.clone()), signer.address).into(),
            )?;
            assert_eq!(result.stop, evm2::interpreter::InstrStop::Revert);
            assert_eq!(result.state_gas_spent, 0);
            assert!(evm.state_mut().account(&created)?.load_code()?.is_empty());
            Ok(result.tx_gas_used())
        };
        assert_eq!(
            run(false)?,
            run(true)?,
            "rolled-back CREATE must not be billed"
        );
    }
    Ok(())
}

fn evm(cap: u64) -> TempoEvm<'static> {
    evm_with_spec(TempoHardfork::T17, cap)
}

fn evm_with_spec(spec: TempoHardfork, cap: u64) -> TempoEvm<'static> {
    let mut version = tempo_chainspec::gas_params::version(SpecId::OSAKA, spec);
    version.chain_id = 1;
    version.tx_gas_limit_cap = cap;
    version
        .features
        .remove(EvmFeatures::BALANCE_CHECK | EvmFeatures::BALANCE_TOP_UP);
    let mut evm = crate::TempoEvmConfig::moderato().evm_with_env(
        InMemoryDB::default(),
        crate::TempoEvmEnv::new_with_version(
            spec,
            TempoBlockEnv {
                gas_limit: U256::from(30_000_000),
                ..Default::default()
            },
            version,
        ),
    );
    fund_account_with_nonce(&mut evm, CALLER, 1);
    evm.overlay_db_mut().insert_account_info(
        &STORAGE_CREDITS_ADDRESS,
        AccountInfo::default().with_nonce(1),
    );
    evm
}

fn install(evm: &mut TempoEvm<'static>, address: Address, code: Bytecode) {
    evm.overlay_db_mut()
        .insert_account_info(&address, AccountInfo::default().with_code(code));
}

fn run_storage(
    mode: CreditMode,
    body: &[u8],
    credits: u64,
    cap: u64,
    limit: u64,
) -> eyre::Result<(TxResult<TempoEvmTypes>, TempoEvm<'static>)> {
    let mut evm = evm(cap);
    install(&mut evm, CONTRACT, bytecode_with_tip1060_mode(mode, body));
    seed_storage_credit_balance(&mut evm, CONTRACT, credits);
    let result = evm.transact_commit(legacy_tx_env(
        CALLER,
        1,
        CONTRACT.into(),
        Bytes::new(),
        limit,
    ))?;
    Ok((result, evm))
}

#[test]
fn storage_modes_use_state_gas_with_and_without_a_reservoir() -> eyre::Result<()> {
    // Exercise no reservoir, partial spill, and a reservoir that funds the whole charge.
    for (cap, limit) in [(1_000_000, 800_000), (600_000, 800_000), (100_000, 800_000)] {
        for mode in [CreditMode::Refund, CreditMode::Preserve, CreditMode::Direct] {
            for credits in [0, 1] {
                let (result, mut evm) =
                    run_storage(mode, &hex!("600160005500"), credits, cap, limit)?;
                assert!(
                    result.status,
                    "{mode:?}, credits={credits}, cap={cap}: {:?}",
                    result.stop
                );
                let consumed = credits != 0 && mode != CreditMode::Preserve;
                assert_eq!(
                    result.state_gas_spent,
                    if consumed { 0 } else { STORAGE_CREDIT_VALUE }
                );
                assert_eq!(
                    storage_credit_balance(&mut evm, CONTRACT),
                    credits - u64::from(consumed)
                );
                assert_eq!(
                    result.refunded, 0,
                    "state settlement must not enter the execution refund counter"
                );
                assert!(result.execution_gas_used_after_refund() < 60_000);
                assert!(result.tx_gas_used() <= limit);
            }
        }
    }
    Ok(())
}

#[test]
fn create_clear_set_follows_credit_modes_without_eip8037_slot_refills() -> eyre::Result<()> {
    for mode in [CreditMode::Refund, CreditMode::Preserve, CreditMode::Direct] {
        for cap in [100_000, 2_000_000] {
            let (result, mut evm) = run_storage(
                mode,
                &hex!("60016000556000600055600260005500"),
                0,
                cap,
                1_000_000,
            )?;
            assert!(result.status);
            let preserve = mode == CreditMode::Preserve;
            assert_eq!(
                result.state_gas_spent,
                STORAGE_CREDIT_VALUE * if preserve { 2 } else { 1 }
            );
            assert_eq!(
                storage_credit_balance(&mut evm, CONTRACT),
                u64::from(preserve)
            );
            assert_eq!(result.refunded, 5_000);
            assert!(result.execution_gas_used_after_refund() < 60_000);
        }
    }
    Ok(())
}

#[test]
fn revert_and_halt_restore_state_gas_but_halt_consumes_spill() -> eyre::Result<()> {
    for (cap, limit) in [(100_000, 800_000), (1_000_000, 800_000)] {
        for (ending, halt) in [(hex!("60006000fd").to_vec(), false), (vec![0xfe], true)] {
            let mut code = hex!("6001600055").to_vec();
            code.extend(ending);
            let (result, mut evm) = run_storage(CreditMode::Refund, &code, 1, cap, limit)?;
            assert!(!result.status);
            assert_eq!(result.state_gas_spent, 0);
            assert_eq!(result.refunded, 0);
            assert_eq!(storage_credit_balance(&mut evm, CONTRACT), 1);
            if halt {
                assert_eq!(result.tx_gas_used(), cap.min(limit));
            } else {
                assert!(result.tx_gas_used() < 60_000);
            }
        }
    }
    Ok(())
}

#[test]
fn gas_opcode_only_sees_the_execution_budget() -> eyre::Result<()> {
    let mut evm = evm(100_000);
    install(
        &mut evm,
        CONTRACT,
        Bytecode::new_raw(bytes!("5a60005260206000f3")),
    );
    let result = evm.transact_commit(legacy_tx_env(
        CALLER,
        1,
        CONTRACT.into(),
        Bytes::new(),
        2_000_000,
    ))?;
    assert!(result.status);
    assert_eq!(
        U256::from_be_slice(&result.output),
        U256::from(100_000 - 21_000 - 2)
    );
    assert_eq!(result.state_gas_spent, 0);
    Ok(())
}

#[test_case(0, InstrStop::Stop)]
#[test_case(1, InstrStop::OutOfGas)]
fn execution_gas_cap_boundary(
    extra_jumpdests: usize,
    expected_stop: InstrStop,
) -> eyre::Result<()> {
    let cap = TempoHardfork::T17.tx_gas_limit_cap().unwrap();
    let mut evm = evm(cap);
    // PUSH1, PUSH3 and MSTORE expand memory to 91,859 words for 16,756,202 gas.
    // After the 21,000 intrinsic gas, 14 one-gas JUMPDESTs reach the cap exactly.
    let mut code = hex!("6000622cda4052").to_vec();
    code.resize(code.len() + 14 + extra_jumpdests, 0x5b);
    code.push(0x00);
    install(&mut evm, CONTRACT, Bytecode::new_raw(code.into()));
    let result = evm.transact_commit(legacy_tx_env(
        CALLER,
        1,
        CONTRACT.into(),
        Bytes::new(),
        40_000_000,
    ))?;
    assert_eq!(result.stop, expected_stop);
    assert_eq!(result.execution_gas_used_after_refund(), cap);
    assert_eq!(result.state_gas_spent, 0);
    Ok(())
}

#[test]
fn system_calls_keep_their_entire_execution_budget() -> eyre::Result<()> {
    let mut evm = evm(100_000);
    install(
        &mut evm,
        CONTRACT,
        Bytecode::new_raw(bytes!("5a60005260206000f3")),
    );
    let result = evm
        .system_call(SystemTx::new(CONTRACT, Bytes::new()).with_gas_limit(200_000))?
        .detach();
    assert!(result.result.status);
    assert_eq!(
        U256::from_be_slice(&result.result.output),
        U256::from(200_000 - 2)
    );
    Ok(())
}

#[test]
fn large_contract_deploys_above_transaction_and_block_gas_limits() -> eyre::Result<()> {
    let mut evm = evm(16_000_000);
    // Return 24 KiB of zero-initialized memory as runtime code.
    let result = evm.transact_commit(legacy_tx_env(
        CALLER,
        1,
        TxKind::Create,
        bytes!("6160006000f3"),
        70_000_000,
    ))?;
    assert!(result.status, "{:?}", result.stop);
    assert_eq!(result.state_gas_spent, 468_000 + 24_576 * 2_300);
    assert!(result.tx_gas_used() > 30_000_000);
    assert!(result.execution_gas_used_after_refund() < 16_000_000);
    Ok(())
}

#[test]
fn create_revert_and_existing_leaf_do_not_pay_account_state_gas() -> eyre::Result<()> {
    for existing in [false, true] {
        for revert in [false, true] {
            let mut evm = evm(100_000);
            if existing {
                evm.overlay_db_mut().insert_account_info(
                    &CALLER.create(1),
                    AccountInfo::default().with_balance(U256::ONE),
                );
            }
            let code = if revert {
                bytes!("60006000fd")
            } else {
                bytes!("60006000f3")
            };
            let result =
                evm.transact_commit(legacy_tx_env(CALLER, 1, TxKind::Create, code, 800_000))?;
            assert_eq!(result.status, !revert);
            assert_eq!(
                result.state_gas_spent,
                if !existing && !revert { 468_000 } else { 0 }
            );
        }
    }
    Ok(())
}

#[test]
fn calldata_floor_counts_against_execution_even_with_state_spending() -> eyre::Result<()> {
    let mut evm = evm(100_000);
    install(
        &mut evm,
        CONTRACT,
        Bytecode::new_raw(bytes!("600160005500")),
    );
    let result = evm.transact_commit(legacy_tx_env(
        CALLER,
        1,
        CONTRACT.into(),
        vec![1; 1_000].into(),
        800_000,
    ))?;
    assert!(result.status);
    assert_eq!(result.floor_gas, 61_000);
    assert_eq!(result.execution_gas_used_after_refund(), 61_000);
    assert_eq!(result.state_gas_spent, STORAGE_CREDIT_VALUE);

    let mut evm = self::evm(50_000);
    assert!(
        evm.transact_detach(legacy_tx_env(
            CALLER,
            1,
            CONTRACT.into(),
            vec![1; 1_000].into(),
            800_000
        ))
        .is_err()
    );
    Ok(())
}

#[test]
fn aa_batch_failure_refills_prior_calls_in_lifo_order() -> eyre::Result<()> {
    let signer = P256KeyPair::random();
    let failing = Address::repeat_byte(0x73);
    for cap in [100_000, 2_000_000] {
        for (ending, halt) in [(bytes!("60006000fd"), false), (bytes!("fe"), true)] {
            let mut evm = evm(cap);
            fund_account_with_nonce(&mut evm, signer.address, 1);
            install(
                &mut evm,
                CONTRACT,
                Bytecode::new_raw(bytes!("600160005500")),
            );
            install(&mut evm, failing, Bytecode::new_raw(ending));
            let tx = signer.sign_tx(
                TxBuilder::new()
                    .nonce(1)
                    .call(CONTRACT, &[])
                    .call(failing, &[])
                    .gas_limit(800_000)
                    .build(),
            )?;
            let result = evm.transact_commit(
                Recovered::new_unchecked(TempoTxEnvelope::AA(tx), signer.address).into(),
            )?;
            assert!(!result.status);
            assert_eq!(result.state_gas_spent, 0);
            if halt {
                assert_eq!(result.tx_gas_used(), cap.min(800_000));
            } else {
                assert!(result.tx_gas_used() < 60_000);
            }
            assert_eq!(
                evm.overlay_db_mut().get_storage(&CONTRACT, &U256::ZERO)?,
                U256::ZERO
            );
        }
    }
    Ok(())
}

#[test_matrix([150_000, 2_000_000], [false, true], [InstrStop::Stop, InstrStop::Revert, InstrStop::InvalidFEOpcode, InstrStop::OutOfGas])]
fn aa_batch_only_rolls_back_frame_refunds_on_failure(
    cap: u64,
    skipped_auth: bool,
    stop: InstrStop,
) -> eyre::Result<()> {
    let signer = P256KeyPair::random();
    let second = Address::repeat_byte(0x73);
    let final_call = Address::repeat_byte(0x74);
    let mut evm = evm(cap);
    fund_account_with_nonce(&mut evm, signer.address, 1);
    for address in [CONTRACT, second] {
        // Creating then restoring a slot earns a 5,000 execution-gas refund.
        install(
            &mut evm,
            address,
            Bytecode::new_raw(bytes!("6001600055600060005500")),
        );
    }
    install(&mut evm, final_call, authorization_exit_code(stop));
    let mut builder = TxBuilder::new()
        .nonce(1)
        .call(CONTRACT, &[])
        .call(second, &[])
        .call(final_call, &[])
        .gas_limit(800_000);
    if skipped_auth {
        // The sender already has a nonzero nonce, so its nonce-zero entry is stale.
        builder = builder.authorization(signer.create_signed_authorization(CONTRACT)?);
    }
    let tx = signer.sign_tx(builder.build())?;
    let result = evm.transact_commit(
        Recovered::new_unchecked(TempoTxEnvelope::AA(tx), signer.address).into(),
    )?;
    assert_eq!(result.stop, stop);
    let auth_refund = if skipped_auth { 25_000 } else { 0 };
    let frame_refund = if stop == InstrStop::Stop { 10_000 } else { 0 };
    assert_eq!(result.refunded, auth_refund + frame_refund);
    if stop != InstrStop::Stop {
        assert_eq!(result.state_gas_spent, 0);
    }
    Ok(())
}

#[test]
fn precompile_storage_uses_credit_policy_and_execution_first_charging() -> eyre::Result<()> {
    for mode in [CreditMode::Refund, CreditMode::Preserve, CreditMode::Direct] {
        let mut evm = evm(100_000);
        seed_storage_credit_balance(&mut evm, CONTRACT, 1);
        let (result, gas) = StorageCtx::enter_evm_with_gas_limit(&mut evm, 50_000, 500_000, || {
            StorageCredits::new().set_mode(CONTRACT, tip1060_abi_mode(mode))?;
            StorageCtx.sstore(CONTRACT, U256::ZERO, U256::ONE)
        });
        result?;
        assert_eq!(
            gas.state_gas_spent(),
            if mode == CreditMode::Direct {
                0
            } else {
                245_000
            }
        );
        assert_eq!(gas.state_gas_spilled(), 0);
        assert_eq!(gas.refunded(), 0);
    }
    let mut evm = evm(100_000);
    let (result, gas) = StorageCtx::enter_evm_with_gas_limit(&mut evm, 2_301, 500_000, || {
        StorageCtx.sstore(CONTRACT, U256::ZERO, U256::ONE)
    });
    assert!(result.is_err());
    assert_eq!(gas.state_gas_spent(), 0);
    assert_eq!(gas.reservoir(), 500_000);
    Ok(())
}

#[test]
fn precompile_code_deposit_hashes_all_words_and_charges_state_last() -> eyre::Result<()> {
    for existing in [false, true] {
        let mut evm = evm(100_000);
        if existing {
            evm.overlay_db_mut()
                .insert_account_info(&CONTRACT, AccountInfo::default().with_nonce(1));
        }
        let (result, gas) =
            StorageCtx::enter_evm_with_gas_limit(&mut evm, 50_000, 1_000_000, || {
                StorageCtx.set_code(CONTRACT, vec![0; 33].into())
            });
        result?;
        assert_eq!(
            gas.spent(),
            33 * 200 + 12 + if existing { 0 } else { 32_000 }
        );
        assert_eq!(
            gas.state_gas_spent(),
            33 * 2_300 + if existing { 0 } else { 468_000 }
        );
    }
    let mut evm = evm(100_000);
    let (result, gas) = StorageCtx::enter_evm_with_gas_limit(&mut evm, 32_001, 1_000_000, || {
        // Model the enclosing call's rollback when charging fails after code installation.
        let _checkpoint = StorageCtx.checkpoint();
        StorageCtx.set_code(CONTRACT, vec![0; 33].into())
    });
    assert!(result.is_err());
    assert_eq!(gas.state_gas_spent(), 0);
    assert!(evm.state_mut().account(&CONTRACT)?.load_code()?.is_empty());
    Ok(())
}

#[test]
fn native_checkpoint_rollback_restores_state_gas_without_refunding_execution() -> eyre::Result<()> {
    for reservoir in [0, 300_000, 1_000_000] {
        let mut evm = evm(1_000_000);
        let (result, gas) =
            StorageCtx::enter_evm_with_gas_limit(&mut evm, 1_000_000, reservoir, || {
                StorageCtx.sstore(CONTRACT, U256::ZERO, U256::ONE)?;
                let before = (StorageCtx.gas_used(), StorageCtx.reservoir());
                {
                    let _outer = StorageCtx.checkpoint();
                    StorageCtx.sstore(CONTRACT, U256::ONE, U256::ONE)?;
                    let inner = StorageCtx.checkpoint();
                    StorageCtx.sstore(CONTRACT, U256::from(2), U256::ONE)?;
                    inner.commit();
                }
                assert_eq!(StorageCtx.reservoir(), before.1);
                assert!(StorageCtx.gas_used() > before.0);
                assert_eq!(StorageCtx.sload(CONTRACT, U256::ONE)?, U256::ZERO);
                assert_eq!(StorageCtx.sload(CONTRACT, U256::from(2))?, U256::ZERO);
                Ok::<_, tempo_precompiles::error::TempoPrecompileError>(())
            });
        result?;
        assert_eq!(gas.state_gas_spent(), 245_000);
        assert_eq!(
            gas.state_gas_spilled(),
            245_000u64.saturating_sub(reservoir)
        );
    }
    Ok(())
}

#[test]
fn delegation_state_gas_persists_on_revert_and_is_charged_for_redelegation() -> eyre::Result<()> {
    let signer = PrivateKeySigner::random();
    for nonce in [0, 1] {
        for revert in [false, true] {
            let mut evm = evm(100_000);
            if nonce != 0 {
                evm.overlay_db_mut().insert_account_info(
                    &signer.address(),
                    AccountInfo::default()
                        .with_nonce(nonce)
                        .with_code(Bytecode::new_eip7702(CONTRACT)),
                );
            }
            install(
                &mut evm,
                CONTRACT,
                Bytecode::new_raw(if revert {
                    bytes!("60006000fd")
                } else {
                    bytes!("00")
                }),
            );
            let auth = Authorization {
                chain_id: U256::ONE,
                address: CONTRACT,
                nonce,
            };
            let signature = signer.sign_hash_sync(&auth.signature_hash())?;
            let tx = TxEip7702 {
                chain_id: 1,
                nonce: 1,
                gas_limit: 1_000_000,
                to: CONTRACT,
                authorization_list: vec![auth.into_signed(signature)],
                ..Default::default()
            };
            let tx = TempoTxEnvelope::Eip7702(Signed::new_unhashed(
                tx,
                alloy_primitives::Signature::test_signature(),
            ));
            let result = evm.transact_commit(Recovered::new_unchecked(tx, CALLER).into())?;
            assert_eq!(result.status, !revert);
            assert_eq!(
                result.state_gas_spent,
                if nonce == 0 { 462_500 } else { 237_500 }
            );
            assert_eq!(result.refunded, 0);
            assert_eq!(
                evm.state_mut().account(&signer.address())?.nonce(),
                nonce + 1
            );
            assert_eq!(
                evm.state_mut()
                    .account(&signer.address())?
                    .load_code()?
                    .eip7702_address(),
                Some(CONTRACT)
            );
        }
    }
    Ok(())
}

#[test_matrix([false, true])]
fn aa_webauthn_authorization_charges_survive_execution_revert(skipped: bool) -> eyre::Result<()> {
    let signer = P256KeyPair::random();
    let authority = P256KeyPair::random();
    let mut evm = evm(100_000);
    fund_account_with_nonce(&mut evm, signer.address, 1);
    install(&mut evm, CONTRACT, Bytecode::new_raw(bytes!("60006000fd")));
    if skipped {
        fund_account_with_nonce(&mut evm, authority.address, 1);
    }
    let auth = authority.create_signed_authorization(CONTRACT)?;
    let auth_surcharge = auth.signature().intrinsic_verification_gas();
    let signed = signer.sign_tx(
        TxBuilder::new()
            .nonce(1)
            .call(CONTRACT, &[])
            .authorization(auth)
            .gas_limit(1_000_000)
            .build(),
    )?;
    let surcharges = signed.signature().intrinsic_verification_gas() + auth_surcharge;
    let result = evm.transact_commit(
        Recovered::new_unchecked(TempoTxEnvelope::AA(signed), signer.address).into(),
    )?;
    assert_eq!(result.stop, InstrStop::Revert);
    assert_authorization_gas(
        &result,
        if skipped { 0 } else { 462_500 },
        33_506 + surcharges + if skipped { 0 } else { 25_000 },
        if skipped { 25_000 } else { 0 },
    );
    assert_eq!(evm.state_mut().account(&authority.address)?.nonce(), 1);
    Ok(())
}

#[test_matrix([0, 1], [InstrStop::Stop, InstrStop::Revert, InstrStop::InvalidFEOpcode])]
fn intrinsic_authorization_accounting_refunds_only_the_stale_tuple(
    nonce: u64,
    stop: InstrStop,
) -> eyre::Result<()> {
    let signer = PrivateKeySigner::random();
    let mut evm = evm(250_000);
    assert!(!evm.version().features.contains(EvmFeatures::EIP2780));
    assert_eq!(
        evm.version().gas_params[evm2::version::GasId::TxEip7702AuthRefund],
        0
    );
    if nonce != 0 {
        evm.overlay_db_mut()
            .insert_account_info(&signer.address(), AccountInfo::default().with_nonce(nonce));
    }
    install(&mut evm, CONTRACT, authorization_exit_code(stop));
    // The first tuple creates a delegation, the second repeats it, the third clears it,
    // and the stale tuple must neither restore code nor increment the nonce.
    let mut authorizations = Vec::new();
    for (nonce, address) in [
        (nonce, CONTRACT),
        (nonce + 1, CONTRACT),
        (nonce + 2, Address::ZERO),
        (99, CONTRACT),
    ] {
        let auth = Authorization {
            chain_id: U256::ONE,
            address,
            nonce,
        };
        let signature = signer.sign_hash_sync(&auth.signature_hash())?;
        authorizations.push(auth.into_signed(signature));
    }
    let tx = TxEip7702 {
        chain_id: 1,
        nonce: 1,
        gas_limit: 2_000_000,
        to: CONTRACT,
        authorization_list: authorizations,
        ..Default::default()
    };
    let tx = TempoTxEnvelope::Eip7702(Signed::new_unhashed(
        tx,
        alloy_primitives::Signature::test_signature(),
    ));
    let result = evm.transact_commit(Recovered::new_unchecked(tx, CALLER).into())?;
    assert_eq!(result.stop, stop);
    assert_eq!(result.status, stop == InstrStop::Stop);
    let state_gas = 3 * 237_500 + if nonce == 0 { 225_000 } else { 0 };
    let execution_gas = if stop.is_halt() {
        250_000
    } else {
        71_004 + if nonce == 0 { 25_000 } else { 0 }
    };
    assert_authorization_gas(&result, state_gas, execution_gas, 0);
    let mut account = evm.state_mut().account(&signer.address())?;
    assert_eq!(account.nonce(), nonce + 3);
    assert!(account.load_code()?.is_empty());
    Ok(())
}

#[test_matrix([0, 1], [InstrStop::Stop, InstrStop::Revert, InstrStop::InvalidFEOpcode])]
fn previous_fork_authorizations_keep_stock_accounting(
    nonce: u64,
    stop: InstrStop,
) -> eyre::Result<()> {
    let signer = PrivateKeySigner::random();
    let mut evm = evm_with_spec(TempoHardfork::T16, 1_000_000);
    if nonce != 0 {
        evm.overlay_db_mut()
            .insert_account_info(&signer.address(), AccountInfo::default().with_nonce(nonce));
    }
    install(&mut evm, CONTRACT, authorization_exit_code(stop));
    let result = evm.transact_commit(authorization_tx(&signer, nonce, CONTRACT, 1_000_000)?)?;
    assert_eq!(result.stop, stop);
    assert_eq!(result.status, stop == InstrStop::Stop);
    assert_eq!(result.state_gas_spent, 0);
    assert_eq!(result.refunded, 0);
    assert_eq!(
        result.total_gas_spent,
        if stop.is_halt() {
            1_000_000
        } else {
            33_504 + if nonce == 0 { 250_000 } else { 0 }
        }
    );
    let mut account = evm.state_mut().account(&signer.address())?;
    assert_eq!(account.nonce(), nonce + 1);
    assert_eq!(account.load_code()?.eip7702_address(), Some(CONTRACT));
    Ok(())
}

fn authorization_exit_code(stop: InstrStop) -> Bytecode {
    Bytecode::new_raw(match stop {
        InstrStop::Stop => bytes!("5f5f00"),
        InstrStop::Revert => bytes!("5f5ffd"),
        InstrStop::InvalidFEOpcode => bytes!("5f5ffe"),
        InstrStop::OutOfGas => bytes!("5b5f56"),
        _ => panic!("unexpected authorization test exit"),
    })
}

fn authorization_tx(
    signer: &PrivateKeySigner,
    nonce: u64,
    to: Address,
    gas_limit: u64,
) -> eyre::Result<TempoTxEnv> {
    let auth = Authorization {
        chain_id: U256::ONE,
        address: CONTRACT,
        nonce,
    };
    let signature = signer.sign_hash_sync(&auth.signature_hash())?;
    let tx = TxEip7702 {
        chain_id: 1,
        nonce: 1,
        gas_limit,
        to,
        authorization_list: vec![auth.into_signed(signature)],
        ..Default::default()
    };
    let tx = TempoTxEnvelope::Eip7702(Signed::new_unhashed(
        tx,
        alloy_primitives::Signature::test_signature(),
    ));
    Ok(Recovered::new_unchecked(tx, CALLER).into())
}

#[test]
fn execution_oog_keeps_delegations_and_intrinsic_state_gas() -> eyre::Result<()> {
    let signer = PrivateKeySigner::random();
    let mut evm = evm(48_700);
    evm.overlay_db_mut()
        .insert_account_info(&signer.address(), AccountInfo::default().with_nonce(1));
    install(&mut evm, CONTRACT, Bytecode::new_raw(bytes!("5b5f56")));
    let result = evm.transact_commit(authorization_tx(&signer, 1, signer.address(), 1_000_000)?)?;
    assert_eq!(result.stop, InstrStop::OutOfGas);
    assert!(!result.status);
    assert_authorization_gas(&result, 237_500, 48_700, 0);
    let mut account = evm.state_mut().account(&signer.address())?;
    assert_eq!(account.nonce(), 2);
    assert_eq!(account.load_code()?.eip7702_address(), Some(CONTRACT));
    Ok(())
}

struct AuthorizationFrameInspector {
    panic: bool,
    calls: usize,
}

impl Inspector<TempoEvmTypes> for AuthorizationFrameInspector {
    fn initialize_interp(&mut self, interp: &mut Interpreter<'_, '_, TempoEvmTypes>) {
        self.calls += 1;
        assert_eq!(interp.host().tx_refunded(0), 0);
        assert_eq!(interp.host().tx_env().origin, CALLER);
        assert_eq!(interp.host().tx_env().chain_id, U256::ONE);
        assert_eq!(interp.gas().limit(), 66_500);
        assert_eq!(interp.gas().reservoir(), 662_500);
        assert!(!self.panic, "authorization inspector panic");
    }
}

#[test]
fn intrinsic_authorization_inspection_cleans_refunds_on_unwind() -> eyre::Result<()> {
    let signer = PrivateKeySigner::random();
    let mut evm = evm(100_000);
    evm.overlay_db_mut()
        .insert_account_info(&signer.address(), AccountInfo::default().with_nonce(1));
    install(&mut evm, CONTRACT, Bytecode::new_raw(bytes!("00")));
    let tx = authorization_tx(&signer, 1, CONTRACT, 1_000_000)?;
    let recovered = Recovered::new_unchecked(tx, CALLER);
    let mut inspector = AuthorizationFrameInspector {
        panic: true,
        calls: 0,
    };
    let panic = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        match evm.transact_with_inspector(&recovered, &mut inspector) {
            Ok(_) => panic!("inspector did not panic"),
            Err(error) => panic!("transaction failed before inspection: {error}"),
        }
    }));
    assert!(panic.is_err());
    assert_eq!(inspector.calls, 1);
    assert_eq!(evm.tx_refunded(0), 0);
    inspector.panic = false;
    let result = evm
        .transact_with_inspector(&recovered, &mut inspector)?
        .commit();
    assert_eq!(inspector.calls, 2);
    assert_eq!(result.stop, InstrStop::Stop);
    assert_authorization_gas(&result, 237_500, 33_500, 0);
    assert_eq!(evm.tx_refunded(0), 0);
    Ok(())
}

fn signed_authorization(
    signer: &PrivateKeySigner,
    chain_id: u64,
    nonce: u64,
    address: Address,
) -> eyre::Result<SignedAuthorization> {
    let auth = Authorization {
        chain_id: U256::from(chain_id),
        address,
        nonce,
    };
    let signature = signer.sign_hash_sync(&auth.signature_hash())?;
    Ok(auth.into_signed(signature))
}

fn authorization_list_tx(
    aa: bool,
    authorizations: Vec<SignedAuthorization>,
    nonce: u64,
    gas_limit: u64,
) -> TempoTxEnv {
    let signature = alloy_primitives::Signature::test_signature();
    let tx = if aa {
        let mut builder = TxBuilder::new()
            .nonce(nonce)
            .call(CONTRACT, &[])
            .gas_limit(gas_limit);
        for auth in authorizations {
            let signature = TempoSignature::Primitive(PrimitiveSignature::Secp256k1(
                auth.signature()
                    .expect("test authorization has valid parity"),
            ));
            builder = builder.authorization(TempoSignedAuthorization::new_unchecked(
                auth.strip_signature(),
                signature,
            ));
        }
        TempoTxEnvelope::AA(builder.build().into_signed(TempoSignature::Primitive(
            PrimitiveSignature::Secp256k1(signature),
        )))
    } else {
        TempoTxEnvelope::Eip7702(Signed::new_unhashed(
            TxEip7702 {
                chain_id: 1,
                nonce,
                gas_limit,
                to: CONTRACT,
                authorization_list: authorizations,
                ..Default::default()
            },
            signature,
        ))
    };
    Recovered::new_unchecked(tx, CALLER).into()
}

#[test_matrix([false, true], [0, 1])]
fn transaction_total_gas_cap_boundaries(aa: bool, above_cap: u64) -> eyre::Result<()> {
    let cap = u64::from(u32::MAX);
    let mut evm = evm(100_000);
    let signer = PrivateKeySigner::random();
    let auth = signed_authorization(&signer, 1, 0, CONTRACT)?;
    install(&mut evm, CONTRACT, authorization_exit_code(InstrStop::Stop));
    let gas_limit = cap + above_cap;
    let result = evm.transact_commit(authorization_list_tx(aa, vec![auth], 1, gas_limit));
    if above_cap == 0 {
        let result = result?;
        assert!(result.status);
        assert_eq!(result.stop, InstrStop::Stop);
        assert_eq!(evm.state_mut().account(&CALLER)?.nonce(), 2);
    } else {
        assert!(matches!(
            result,
            Err(evm2::registry::HandlerError::TxGasLimitGreaterThanCap {
                gas_limit: actual_limit,
                cap: actual_cap,
            }) if actual_limit == gas_limit && actual_cap == cap
        ));
        assert_eq!(evm.state_mut().account(&CALLER)?.nonce(), 1);
    }
    Ok(())
}

#[track_caller]
fn assert_authorization_gas(
    result: &TxResult<TempoEvmTypes>,
    state: u64,
    net_execution: u64,
    refund: u64,
) {
    assert_eq!(result.state_gas_spent, state);
    assert_eq!(result.refunded, refund);
    assert_eq!(result.execution_gas_used_after_refund(), net_execution);
    assert_eq!(result.total_gas_spent, state + net_execution + refund);
    assert_eq!(result.tx_gas_used(), state + net_execution);
    assert_eq!(result.floor_gas, 21_000);
}

#[test_matrix([false, true], [0, 1])]
fn skipped_chain_id_keeps_only_base_execution_gas(aa: bool, nonce: u64) -> eyre::Result<()> {
    let signer = PrivateKeySigner::random();
    let mut evm = evm(100_000);
    evm.overlay_db_mut()
        .insert_account_info(&signer.address(), AccountInfo::default().with_nonce(nonce));
    install(&mut evm, CONTRACT, authorization_exit_code(InstrStop::Stop));
    let auth = signed_authorization(&signer, 2, nonce, CONTRACT)?;
    let result = evm.transact_commit(authorization_list_tx(aa, vec![auth], 1, 1_000_000))?;
    assert_eq!(result.stop, InstrStop::Stop);
    assert_authorization_gas(&result, 0, 33_504, if nonce == 0 { 25_000 } else { 0 });
    let mut account = evm.state_mut().account(&signer.address())?;
    assert_eq!(account.nonce(), nonce);
    assert!(account.load_code()?.is_empty());
    Ok(())
}

#[test_matrix([false, true], [0, 1])]
fn skipped_invalid_signature_keeps_only_base_execution_gas(
    aa: bool,
    nonce: u64,
) -> eyre::Result<()> {
    let mut evm = evm(100_000);
    install(&mut evm, CONTRACT, authorization_exit_code(InstrStop::Stop));
    // Zero r/s cannot recover an authority; a random well-formed signature could.
    let auth = SignedAuthorization::new_unchecked(
        Authorization {
            chain_id: U256::ONE,
            address: CONTRACT,
            nonce,
        },
        0,
        U256::ZERO,
        U256::ZERO,
    );
    assert!(auth.recover_authority().is_err());
    let result = evm.transact_commit(authorization_list_tx(aa, vec![auth], 1, 1_000_000))?;
    assert_eq!(result.stop, InstrStop::Stop);
    assert_authorization_gas(&result, 0, 33_504, if nonce == 0 { 25_000 } else { 0 });
    Ok(())
}

#[test_matrix([false, true])]
fn skipped_max_nonce_refunds_one_state_charge(aa: bool) -> eyre::Result<()> {
    let signer = PrivateKeySigner::random();
    let mut evm = evm(100_000);
    evm.overlay_db_mut().insert_account_info(
        &signer.address(),
        AccountInfo::default().with_nonce(u64::MAX),
    );
    install(&mut evm, CONTRACT, authorization_exit_code(InstrStop::Stop));
    let auth = signed_authorization(&signer, 1, u64::MAX, CONTRACT)?;
    let result = evm.transact_commit(authorization_list_tx(aa, vec![auth], 1, 1_000_000))?;
    assert_eq!(result.stop, InstrStop::Stop);
    assert_authorization_gas(&result, 0, 33_504, 0);
    let mut account = evm.state_mut().account(&signer.address())?;
    assert_eq!(account.nonce(), u64::MAX);
    assert!(account.load_code()?.is_empty());
    Ok(())
}

#[test_matrix([false, true], [0, 1], [false, true])]
fn skipped_code_or_nonce_refunds_use_encoded_nonce(
    aa: bool,
    nonce: u64,
    nondelegation_code: bool,
) -> eyre::Result<()> {
    let signer = PrivateKeySigner::random();
    let mut evm = evm(100_000);
    let stored_nonce = nonce + u64::from(!nondelegation_code);
    let code = if nondelegation_code {
        Bytecode::new_raw(bytes!("00"))
    } else {
        Bytecode::new_eip7702(CALLER)
    };
    evm.overlay_db_mut().insert_account_info(
        &signer.address(),
        AccountInfo::default()
            .with_nonce(stored_nonce)
            .with_code(code.clone()),
    );
    install(&mut evm, CONTRACT, authorization_exit_code(InstrStop::Stop));
    let auth = signed_authorization(&signer, 1, nonce, CONTRACT)?;
    let result = evm.transact_commit(authorization_list_tx(aa, vec![auth], 1, 1_000_000))?;
    assert_eq!(result.stop, InstrStop::Stop);
    assert_authorization_gas(&result, 0, 33_504, if nonce == 0 { 25_000 } else { 0 });
    let mut account = evm.state_mut().account(&signer.address())?;
    assert_eq!(account.nonce(), stored_nonce);
    assert_eq!(account.load_code()?, code);
    Ok(())
}

#[test_matrix([false, true], [0, 1], [false, true], [Address::ZERO, CONTRACT])]
fn applied_clear_and_redelegation_keep_all_state_charges(
    aa: bool,
    nonce: u64,
    delegated: bool,
    target: Address,
) -> eyre::Result<()> {
    let signer = PrivateKeySigner::random();
    let mut evm = evm(100_000);
    let mut account = AccountInfo::default().with_nonce(nonce);
    if delegated {
        account = account.with_code(Bytecode::new_eip7702(CONTRACT));
    }
    evm.overlay_db_mut()
        .insert_account_info(&signer.address(), account);
    install(&mut evm, CONTRACT, authorization_exit_code(InstrStop::Stop));
    // Chain zero is valid, including clearing an already-empty account.
    let auth = signed_authorization(&signer, 0, nonce, target)?;
    let result = evm.transact_commit(authorization_list_tx(aa, vec![auth], 1, 1_000_000))?;
    assert_eq!(result.stop, InstrStop::Stop);
    assert_authorization_gas(
        &result,
        237_500 + if nonce == 0 { 225_000 } else { 0 },
        33_504 + if nonce == 0 { 25_000 } else { 0 },
        0,
    );
    let mut account = evm.state_mut().account(&signer.address())?;
    assert_eq!(account.nonce(), nonce + 1);
    assert_eq!(
        account.load_code()?.eip7702_address(),
        (target != Address::ZERO).then_some(target)
    );
    Ok(())
}

#[test_matrix([false, true], [0, 1], [[0, 0, 1], [1, 0, 1], [0, 1, 2]])]
fn authorization_refunds_follow_sequential_nonce_state(
    aa: bool,
    nonce: u64,
    offsets: [u64; 3],
) -> eyre::Result<()> {
    let signer = PrivateKeySigner::random();
    let mut evm = evm(200_000);
    evm.overlay_db_mut()
        .insert_account_info(&signer.address(), AccountInfo::default().with_nonce(nonce));
    install(&mut evm, CONTRACT, authorization_exit_code(InstrStop::Stop));
    let authorizations = offsets
        .map(|offset| signed_authorization(&signer, 1, nonce + offset, CONTRACT))
        .into_iter()
        .collect::<eyre::Result<Vec<_>>>()?;
    let result = evm.transact_commit(authorization_list_tx(aa, authorizations, 1, 2_000_000))?;
    let applied = if offsets == [0, 1, 2] { 3 } else { 2 };
    let skipped_zero = nonce == 0 && offsets == [0, 0, 1];
    assert_eq!(result.stop, InstrStop::Stop);
    assert_authorization_gas(
        &result,
        applied * 237_500 + if nonce == 0 { 225_000 } else { 0 },
        58_504 + if nonce == 0 { 25_000 } else { 0 },
        if skipped_zero { 25_000 } else { 0 },
    );
    let mut account = evm.state_mut().account(&signer.address())?;
    assert_eq!(account.nonce(), nonce + applied);
    assert_eq!(account.load_code()?.eip7702_address(), Some(CONTRACT));
    Ok(())
}

#[test_matrix([false, true], [0, 1], [InstrStop::Stop, InstrStop::Revert, InstrStop::InvalidFEOpcode, InstrStop::OutOfGas])]
fn skipped_authorization_refunds_survive_every_execution_exit(
    aa: bool,
    nonce: u64,
    stop: InstrStop,
) -> eyre::Result<()> {
    let signer = PrivateKeySigner::random();
    let mut evm = evm(150_000);
    evm.overlay_db_mut()
        .insert_account_info(&signer.address(), AccountInfo::default().with_nonce(nonce));
    install(&mut evm, CONTRACT, authorization_exit_code(stop));
    let auth = signed_authorization(&signer, 1, nonce, CONTRACT)?;
    let result = evm.transact_commit(authorization_list_tx(
        aa,
        vec![auth.clone(), auth],
        1,
        2_000_000,
    ))?;
    assert_eq!(result.stop, stop);
    assert_eq!(result.status, stop == InstrStop::Stop);
    let refund = if nonce == 0 { 25_000 } else { 0 };
    assert_authorization_gas(
        &result,
        237_500 + if nonce == 0 { 225_000 } else { 0 },
        if stop.is_halt() {
            150_000 - refund
        } else {
            46_004 + if nonce == 0 { 25_000 } else { 0 }
        },
        refund,
    );
    let mut account = evm.state_mut().account(&signer.address())?;
    assert_eq!(account.nonce(), nonce + 1);
    assert_eq!(account.load_code()?.eip7702_address(), Some(CONTRACT));
    Ok(())
}

#[test]
fn skipped_authorization_refunds_reduce_block_gas_before_the_calldata_floor() -> eyre::Result<()> {
    let signer = PrivateKeySigner::random();
    let mut evm = evm(150_000);
    fund_account_with_nonce(&mut evm, signer.address(), 1);
    let stale = signed_authorization(&signer, 1, 0, CONTRACT)?;
    let applied = signed_authorization(&signer, 1, 1, CONTRACT)?;
    let tx = TxEip7702 {
        chain_id: 1,
        nonce: 1,
        gas_limit: 2_000_000,
        to: CONTRACT,
        input: vec![1; 2_000].into(),
        authorization_list: vec![stale.clone(), stale, applied],
        ..Default::default()
    };
    let tx = TempoTxEnvelope::Eip7702(Signed::new_unhashed(
        tx,
        alloy_primitives::Signature::test_signature(),
    ));
    let result = evm.transact_commit(Recovered::new_unchecked(tx, CALLER).into())?;
    assert!(result.status);
    // Net execution (90,500) falls below the floor; the fee still includes the delegation.
    assert_eq!(result.refunded, 2 * 25_000);
    assert_eq!(result.state_gas_spent, 237_500);
    assert_eq!(result.tx_gas_used(), 90_500 + 237_500);
    assert_eq!(result.floor_gas, 101_000);
    assert_eq!(result.execution_gas_used_after_refund(), 101_000);
    Ok(())
}

#[test_matrix([false, true])]
fn skipped_authorization_refund_funds_storage_in_the_same_transaction(
    aa: bool,
) -> eyre::Result<()> {
    let signer = PrivateKeySigner::random();
    let mut evm = evm(100_000);
    install(
        &mut evm,
        CONTRACT,
        Bytecode::new_raw(bytes!("600160005500")),
    );
    // The 462,500 upfront state charge consumes the entire initial reservoir. Without its
    // refund, the 245k SSTORE cannot fit into the remaining 29k execution budget.
    let auth = signed_authorization(&signer, 2, 0, CONTRACT)?;
    let result = evm.transact_commit(authorization_list_tx(aa, vec![auth], 1, 550_000))?;
    assert_eq!(result.stop, InstrStop::Stop);
    // SSTORE also pays its 100-gas base and a 2,100-gas cold storage-credit balance read.
    assert_authorization_gas(&result, STORAGE_CREDIT_VALUE, 42_806, 25_000);
    assert_eq!(
        evm.state_mut()
            .storage_slot(&CONTRACT, U256::ZERO)?
            .current(),
        U256::ONE
    );
    Ok(())
}

#[test_matrix([false, true], [550_000, 1_000_000])]
fn skipped_authorization_refund_does_not_expand_execution_cap(
    aa: bool,
    gas_limit: u64,
) -> eyre::Result<()> {
    let signer = PrivateKeySigner::random();
    let mut evm = evm(100_000);
    install(
        &mut evm,
        CONTRACT,
        Bytecode::new_raw(bytes!("5a60005260206000f3")),
    );
    let auth = signed_authorization(&signer, 2, 0, CONTRACT)?;
    let result = evm.transact_commit(authorization_list_tx(aa, vec![auth], 1, gas_limit))?;
    assert_eq!(result.stop, InstrStop::Return);
    // GAS sees the smaller of the prepaid balance and the execution cap, less its own cost.
    let available = (gas_limit - 521_000).min(100_000 - 58_500);
    assert_eq!(
        U256::from_be_slice(&result.output),
        U256::from(available - 2)
    );
    assert_authorization_gas(&result, 0, 33_517, 25_000);
    Ok(())
}

#[test_matrix([false, true])]
fn skipped_authorization_does_not_refund_the_sender_nonce_zero_charge(
    aa: bool,
) -> eyre::Result<()> {
    let signer = PrivateKeySigner::random();
    let mut evm = evm(100_000);
    fund_account_with_nonce(&mut evm, CALLER, 0);
    install(&mut evm, CONTRACT, authorization_exit_code(InstrStop::Stop));
    let auth = signed_authorization(&signer, 2, 0, CONTRACT)?;
    let result = evm.transact_commit(authorization_list_tx(aa, vec![auth], 0, 1_000_000))?;
    assert_eq!(result.stop, InstrStop::Stop);
    assert_authorization_gas(&result, 225_000, 58_504, 25_000);
    assert_eq!(evm.state_mut().account(&CALLER)?.nonce(), 1);
    Ok(())
}

#[test_matrix([false, true], [0, 1])]
fn skipped_authorization_cannot_rescue_intrinsic_admission(
    aa: bool,
    nonce: u64,
) -> eyre::Result<()> {
    let signer = PrivateKeySigner::random();
    let mut evm = evm(100_000);
    let auth = signed_authorization(&signer, 2, nonce, CONTRACT)?;
    let required = 271_000 + if nonce == 0 { 250_000 } else { 0 };
    let error = evm
        .transact_commit(authorization_list_tx(aa, vec![auth], 1, required - 1))
        .expect_err("skipped authorization still needs pessimistic intrinsic admission");
    assert!(matches!(
        error,
        evm2::registry::HandlerError::IntrinsicGasTooLow { required: actual, got }
            if actual == required && got == required - 1
    ));
    assert_eq!(evm.state_mut().account(&CALLER)?.nonce(), 1);
    Ok(())
}

#[test_matrix([false, true], [0, 1])]
fn previous_fork_skipped_authorizations_keep_stock_charges(
    aa: bool,
    nonce: u64,
) -> eyre::Result<()> {
    let signer = PrivateKeySigner::random();
    let mut evm = evm_with_spec(TempoHardfork::T16, 1_000_000);
    install(&mut evm, CONTRACT, authorization_exit_code(InstrStop::Stop));
    let auth = signed_authorization(&signer, 2, nonce, CONTRACT)?;
    let result = evm.transact_commit(authorization_list_tx(aa, vec![auth], 1, 1_000_000))?;
    assert_eq!(result.stop, InstrStop::Stop);
    assert_authorization_gas(&result, 0, 33_504 + if nonce == 0 { 250_000 } else { 0 }, 0);
    assert_eq!(evm.state_mut().account(&signer.address())?.nonce(), 0);
    Ok(())
}

#[test_matrix([false, true])]
fn skipped_authorization_refund_does_not_leak_to_the_next_transaction(
    aa: bool,
) -> eyre::Result<()> {
    let signer = PrivateKeySigner::random();
    let mut evm = evm(100_000);
    evm.overlay_db_mut()
        .insert_account_info(&signer.address(), AccountInfo::default().with_nonce(1));
    install(&mut evm, CONTRACT, authorization_exit_code(InstrStop::Stop));
    let skipped = signed_authorization(&signer, 2, 0, CONTRACT)?;
    let result = evm.transact_commit(authorization_list_tx(aa, vec![skipped], 1, 1_000_000))?;
    assert_eq!(result.stop, InstrStop::Stop);
    assert_authorization_gas(&result, 0, 33_504, 25_000);
    let applied = signed_authorization(&signer, 1, 1, CONTRACT)?;
    let result = evm.transact_commit(authorization_list_tx(aa, vec![applied], 2, 1_000_000))?;
    assert_eq!(result.stop, InstrStop::Stop);
    assert_authorization_gas(&result, 237_500, 33_504, 0);
    assert_eq!(evm.state_mut().account(&signer.address())?.nonce(), 2);
    Ok(())
}

#[test_matrix([false, true], [0, 1])]
fn previous_fork_with_eip8037_does_not_refund_skipped_authorization_state(
    aa: bool,
    nonce: u64,
) -> eyre::Result<()> {
    let signer = PrivateKeySigner::random();
    let mut evm = evm(100_000);
    // Keep the T17 gas schedule and feature flags while selecting the previous Tempo fork.
    // EIP8037 alone must not activate the skipped-authorization refund policy.
    let version = *evm.version();
    assert!(version.features.contains(EvmFeatures::EIP8037));
    let precompiles = tempo_precompiles::TempoPrecompiles::<TempoEvmTypes>::new(
        TempoHardfork::T16,
        evm.ext().actions.clone(),
        evm.ext().non_creditable_slots.clone(),
    );
    evm.set_execution_config(
        ExecutionConfig::for_spec_and_version(TempoHardfork::T16, version),
        TempoHardfork::T16,
        tempo_tx_registry(SpecId::OSAKA),
        precompiles,
    );
    install(&mut evm, CONTRACT, authorization_exit_code(InstrStop::Stop));
    let auth = signed_authorization(&signer, 2, nonce, CONTRACT)?;
    let result = evm.transact_commit(authorization_list_tx(aa, vec![auth], 1, 1_000_000))?;
    assert_eq!(result.stop, InstrStop::Stop);
    assert_authorization_gas(
        &result,
        237_500 + if nonce == 0 { 225_000 } else { 0 },
        33_504 + if nonce == 0 { 25_000 } else { 0 },
        0,
    );
    let mut account = evm.state_mut().account(&signer.address())?;
    assert_eq!(account.nonce(), 0);
    assert!(account.load_code()?.is_empty());
    Ok(())
}

#[test_matrix([false, true], [0, 1])]
fn skipped_authorization_refunds_reduce_the_payers_token_debit(
    aa: bool,
    nonce: u64,
) -> eyre::Result<()> {
    let signer = PrivateKeySigner::random();
    let (mut evm, payer, tokens) =
        create_fee_fallback_evm(TempoHardfork::T17, [2_000_000, 3_000_000], 0)?;
    fund_account_with_nonce(&mut evm, payer, 1);
    install(&mut evm, CONTRACT, authorization_exit_code(InstrStop::Stop));
    let auth = signed_authorization(&signer, 2, nonce, CONTRACT)?;
    let signature = alloy_primitives::Signature::test_signature();
    let tx = if aa {
        let authorization = TempoSignedAuthorization::new_unchecked(
            auth.inner().clone(),
            TempoSignature::Primitive(PrimitiveSignature::Secp256k1(auth.signature()?)),
        );
        TempoTxEnvelope::AA(
            TxBuilder::new()
                .nonce(1)
                .call(CONTRACT, &[])
                .authorization(authorization)
                .gas_limit(1_000_000)
                .with_max_fee_per_gas(FEE_FALLBACK_GAS_PRICE)
                .with_max_priority_fee_per_gas(FEE_FALLBACK_GAS_PRICE)
                .build()
                .into_signed(TempoSignature::Primitive(PrimitiveSignature::Secp256k1(
                    signature,
                ))),
        )
    } else {
        TempoTxEnvelope::Eip7702(Signed::new_unhashed(
            TxEip7702 {
                chain_id: 1,
                nonce: 1,
                gas_limit: 1_000_000,
                max_fee_per_gas: FEE_FALLBACK_GAS_PRICE,
                max_priority_fee_per_gas: FEE_FALLBACK_GAS_PRICE,
                to: CONTRACT,
                authorization_list: vec![auth],
                ..Default::default()
            },
            signature,
        ))
    };
    let result = evm.transact_commit(Recovered::new_unchecked(tx, payer).into())?;
    assert_eq!(result.stop, InstrStop::Stop);
    assert_authorization_gas(&result, 0, 33_504, if nonce == 0 { 25_000 } else { 0 });
    // The fixture prices one gas at one TIP-20 base unit and prepays the full 1m gas limit.
    assert_fee_fallback_balances(
        &mut evm,
        payer,
        tokens,
        [2_000_000 - result.tx_gas_used(), 3_000_000],
    )?;
    Ok(())
}

#[test_matrix([0, 1])]
fn skipped_aa_keychain_authorization_keeps_signature_cost(nonce: u64) -> eyre::Result<()> {
    let signer = PrivateKeySigner::random();
    let mut evm = evm(100_000);
    evm.overlay_db_mut()
        .insert_account_info(&signer.address(), AccountInfo::default().with_nonce(nonce));
    install(&mut evm, CONTRACT, authorization_exit_code(InstrStop::Stop));
    let auth = Authorization {
        chain_id: U256::ONE,
        address: CONTRACT,
        nonce,
    };
    let signature = signer.sign_hash_sync(&KeychainSignature::signing_hash(
        auth.signature_hash(),
        signer.address(),
    ))?;
    let auth = TempoSignedAuthorization::new_unchecked(
        auth,
        TempoSignature::Keychain(KeychainSignature::new(
            signer.address(),
            PrimitiveSignature::Secp256k1(signature),
        )),
    );
    let signed = TxBuilder::new()
        .nonce(1)
        .call(CONTRACT, &[])
        .authorization(auth)
        .gas_limit(1_000_000)
        .build()
        .into_signed(TempoSignature::Primitive(PrimitiveSignature::Secp256k1(
            alloy_primitives::Signature::test_signature(),
        )));
    let result =
        evm.transact_commit(Recovered::new_unchecked(TempoTxEnvelope::AA(signed), CALLER).into())?;
    assert_eq!(result.stop, InstrStop::Stop);
    // The skipped keychain entry still prepays its 3k signature-validation overhead.
    assert_authorization_gas(&result, 0, 36_504, if nonce == 0 { 25_000 } else { 0 });
    let mut account = evm.state_mut().account(&signer.address())?;
    assert_eq!(account.nonce(), nonce);
    assert!(account.load_code()?.is_empty());
    Ok(())
}
