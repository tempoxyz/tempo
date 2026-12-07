//! Worst-case gas/s of a Solidity contract calling the signature verifier precompile in a loop.
//!
//! Each transaction calls [`SignatureVerifierLoop.run`](contracts/SignatureVerifierLoop.sol) with
//! the transaction gas limit cap, which calls `ISignatureVerifier.verify` with one signature until
//! the gas runs out. SLH-DSA-SHAKE-128s (TIP-1190) cases run on T15 and are compared with the
//! secp256k1 baseline. Criterion's element throughput is gas: `elem/s` reads as gas/s.

#[expect(dead_code)]
mod common;

use alloy_consensus::transaction::Recovered;
use alloy_primitives::{Address, B256, Bytes, U256, hex};
use alloy_signer::SignerSync;
use alloy_signer_local::PrivateKeySigner;
use alloy_sol_types::{SolCall, sol};
use common::{
    DEFAULT_BLOCK_TIMESTAMP, bench_evm, execute_txs, fixture_from_seeded_db, seeded_db, sign_call,
    txgen_signers,
};
use criterion::{BatchSize, Criterion, Throughput, criterion_group, criterion_main};
use evm2::{
    bytecode::Bytecode,
    evm::{AccountInfo, InMemoryDB},
};
use std::{hint::black_box, sync::Arc};
use tempo_chainspec::{TempoChainSpec, hardfork::TempoHardfork};
use tempo_contracts::precompiles::ITIP20;
use tempo_evm::TempoEvmConfig;
use tempo_precompiles::{
    PATH_USD_ADDRESS,
    error::TempoPrecompileError,
    nonce::NonceManager,
    storage::StorageCtx,
    tip_fee_manager::TipFeeManager,
    tip20::{ISSUER_ROLE, TIP20Token},
    tip20_factory::TIP20Factory,
    tip403_registry::TIP403Registry,
};
use tempo_primitives::{
    TempoTxEnvelope,
    crypto::{SlhDsaPayload, derive_slh_dsa_128s_address, slh_dsa_test_utils},
    transaction::tt_signature::{PrimitiveSignature, SlhDsa128sSignature},
};

#[cfg(not(target_env = "msvc"))]
#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

sol! {
    function run(address signer, bytes32 hash, bytes signature, bool expected, uint256 reserve)
        external
        view
        returns (uint256 calls);
}

/// Address of the [`SignatureVerifierLoop`](contracts/SignatureVerifierLoop.sol) contract.
const LOOP_ADDRESS: Address = Address::repeat_byte(0x5c);

/// Runtime bytecode of `SignatureVerifierLoop`.
const LOOP_RUNTIME_HEX: &str = include_str!("contracts/SignatureVerifierLoop.bin-runtime");

/// Transactions per benchmark iteration, each with the transaction gas limit cap.
const TX_COUNT: usize = 4;

const FEE_TOKEN_MINT_AMOUNT: u128 = 1_000_000_000_000_000_000;

struct Case {
    name: &'static str,
    hardfork: TempoHardfork,
    signer: Address,
    hash: B256,
    signature: Bytes,
    expected: bool,
    /// Gas left at which the loop stops, above one call's cost so the last call can't run out.
    reserve: u64,
}

fn slh_dsa_signature(seed: u8, hash: B256) -> (Address, Bytes) {
    let key = slh_dsa_test_utils::signing_key(seed);
    let public_key = slh_dsa_test_utils::public_key(&key);
    let signature = PrimitiveSignature::SlhDsa128s(SlhDsa128sSignature {
        public_key,
        signature: slh_dsa_test_utils::sign(&key, &SlhDsaPayload::message(hash)).into(),
    });
    (
        derive_slh_dsa_128s_address(&public_key),
        signature.to_bytes(),
    )
}

fn cases() -> Vec<Case> {
    let hash = B256::repeat_byte(0xa5);
    let (slh_signer, slh_signature) = slh_dsa_signature(7, hash);
    // The same signature over another hash: it parses and runs the full verification, then
    // fails to recover.
    let wrong_hash = B256::repeat_byte(0x5a);
    let secp = PrivateKeySigner::from_bytes(&B256::repeat_byte(0x11)).unwrap();
    let secp_signature = Bytes::from(secp.sign_hash_sync(&hash).unwrap().as_bytes().to_vec());

    vec![
        Case {
            name: "slh_dsa_128s_verify_valid",
            hardfork: TempoHardfork::T15,
            signer: slh_signer,
            hash,
            signature: slh_signature.clone(),
            expected: true,
            reserve: 1_000_000,
        },
        Case {
            name: "slh_dsa_128s_verify_invalid",
            hardfork: TempoHardfork::T15,
            signer: slh_signer,
            hash: wrong_hash,
            signature: slh_signature,
            expected: false,
            reserve: 1_000_000,
        },
        Case {
            name: "secp256k1_verify_valid",
            hardfork: TempoHardfork::T15,
            signer: secp.address(),
            hash,
            signature: secp_signature,
            expected: true,
            reserve: 50_000,
        },
    ]
}

fn seed_db(senders: &[Address], hardfork: TempoHardfork) -> InMemoryDB {
    let mut evm = bench_evm(InMemoryDB::default(), hardfork, DEFAULT_BLOCK_TIMESTAMP);
    let admin = senders[0];
    StorageCtx::enter_evm(&mut evm, || {
        TIP403Registry::new().initialize()?;
        TIP20Factory::new().initialize()?;
        TIP20Factory::new().create_token_reserved_address(
            PATH_USD_ADDRESS,
            "pathUSD",
            "pathUSD",
            "USD",
            Address::ZERO,
            admin,
        )?;
        let mut token = TIP20Token::from_address(PATH_USD_ADDRESS)?;
        token.grant_role_internal(admin, ISSUER_ROLE)?;
        for sender in senders {
            token.mint(
                admin,
                ITIP20::mintCall {
                    to: *sender,
                    amount: U256::from(FEE_TOKEN_MINT_AMOUNT),
                },
            )?;
        }
        TipFeeManager::new().initialize()?;
        NonceManager::new().initialize()?;
        Ok::<(), TempoPrecompileError>(())
    })
    .expect("failed to seed signature verifier benchmark state");
    evm.state_mut().commit_transaction();
    evm.state_mut().clear_transaction_state();

    let mut db = seeded_db(&evm);
    let code = hex::decode(LOOP_RUNTIME_HEX.trim()).expect("invalid loop bytecode hex");
    db.insert_account_info(
        &LOOP_ADDRESS,
        AccountInfo::default().with_code(Bytecode::new_raw(code.into())),
    );
    db
}

fn signature_verifier_execution(c: &mut Criterion) {
    let config = TempoEvmConfig::new(Arc::new(TempoChainSpec::moderato()));
    let senders = txgen_signers(TX_COUNT);
    let sender_addresses: Vec<_> = senders.iter().map(|signer| signer.address()).collect();

    let mut group = c.benchmark_group("signature_verifier_execution");
    group.sample_size(10);
    for case in cases() {
        let gas_limit = case
            .hardfork
            .tx_gas_limit_cap()
            .expect("hardfork has a transaction gas limit cap");
        let input = Bytes::from(
            runCall {
                signer: case.signer,
                hash: case.hash,
                signature: case.signature.clone(),
                expected: case.expected,
                reserve: U256::from(case.reserve),
            }
            .abi_encode(),
        );
        let txs: Vec<Recovered<TempoTxEnvelope>> = senders
            .iter()
            .map(|sender| sign_call(sender, LOOP_ADDRESS, input.clone(), gas_limit))
            .collect();
        let fixture = fixture_from_seeded_db(seed_db(&sender_addresses, case.hardfork))
            .with_transactions(&txs);

        // Warm up the cache, and measure the gas of one iteration.
        let stats = execute_txs(
            &config,
            fixture.prewarm_state_db(),
            &txs,
            DEFAULT_BLOCK_TIMESTAMP,
            case.hardfork,
        );
        eprintln!(
            "{}: {} txs, {} gas per iteration",
            case.name, stats.txs, stats.gas_used
        );
        group.throughput(Throughput::Elements(stats.gas_used));
        group.bench_function(case.name, |b| {
            b.iter_batched(
                || fixture.state_db(),
                |db| {
                    let stats =
                        execute_txs(&config, db, &txs, DEFAULT_BLOCK_TIMESTAMP, case.hardfork);
                    black_box(stats.gas_used);
                },
                BatchSize::SmallInput,
            )
        });
    }
    group.finish();
}

criterion_group!(benches, signature_verifier_execution);
criterion_main!(benches);
