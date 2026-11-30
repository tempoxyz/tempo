//! A single 16M-execution-gas transaction loading distinct accounts and 256 KiB code.
//!
//! Access-listed cases are database-cold but protocol-warm; 2400 intrinsic + 100 opcode
//! gas permits more loads than the 2600-gas protocol-cold cases. State is synthetic: the
//! unchanged 200 regular gas/byte deposit charge prevents deploying 256 KiB under T17 caps.
//!
//! Run with `cargo bench -p tempo-evm --profile release --bench
//! cold_code_loading`. `TEMPO_COLD_CODE_SAMPLES` controls repetitions (default: 5).
//! Every repetition has fresh EVM/account/code caches. The backing store is an in-memory
//! map of raw bytes, not MDBX or a cold disk: timed reads copy raw bytes and construct
//! fresh Bytecode objects, so neither shared hashes nor previously analyzed code hide work.

use alloy_consensus::{SignableTransaction, TxEip2930, transaction::Recovered};
use alloy_eips::eip2930::AccessListItem;
use alloy_primitives::{
    Address, B256, Bytes, U256, keccak256,
    map::{AddressMap, B256Map},
};
use alloy_signer::SignerSync;
use alloy_signer_local::PrivateKeySigner;
use evm2::{
    EvmFeatures,
    bytecode::Bytecode,
    evm::{AccountInfo, Database, Db},
    interpreter::{Word, op},
    version::GasId,
};
use reth_evm::BlockExecutorFactory;
use std::{convert::Infallible, hint::black_box, time::Instant};
use tempo_chainspec::TempoHardfork;
use tempo_evm::{TempoBlockEnv, TempoEvmConfig, TempoEvmEnv, TempoTxEnv, tempo_execution_config};
use tempo_primitives::TempoTxEnvelope;

#[cfg(not(target_env = "msvc"))]
#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

const GAS_LIMIT: u64 = 16_000_000;
const CODE_SIZE: usize = TempoHardfork::T17.max_code_size();
const DRIVER: Address = Address::repeat_byte(0x72);
const INTRINSIC_GAS: u64 = 21_000;

struct RawDb {
    accounts: AddressMap<AccountInfo>,
    contracts: B256Map<Bytes>,
    driver_hash: B256,
    caller: Address,
    target_accounts: usize,
    target_codes: usize,
    code_bytes: usize,
}

impl Database for RawDb {
    type Error = Infallible;

    fn get_account(&mut self, address: &Address) -> Result<Option<AccountInfo>, Self::Error> {
        let account = self.accounts.get(address);
        if account.is_some() && address != &self.caller && address != &DRIVER {
            self.target_accounts += 1;
        }
        Ok(account.cloned())
    }

    fn get_code_by_hash(&mut self, hash: &B256) -> Result<Bytecode, Self::Error> {
        let raw = self
            .contracts
            .get(hash)
            .expect("all fixture code hashes exist");
        if hash != &self.driver_hash {
            assert_eq!(raw.len(), CODE_SIZE);
            self.target_codes += 1;
            self.code_bytes += raw.len();
        }
        // Model a provider materializing owned raw code, not an Arc clone of analyzed code.
        Ok(Bytecode::new_legacy(Bytes::copy_from_slice(raw)))
    }

    fn get_storage(&mut self, _address: &Address, _key: &Word) -> Result<Word, Self::Error> {
        Ok(Word::ZERO)
    }

    fn get_block_hash(&mut self, _number: &Word) -> Result<B256, Self::Error> {
        panic!("the workload never requests block hashes")
    }
}

fn main() {
    let samples: usize = std::env::var("TEMPO_COLD_CODE_SAMPLES")
        .map(|value| value.parse().expect("sample count is an integer"))
        .unwrap_or(5);
    assert!(samples > 0);
    let signer = PrivateKeySigner::from_bytes(&B256::with_last_byte(1))
        .expect("valid benchmark private key");
    let caller = signer.address();
    let config = TempoEvmConfig::moderato();
    let mut version = *tempo_execution_config(TempoHardfork::T17, 1).version();
    version
        .features
        .remove(EvmFeatures::BALANCE_CHECK | EvmFeatures::BALANCE_TOP_UP);
    assert!(version.feature(EvmFeatures::EIP8037));
    assert_eq!(version.max_code_size, CODE_SIZE);
    let cold_cost = u64::from(version.gas_params[GasId::ColdAccountAdditionalCost]) + 100;
    assert_eq!(cold_cost, 2_600);
    println!("T17 TIP1016; gas_limit={GAS_LIMIT}; max_code_size={CODE_SIZE}; samples={samples}");
    println!("Backing: raw in-memory maps, fresh owned Bytecode per read; NOT disk/MDBX latency");

    // BALANCE is the account-only control. EXTCODESIZE maximizes full-code bytes per gas.
    // STATICCALL trades a few targets for whole-code jump analysis, despite entering at STOP.
    for (name, opcode, payload, access_listed) in [
        ("balance", op::BALANCE, op::STOP, false),
        ("extcodesize_zero", op::EXTCODESIZE, op::STOP, false),
        ("extcodesize_push1", op::EXTCODESIZE, op::PUSH1, false),
        ("staticcall_jumpdest", op::STATICCALL, op::JUMPDEST, false),
        ("staticcall_push1", op::STATICCALL, op::PUSH1, false),
        (
            "access_list_extcodesize_push1",
            op::EXTCODESIZE,
            op::PUSH1,
            true,
        ),
        (
            "access_list_staticcall_push1",
            op::STATICCALL,
            op::PUSH1,
            true,
        ),
    ] {
        // GAS produces distinct addresses for 2 gas instead of PUSH's 3. Leave the final
        // results on the stack rather than POP them; STATICCALL needs five spare stack slots.
        let retained = if opcode == op::STATICCALL { 1019 } else { 1024 };
        let access_cost = if access_listed {
            2_400 + 100
        } else {
            cold_cost
        };
        let per_target = access_cost + 4 + if opcode == op::STATICCALL { 10 } else { 0 };
        let count = usize::try_from((GAS_LIMIT - INTRINSIC_GAS + retained * 2) / per_target)
            .expect("target count fits usize");
        let retained = usize::try_from(retained).expect("stack bound fits usize");
        let access_intrinsic = if access_listed {
            u64::try_from(count).expect("count fits u64") * 2_400
        } else {
            0
        };
        let mut access_list = Vec::new();
        let mut driver = Vec::new();
        let mut db = RawDb {
            accounts: AddressMap::default(),
            contracts: B256Map::default(),
            driver_hash: B256::ZERO,
            caller,
            target_accounts: 0,
            target_codes: 0,
            code_bytes: 0,
        };
        for index in 0..count {
            let previous_retained = index.saturating_sub(count - retained);
            let spent = u64::try_from(index).expect("index fits u64")
                * (per_target - if access_listed { 2_400 } else { 0 })
                - u64::try_from(previous_retained).expect("retained count fits u64") * 2;
            let target = GAS_LIMIT
                - INTRINSIC_GAS
                - access_intrinsic
                - spent
                - if opcode == op::STATICCALL { 8 } else { 0 }
                - 2;
            let address = Address::from_word(U256::from(target).into());
            if access_listed {
                access_list.push(AccessListItem {
                    address,
                    storage_keys: Vec::new(),
                });
            }
            let mut raw = vec![payload; CODE_SIZE];
            raw[0] = op::STOP;
            // Unreachable unique bytes prevent shared-code cache hits. A zero trailer avoids
            // Bytecode's optional padding realloc, while keeping the deployed size exactly 256 KiB.
            raw[CODE_SIZE - 41..CODE_SIZE - 33]
                .copy_from_slice(&u64::try_from(index).expect("index fits u64").to_be_bytes());
            raw[CODE_SIZE - 33..].fill(0);
            let hash = keccak256(&raw);
            db.accounts
                .insert(address, AccountInfo::new(U256::ZERO, 1, hash, None));
            assert!(db.contracts.insert(hash, raw.into()).is_none());
            if opcode == op::STATICCALL {
                driver.extend_from_slice(&[op::PUSH0; 4]);
            }
            driver.push(op::GAS);
            if opcode == op::STATICCALL {
                // The target starts with STOP and succeeds with zero forwarded gas.
                driver.push(op::PUSH0);
            }
            driver.push(opcode);
            if index < count - retained {
                driver.push(op::POP);
            }
        }
        let used = INTRINSIC_GAS + u64::try_from(count).expect("count fits u64") * per_target
            - u64::try_from(retained).expect("retained count fits u64") * 2;
        // JUMPDEST is one gas and has no stack effect: consume the exact residual budget.
        driver.extend(std::iter::repeat_n(
            op::JUMPDEST,
            usize::try_from(GAS_LIMIT - used).expect("gas residue fits usize"),
        ));
        driver.push(op::STOP);
        assert!(driver.len() <= version.max_code_size);
        // Also maximize the initial, transaction-warm driver code load.
        driver.resize(CODE_SIZE, op::STOP);
        let hash = keccak256(&driver);
        db.driver_hash = hash;
        db.accounts
            .insert(DRIVER, AccountInfo::new(U256::ZERO, 1, hash, None));
        db.accounts
            .insert(caller, AccountInfo::empty().with_nonce(1));
        assert!(db.contracts.insert(hash, driver.into()).is_none());
        assert_eq!(db.contracts.len(), count + 1);
        let tx = TxEip2930 {
            chain_id: 1,
            access_list: access_list.into(),
            nonce: 1,
            gas_limit: GAS_LIMIT,
            to: DRIVER.into(),
            ..Default::default()
        };
        let signature = signer
            .sign_hash_sync(&tx.signature_hash())
            .expect("benchmark transaction signs");
        let signed = tx.into_signed(signature);
        let tx: TempoTxEnv =
            Recovered::new_unchecked(TempoTxEnvelope::Eip2930(signed), caller).into();
        let tx = Recovered::new_unchecked(tx, caller);
        let mut times = Vec::with_capacity(samples);
        for sample in 0..samples {
            db.target_accounts = 0;
            db.target_codes = 0;
            db.code_bytes = 0;
            let mut evm = config.evm_with_env(
                Db::new(&mut db),
                TempoEvmEnv::new_with_version(
                    TempoHardfork::T17,
                    TempoBlockEnv {
                        gas_limit: U256::from(30_000_000),
                        ..Default::default()
                    },
                    version,
                ),
            );
            let start = Instant::now();
            let result = evm
                .transact(black_box(&tx))
                .expect("valid benchmark transaction")
                .commit();
            let elapsed = start.elapsed();
            assert!(result.status, "{name}: {:?}", result.stop);
            assert_eq!(result.tx_gas_used(), GAS_LIMIT);
            assert_eq!(result.state_gas_spent, 0);
            assert_eq!(result.refunded, 0);
            // Destroying the EVM and its transaction caches is deliberately outside timing.
            drop(evm);
            assert_eq!(db.target_accounts, count);
            assert_eq!(
                db.target_codes,
                if opcode == op::BALANCE { 0 } else { count }
            );
            assert_eq!(db.code_bytes, db.target_codes * CODE_SIZE);
            println!(
                "{name} sample={} ms={:.3} gas={} targets={} code_loads={} cold_code_bytes={}",
                sample + 1,
                elapsed.as_secs_f64() * 1_000.0,
                result.tx_gas_used(),
                db.target_accounts,
                db.target_codes,
                db.code_bytes,
            );
            times.push(elapsed);
        }
        times.sort_unstable();
        println!(
            "{name} min_ms={:.3} median_ms={:.3} max_ms={:.3}",
            times[0].as_secs_f64() * 1_000.0,
            times[times.len() / 2].as_secs_f64() * 1_000.0,
            times[times.len() - 1].as_secs_f64() * 1_000.0,
        );
    }
}
