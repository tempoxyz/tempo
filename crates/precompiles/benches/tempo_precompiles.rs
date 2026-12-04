use alloy::{
    primitives::{Address, B256, Bytes, FixedBytes, U256},
    sol_types::SolCall,
};
use base64::Engine;
use criterion::{Criterion, criterion_group, criterion_main};
use p256::{ecdsa::SigningKey, elliptic_curve::rand_core::OsRng};
use std::hint::black_box;
use tempo_chainspec::hardfork::TempoHardfork;
use tempo_contracts::{
    precompiles::IZoneVerifier,
    zones::{BlockTransition, DepositQueueTransition, TokenEnablementTransition},
};
use tempo_nitro_attestation::parse_attestation;
use tempo_precompiles::{
    PATH_USD_ADDRESS, Precompile,
    account_keychain::AccountKeychain,
    signature_verifier::SignatureVerifier,
    storage::{ContractStorage, Handler, StorageCtx, hashmap::HashMapStorageProvider},
    test_util::{
        TIP20Setup, set_empty_compound_transfer_policy, set_empty_receive_policies, with_storage,
    },
    tip20::{ISSUER_ROLE, ITIP20, PAUSE_ROLE, TIP20Token, UNPAUSE_ROLE},
    tip403_registry::{AuthRole, ITIP403Registry, TIP403Registry},
    zone_factory::portal_address,
    zone_verifier::ZoneVerifier,
};
use tempo_primitives::transaction::tt_signature::{SIGNATURE_TYPE_P256, normalize_p256_s};

fn signature_verification(c: &mut Criterion) {
    let signing_key = SigningKey::random(&mut OsRng);
    let encoded = signing_key.verifying_key().to_encoded_point(false);
    let hash = B256::repeat_byte(0xbb);
    let (signature, _) = signing_key
        .sign_prehash_recoverable(hash.as_slice())
        .expect("P256 signing succeeds");
    let mut p256_signature = Vec::new();
    p256_signature.push(SIGNATURE_TYPE_P256);
    p256_signature.extend_from_slice(&signature.r().to_bytes());
    let normalized_s = normalize_p256_s(&signature.s().to_bytes()).expect("valid P256 s");
    p256_signature.extend_from_slice(normalized_s.as_slice());
    p256_signature.extend_from_slice(encoded.x().expect("P256 x coordinate"));
    p256_signature.extend_from_slice(encoded.y().expect("P256 y coordinate"));
    p256_signature.push(0);
    let p256_signature: Bytes = p256_signature.into();

    c.bench_function("p256_verify", |b| {
        with_storage(TempoHardfork::T13, || {
            let verifier = SignatureVerifier::new();
            b.iter(|| {
                black_box(
                    verifier
                        .recover(black_box(hash), black_box(&p256_signature))
                        .expect("P256 fixture verifies"),
                );
            });
        });
    });

    let fixture_base64: String =
        include_str!("../../nitro-attestation/testdata/aws_attestation_2026_01_03.b64")
            .split_whitespace()
            .collect();
    let document = base64::engine::general_purpose::STANDARD
        .decode(fixture_base64)
        .expect("valid fixture base64");
    let parsed = parse_attestation(&document).expect("fixture parses");
    assert_eq!(parsed.signature_count(), 5, "fixture chain shape changed");

    let call = IZoneVerifier::verifyCall {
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
        verifierConfig: Bytes::from_static(&[1]),
        proof: document.into(),
    };
    let portal = portal_address(call.zoneId);
    let calldata = call.abi_encode();

    c.bench_function("zone_nitro_verify_five_p384", |b| {
        let mut storage = HashMapStorageProvider::new_with_spec(1, TempoHardfork::T13);
        storage.set_timestamp(U256::from(1_767_472_867u64));
        StorageCtx::enter(&mut storage, || {
            let mut verifier = ZoneVerifier::new();
            b.iter(|| {
                let output = verifier
                    .call(black_box(&calldata), portal)
                    .expect("Zone verifier call completes");
                // Unset production PCRs reject the proof after attestation verification.
                assert!(
                    !IZoneVerifier::verifyCall::abi_decode_returns(output.bytes())
                        .expect("Zone verifier returns a bool")
                );
            });
        });
    });
}

fn tip20_metadata(c: &mut Criterion) {
    c.bench_function("tip20_name", |b| {
        let admin = Address::ZERO;
        let mut storage = HashMapStorageProvider::new(1);
        StorageCtx::enter(&mut storage, || {
            let mut token = TIP20Setup::create("TestToken", "TEST", admin)
                .apply()
                .unwrap();

            b.iter(|| {
                let token = black_box(&mut token);
                let result = token.name().unwrap();
                black_box(result);
            });
        });
    });

    c.bench_function("tip20_symbol", |b| {
        let admin = Address::ZERO;
        let mut storage = HashMapStorageProvider::new(1);
        StorageCtx::enter(&mut storage, || {
            let mut token = TIP20Setup::create("TestToken", "TEST", admin)
                .apply()
                .unwrap();

            b.iter(|| {
                let token = black_box(&mut token);
                let result = token.symbol().unwrap();
                black_box(result);
            });
        });
    });

    c.bench_function("tip20_decimals", |b| {
        let admin = Address::ZERO;
        let mut storage = HashMapStorageProvider::new(1);
        StorageCtx::enter(&mut storage, || {
            let mut token = TIP20Setup::create("TestToken", "TEST", admin)
                .apply()
                .unwrap();

            b.iter(|| {
                let token = black_box(&mut token);
                let result = token.decimals().unwrap();
                black_box(result);
            });
        });
    });

    c.bench_function("tip20_currency", |b| {
        let admin = Address::ZERO;
        let mut storage = HashMapStorageProvider::new(1);
        StorageCtx::enter(&mut storage, || {
            let mut token = TIP20Setup::create("TestToken", "TEST", admin)
                .apply()
                .unwrap();

            b.iter(|| {
                let token = black_box(&mut token);
                let result = token.currency().unwrap();
                black_box(result);
            });
        });
    });

    c.bench_function("tip20_total_supply", |b| {
        let admin = Address::ZERO;
        let user = Address::repeat_byte(1u8);
        let mut storage = HashMapStorageProvider::new(1);
        StorageCtx::enter(&mut storage, || {
            let mut token = TIP20Setup::create("TestToken", "TEST", admin)
                .apply()
                .unwrap();
            let _ = token.grant_role_internal(admin, ISSUER_ROLE);
            token
                .mint(
                    admin,
                    ITIP20::mintCall {
                        to: user,
                        amount: U256::from(1000),
                    },
                )
                .unwrap();

            b.iter(|| {
                let token = black_box(&mut token);
                let result = token.total_supply().unwrap();
                black_box(result);
            });
        });
    });
}

fn tip20_view(c: &mut Criterion) {
    c.bench_function("tip20_balance_of", |b| {
        let admin = Address::ZERO;
        let user = Address::repeat_byte(1u8);
        let mut storage = HashMapStorageProvider::new(1);
        StorageCtx::enter(&mut storage, || {
            let mut token = TIP20Setup::create("TestToken", "TEST", admin)
                .apply()
                .unwrap();
            let _ = token.grant_role_internal(admin, ISSUER_ROLE);
            token
                .mint(
                    admin,
                    ITIP20::mintCall {
                        to: user,
                        amount: U256::from(1000),
                    },
                )
                .unwrap();

            b.iter(|| {
                let token = black_box(&mut token);
                let call = black_box(ITIP20::balanceOfCall { account: user });
                let result = token.balance_of(call).unwrap();
                black_box(result);
            });
        });
    });

    c.bench_function("tip20_allowance", |b| {
        let admin = Address::ZERO;
        let owner = Address::repeat_byte(1u8);
        let spender = Address::repeat_byte(2u8);
        let mut storage = HashMapStorageProvider::new(1);
        StorageCtx::enter(&mut storage, || {
            let mut token = TIP20Setup::create("TestToken", "TEST", admin)
                .apply()
                .unwrap();
            token
                .approve(
                    owner,
                    ITIP20::approveCall {
                        spender,
                        amount: U256::from(500),
                    },
                )
                .unwrap();

            b.iter(|| {
                let token = black_box(&mut token);
                let call = black_box(ITIP20::allowanceCall { owner, spender });
                let result = token.allowance(call).unwrap();
                black_box(result);
            });
        });
    });

    c.bench_function("tip20_supply_cap", |b| {
        let admin = Address::ZERO;
        let mut storage = HashMapStorageProvider::new(1);
        StorageCtx::enter(&mut storage, || {
            let mut token = TIP20Setup::create("TestToken", "TEST", admin)
                .apply()
                .unwrap();

            b.iter(|| {
                let token = black_box(&mut token);
                let result = token.supply_cap().unwrap();
                black_box(result);
            });
        });
    });

    c.bench_function("tip20_paused", |b| {
        let admin = Address::ZERO;
        let mut storage = HashMapStorageProvider::new(1);
        StorageCtx::enter(&mut storage, || {
            let mut token = TIP20Setup::create("TestToken", "TEST", admin)
                .apply()
                .unwrap();

            b.iter(|| {
                let token = black_box(&mut token);
                let result = token.paused().unwrap();
                black_box(result);
            });
        });
    });

    c.bench_function("tip20_transfer_policy_id", |b| {
        let admin = Address::ZERO;
        let mut storage = HashMapStorageProvider::new(1);
        StorageCtx::enter(&mut storage, || {
            let mut token = TIP20Setup::create("TestToken", "TEST", admin)
                .apply()
                .unwrap();

            b.iter(|| {
                let token = black_box(&mut token);
                let result = token.transfer_policy_id().unwrap();
                black_box(result);
            });
        });
    });
}

fn tip20_mutate(c: &mut Criterion) {
    c.bench_function("tip20_mint", |b| {
        let admin = Address::ZERO;
        let user = Address::repeat_byte(1u8);
        let mut storage = HashMapStorageProvider::new(1);
        StorageCtx::enter(&mut storage, || {
            let mut token = TIP20Setup::create("TestToken", "TEST", admin)
                .apply()
                .unwrap();
            let _ = token.grant_role_internal(admin, ISSUER_ROLE);

            let amount = U256::from(100);
            b.iter(|| {
                let token = black_box(&mut token);
                let admin = black_box(admin);
                let call = black_box(ITIP20::mintCall { to: user, amount });
                token.mint(admin, call).unwrap();
            });
        });
    });

    c.bench_function("tip20_burn", |b| {
        let admin = Address::ZERO;
        let mut storage = HashMapStorageProvider::new(1);
        StorageCtx::enter(&mut storage, || {
            let mut token = TIP20Setup::create("TestToken", "TEST", admin)
                .apply()
                .unwrap();
            let _ = token.grant_role_internal(admin, ISSUER_ROLE);
            // Pre-mint tokens for burning
            token
                .mint(
                    admin,
                    ITIP20::mintCall {
                        to: admin,
                        amount: U256::from(u128::MAX),
                    },
                )
                .unwrap();

            let amount = U256::ONE;
            b.iter(|| {
                let token = black_box(&mut token);
                let admin = black_box(admin);
                let call = black_box(ITIP20::burnCall { amount });
                token.burn(admin, call).unwrap();
            });
        });
    });

    c.bench_function("tip20_approve", |b| {
        let admin = Address::ZERO;
        let owner = Address::repeat_byte(1u8);
        let spender = Address::repeat_byte(2u8);
        let mut storage = HashMapStorageProvider::new(1);
        StorageCtx::enter(&mut storage, || {
            let mut token = TIP20Setup::create("TestToken", "TEST", admin)
                .apply()
                .unwrap();

            let amount = U256::from(500);
            b.iter(|| {
                let token = black_box(&mut token);
                let owner = black_box(owner);
                let call = black_box(ITIP20::approveCall { spender, amount });
                let result = token.approve(owner, call).unwrap();
                black_box(result);
            });
        });
    });

    c.bench_function("tip20_transfer", |b| {
        let admin = Address::ZERO;
        let from = Address::repeat_byte(1u8);
        let to = Address::repeat_byte(2u8);
        let mut storage = HashMapStorageProvider::new(1);
        StorageCtx::enter(&mut storage, || {
            let mut token = TIP20Setup::create("TestToken", "TEST", admin)
                .apply()
                .unwrap();
            let _ = token.grant_role_internal(admin, ISSUER_ROLE);
            // Pre-mint tokens for transfers
            token
                .mint(
                    admin,
                    ITIP20::mintCall {
                        to: from,
                        amount: U256::from(u128::MAX),
                    },
                )
                .unwrap();

            let amount = U256::ONE;
            b.iter(|| {
                let token = black_box(&mut token);
                let from = black_box(from);
                let call = black_box(ITIP20::transferCall { to, amount });
                let result = token.transfer(from, call).unwrap();
                black_box(result);
            });
        });
    });

    c.bench_function("tip20_transfer_with_policies", |b| {
        let admin = Address::ZERO;
        let from = Address::repeat_byte(1u8);
        let to = Address::repeat_byte(2u8);
        with_storage(TempoHardfork::T14, || {
            let mut token = TIP20Setup::create("TestToken", "TEST", admin)
                .with_issuer(admin)
                .with_mint(from, U256::from(u128::MAX))
                .apply()
                .unwrap();
            set_empty_compound_transfer_policy(admin, token.address()).unwrap();
            set_empty_receive_policies(admin, &[to]).unwrap();

            let amount = U256::ONE;
            b.iter(|| {
                let token = black_box(&mut token);
                let from = black_box(from);
                let call = black_box(ITIP20::transferCall { to, amount });
                let result = token.transfer(from, call).unwrap();
                black_box(result);
            });
        });
    });

    c.bench_function("tip20_transfer_from", |b| {
        let admin = Address::ZERO;
        let owner = Address::repeat_byte(1u8);
        let spender = Address::repeat_byte(2u8);
        let recipient = Address::repeat_byte(3u8);
        let mut storage = HashMapStorageProvider::new(1);
        StorageCtx::enter(&mut storage, || {
            let mut token = TIP20Setup::create("TestToken", "TEST", admin)
                .apply()
                .unwrap();
            let _ = token.grant_role_internal(admin, ISSUER_ROLE);
            // Pre-mint tokens and set allowance
            token
                .mint(
                    admin,
                    ITIP20::mintCall {
                        to: owner,
                        amount: U256::from(u128::MAX),
                    },
                )
                .unwrap();
            token
                .approve(
                    owner,
                    ITIP20::approveCall {
                        spender,
                        amount: U256::from(u128::MAX),
                    },
                )
                .unwrap();

            let amount = U256::ONE;

            b.iter(|| {
                let token = black_box(&mut token);
                let spender = black_box(spender);
                let call = black_box(ITIP20::transferFromCall {
                    from: owner,
                    to: recipient,
                    amount,
                });
                let result = token.transfer_from(spender, call).unwrap();
                black_box(result);
            });
        });
    });

    c.bench_function("tip20_transfer_with_memo", |b| {
        let admin = Address::ZERO;
        let from = Address::repeat_byte(1u8);
        let to = Address::repeat_byte(2u8);
        let memo = FixedBytes::<32>::random();
        let mut storage = HashMapStorageProvider::new(1);
        StorageCtx::enter(&mut storage, || {
            let mut token = TIP20Setup::create("TestToken", "TEST", admin)
                .apply()
                .unwrap();
            let _ = token.grant_role_internal(admin, ISSUER_ROLE);
            // Pre-mint tokens for transfers
            token
                .mint(
                    admin,
                    ITIP20::mintCall {
                        to: from,
                        amount: U256::from(u128::MAX),
                    },
                )
                .unwrap();

            let amount = U256::ONE;
            b.iter(|| {
                let token = black_box(&mut token);
                let from = black_box(from);
                let call = black_box(ITIP20::transferWithMemoCall { to, amount, memo });
                token.transfer_with_memo(from, call).unwrap();
            });
        });
    });

    c.bench_function("tip20_pause", |b| {
        let admin = Address::ZERO;
        let mut storage = HashMapStorageProvider::new(1);
        StorageCtx::enter(&mut storage, || {
            let mut token = TIP20Setup::create("TestToken", "TEST", admin)
                .apply()
                .unwrap();
            let _ = token.grant_role_internal(admin, PAUSE_ROLE);

            b.iter(|| {
                let token = black_box(&mut token);
                let admin = black_box(admin);
                let call = black_box(ITIP20::pauseCall {});
                token.pause(admin, call).unwrap();
            });
        });
    });

    c.bench_function("tip20_unpause", |b| {
        let admin = Address::ZERO;
        let mut storage = HashMapStorageProvider::new(1);
        StorageCtx::enter(&mut storage, || {
            let mut token = TIP20Setup::create("TestToken", "TEST", admin)
                .apply()
                .unwrap();
            let _ = token.grant_role_internal(admin, UNPAUSE_ROLE);

            b.iter(|| {
                let token = black_box(&mut token);
                let admin = black_box(admin);
                let call = black_box(ITIP20::unpauseCall {});
                token.unpause(admin, call).unwrap();
            });
        });
    });

    c.bench_function("tip20_set_supply_cap", |b| {
        let admin = Address::ZERO;
        let mut storage = HashMapStorageProvider::new(1);
        StorageCtx::enter(&mut storage, || {
            let mut token = TIP20Setup::create("TestToken", "TEST", admin)
                .apply()
                .unwrap();
            let counter = U256::from(10000);

            b.iter(|| {
                let token = black_box(&mut token);
                let admin = black_box(admin);
                let call = black_box(ITIP20::setSupplyCapCall {
                    newSupplyCap: counter,
                });
                token.set_supply_cap(admin, call).unwrap();
            });
        });
    });

    c.bench_function("tip20_change_transfer_policy_id", |b| {
        let admin = Address::ZERO;
        let mut storage = HashMapStorageProvider::new(1);
        StorageCtx::enter(&mut storage, || {
            let mut token = TIP20Setup::create("TestToken", "TEST", admin)
                .apply()
                .unwrap();
            // Create a valid TIP403 policy so the benchmark can change to it.
            let policy_id = TIP403Registry::new()
                .create_policy(
                    admin,
                    ITIP403Registry::createPolicyCall {
                        admin,
                        policyType: ITIP403Registry::PolicyType::WHITELIST,
                    },
                )
                .unwrap();

            b.iter(|| {
                let token = black_box(&mut token);
                let admin = black_box(admin);
                let call = black_box(ITIP20::changeTransferPolicyIdCall {
                    newPolicyId: policy_id,
                });
                token.change_transfer_policy_id(admin, call).unwrap();
            });
        });
    });
}

fn tip20_factory_mutate(c: &mut Criterion) {
    c.bench_function("tip20_factory_create_token", |b| {
        let sender = Address::repeat_byte(1u8);
        let mut storage = HashMapStorageProvider::new(1);
        StorageCtx::enter(&mut storage, || {
            // Setup pathUSD first
            TIP20Setup::path_usd(sender).apply().unwrap();
            let mut counter = 0u64;

            b.iter(|| {
                counter += 1;
                let result = TIP20Setup::create("Test", "TEST", sender)
                    .with_salt(FixedBytes::from(U256::from(counter)))
                    .apply()
                    .unwrap();
                black_box(result);
            });
        });
    });
}

fn tip403_registry_view(c: &mut Criterion) {
    c.bench_function("tip403_registry_policy_id_counter", |b| {
        let mut storage = HashMapStorageProvider::new(1);
        StorageCtx::enter(&mut storage, || {
            let mut registry = TIP403Registry::new();

            b.iter(|| {
                let registry = black_box(&mut registry);
                let result = registry.policy_id_counter().unwrap();
                black_box(result);
            });
        });
    });

    c.bench_function("tip403_registry_policy_data", |b| {
        let admin = Address::ZERO;
        let mut storage = HashMapStorageProvider::new(1);
        StorageCtx::enter(&mut storage, || {
            let mut registry = TIP403Registry::new();
            let policy_id = registry
                .create_policy(
                    admin,
                    ITIP403Registry::createPolicyCall {
                        admin,
                        policyType: ITIP403Registry::PolicyType::WHITELIST,
                    },
                )
                .unwrap();

            b.iter(|| {
                let registry = black_box(&mut registry);
                let call = black_box(ITIP403Registry::policyDataCall {
                    policyId: policy_id,
                });
                let result = registry.policy_data(call).unwrap();
                black_box(result);
            });
        });
    });

    c.bench_function("tip403_registry_is_authorized", |b| {
        let admin = Address::ZERO;
        let user = Address::repeat_byte(1u8);
        let mut storage = HashMapStorageProvider::new(1);
        StorageCtx::enter(&mut storage, || {
            let mut registry = TIP403Registry::new();
            let policy_id = registry
                .create_policy(
                    admin,
                    ITIP403Registry::createPolicyCall {
                        admin,
                        policyType: ITIP403Registry::PolicyType::WHITELIST,
                    },
                )
                .unwrap();

            b.iter(|| {
                let registry = black_box(&mut registry);
                let policy_id = black_box(policy_id);
                let user = black_box(user);
                let result = registry
                    .is_authorized_as(policy_id, user, AuthRole::Transfer)
                    .unwrap();
                black_box(result);
            });
        });
    });
}

fn tip403_registry_mutate(c: &mut Criterion) {
    c.bench_function("tip403_registry_create_policy", |b| {
        let admin = Address::ZERO;
        let mut storage = HashMapStorageProvider::new(1);
        StorageCtx::enter(&mut storage, || {
            let mut registry = TIP403Registry::new();

            b.iter(|| {
                let registry = black_box(&mut registry);
                let admin = black_box(admin);
                let call = black_box(ITIP403Registry::createPolicyCall {
                    admin,
                    policyType: ITIP403Registry::PolicyType::WHITELIST,
                });
                let result = registry.create_policy(admin, call).unwrap();
                black_box(result);
            });
        });
    });

    c.bench_function("tip403_registry_create_policy_with_accounts", |b| {
        let admin = Address::ZERO;
        let account1 = Address::repeat_byte(1u8);
        let account2 = Address::repeat_byte(2u8);
        let accounts = vec![account1, account2];
        let mut storage = HashMapStorageProvider::new(1);
        StorageCtx::enter(&mut storage, || {
            let mut registry = TIP403Registry::new();

            b.iter(|| {
                let registry = black_box(&mut registry);
                let admin = black_box(admin);
                let call = black_box(ITIP403Registry::createPolicyWithAccountsCall {
                    admin,
                    policyType: ITIP403Registry::PolicyType::WHITELIST,
                    accounts: accounts.clone(),
                });
                let result = registry.create_policy_with_accounts(admin, call).unwrap();
                black_box(result);
            });
        });
    });

    c.bench_function("tip403_registry_set_policy_admin", |b| {
        let admin = Address::ZERO;
        let mut storage = HashMapStorageProvider::new(1);
        StorageCtx::enter(&mut storage, || {
            let mut registry = TIP403Registry::new();
            let policy_id = registry
                .create_policy(
                    admin,
                    ITIP403Registry::createPolicyCall {
                        admin,
                        policyType: ITIP403Registry::PolicyType::WHITELIST,
                    },
                )
                .unwrap();

            b.iter(|| {
                let registry = black_box(&mut registry);
                let admin = black_box(admin);
                let call = black_box(ITIP403Registry::setPolicyAdminCall {
                    policyId: policy_id,
                    admin,
                });
                registry.set_policy_admin(admin, call).unwrap();
            });
        });
    });

    c.bench_function("tip403_registry_modify_policy_whitelist", |b| {
        let admin = Address::ZERO;
        let user = Address::repeat_byte(1u8);
        let mut storage = HashMapStorageProvider::new(1);
        StorageCtx::enter(&mut storage, || {
            let mut registry = TIP403Registry::new();
            let policy_id = registry
                .create_policy(
                    admin,
                    ITIP403Registry::createPolicyCall {
                        admin,
                        policyType: ITIP403Registry::PolicyType::WHITELIST,
                    },
                )
                .unwrap();

            b.iter(|| {
                let registry = black_box(&mut registry);
                let admin = black_box(admin);
                let call = black_box(ITIP403Registry::modifyPolicyWhitelistCall {
                    policyId: policy_id,
                    account: user,
                    allowed: true,
                });
                registry.modify_policy_whitelist(admin, call).unwrap();
            });
        });
    });

    c.bench_function("tip403_registry_modify_policy_blacklist", |b| {
        let admin = Address::ZERO;
        let user = Address::repeat_byte(1u8);
        let mut storage = HashMapStorageProvider::new(1);
        StorageCtx::enter(&mut storage, || {
            let mut registry = TIP403Registry::new();
            let policy_id = registry
                .create_policy(
                    admin,
                    ITIP403Registry::createPolicyCall {
                        admin,
                        policyType: ITIP403Registry::PolicyType::BLACKLIST,
                    },
                )
                .unwrap();

            b.iter(|| {
                let registry = black_box(&mut registry);
                let admin = black_box(admin);
                let call = black_box(ITIP403Registry::modifyPolicyBlacklistCall {
                    policyId: policy_id,
                    account: user,
                    restricted: true,
                });
                registry.modify_policy_blacklist(admin, call).unwrap();
            });
        });
    });
}

/// Precompile structs are built on every call, so these measure building and dropping them.
fn contract_construction(c: &mut Criterion) {
    let mut group = c.benchmark_group("contract_construction");

    group.bench_function("tip20_token", |b| {
        b.iter(|| black_box(TIP20Token::from_address(black_box(PATH_USD_ADDRESS)).unwrap()));
    });

    group.bench_function("tip403_registry", |b| {
        b.iter(|| black_box(TIP403Registry::new()));
    });

    group.bench_function("account_keychain", |b| {
        b.iter(|| black_box(AccountKeychain::new()));
    });

    group.bench_function("tip20_token_balance_read", |b| {
        let admin = Address::ZERO;
        let user = Address::repeat_byte(1u8);
        let mut storage = HashMapStorageProvider::new(1);
        StorageCtx::enter(&mut storage, || {
            let token = TIP20Setup::create("TestToken", "TEST", admin)
                .apply()
                .unwrap();
            let address = token.address();

            b.iter(|| {
                let token = TIP20Token::from_address(black_box(address)).unwrap();
                black_box(token.balances[black_box(user)].read().unwrap())
            });
        });
    });

    group.finish();
}

criterion_group!(
    benches,
    contract_construction,
    signature_verification,
    tip20_metadata,
    tip20_view,
    tip20_mutate,
    tip20_factory_mutate,
    tip403_registry_view,
    tip403_registry_mutate
);
criterion_main!(benches);
