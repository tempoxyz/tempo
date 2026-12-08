//! SLH-DSA-SHAKE-128s configurable account owner approvals (TIP-1190, signature type `0x06`)
//! from T15, and their rejection before it.
use super::*;
use alloy::sol_types::SolError;
use jsonrpsee::types::error::INVALID_PARAMS_CODE;
use tempo_contracts::precompiles::{ISignatureVerifier, SIGNATURE_VERIFIER_ADDRESS};
use tempo_evm::transaction_error::ConfigurableAccountError;
use tempo_primitives::{
    crypto::slh_dsa_test_utils,
    gas::SECP256K1_VERIFY_GAS,
    transaction::{SlhDsa128sSignature, derive_slh_dsa_128s_address},
};

/// An SLH-DSA-SHAKE-128s owner key.
struct SlhDsaOwner {
    seed: u8,
    public_key: B256,
}

impl SlhDsaOwner {
    fn new(seed: u8) -> Self {
        Self {
            seed,
            public_key: slh_dsa_test_utils::public_key(&slh_dsa_test_utils::signing_key(seed)),
        }
    }

    fn address(&self) -> Address {
        derive_slh_dsa_128s_address(&self.public_key)
    }

    /// Deterministic pure-mode SLH-DSA signature over a TIP-1190 role `digest`.
    fn sign(&self, digest: &B256) -> PrimitiveSignature {
        let key = slh_dsa_test_utils::signing_key(self.seed);
        PrimitiveSignature::SlhDsa128s(SlhDsa128sSignature {
            public_key: self.public_key,
            signature: slh_dsa_test_utils::sign(&key, digest).into(),
        })
    }
}

/// A network with T15 active from genesis.
async fn t15_environment() -> eyre::Result<Localnet> {
    environment_with_genesis(|genesis| {
        genesis["config"]["t15Time"] = json!(0);
    })
    .await
}

/// A P256 owner key.
struct P256Owner {
    key: SigningKey,
    x: B256,
    y: B256,
}

impl P256Owner {
    fn new(seed: u8) -> Self {
        let key = SigningKey::from_bytes(&[seed; 32].into()).unwrap();
        let point = key.verifying_key().to_encoded_point(false);
        Self {
            x: B256::from_slice(point.x().unwrap()),
            y: B256::from_slice(point.y().unwrap()),
            key,
        }
    }

    fn address(&self) -> Address {
        derive_p256_address(&self.x, &self.y)
    }

    fn sign(&self, digest: B256) -> eyre::Result<PrimitiveSignature> {
        sign_p256_primitive(digest, &self.key, self.x, self.y)
    }
}

fn config(salt: B256, version: u64, owners: &[Address]) -> ConfigurableAccountConfig {
    let mut owners = owners
        .iter()
        .map(|&owner| ConfigurableAccountOwner { owner, weight: 1 })
        .collect::<Vec<_>>();
    owners.sort_by_key(|owner| owner.owner);
    ConfigurableAccountConfig {
        salt,
        version,
        threshold: 1,
        owners,
    }
}

/// A 2-of-2 `configV0` of `owners`, each of weight one.
fn two_of_two(salt: B256, owners: [Address; 2]) -> ConfigurableAccountConfig {
    ConfigurableAccountConfig {
        threshold: 2,
        ..config(salt, 0, &owners)
    }
}

/// What an owner approval signs: every owner, classical or SLH-DSA, signs the configurable
/// account `digest` (TIP-1190).
struct Target {
    digest: B256,
}

impl Target {
    fn tx(tx: &TempoTransaction, account: Address, version: u64) -> Self {
        Self {
            digest: configurable_account_digest(tx.signature_hash(), account, version),
        }
    }

    /// `verifyConfigurableAccount` of `hash`.
    fn message(hash: B256, account: Address, version: u64) -> Self {
        Self {
            digest: configurable_account_digest(hash, account, version),
        }
    }
}

/// The outer signature of `tx` under `config` by the owner `approvals`, in the order given.
fn signed_by_all(
    account: Address,
    config: ConfigurableAccountConfig,
    tx: &TempoTransaction,
    approvals: &[&dyn Fn(&Target) -> PrimitiveSignature],
) -> TempoSignature {
    let target = Target::tx(tx, account, config.version);
    TempoSignature::ConfigurableAccount(
        ConfigurableAccountSignature::try_new(
            account,
            config,
            approvals.iter().map(|approve| approve(&target)).collect(),
        )
        .expect("bounded owner approvals"),
    )
}

/// The outer signature of `tx` by one owner `approval` under `config`.
fn signed_by(
    account: Address,
    config: &ConfigurableAccountConfig,
    tx: &TempoTransaction,
    approve: impl FnOnce(&Target) -> eyre::Result<PrimitiveSignature>,
) -> eyre::Result<TempoSignature> {
    let target = Target::tx(tx, account, config.version);
    Ok(TempoSignature::ConfigurableAccount(
        ConfigurableAccountSignature::try_new(account, config.clone(), vec![approve(&target)?])
            .expect("one bounded owner approval"),
    ))
}

/// `verifyConfigurableAccount` of `slh`'s approval of a fixed hash for `account` under `config`.
async fn verify(
    env: &Localnet,
    account: Address,
    config: &ConfigurableAccountConfig,
    slh: &SlhDsaOwner,
) -> Result<bool, alloy::contract::Error> {
    let hash = B256::repeat_byte(0x5a);
    let approval = slh.sign(&Target::message(hash, account, config.version).digest);
    let signature = TempoSignature::ConfigurableAccount(
        ConfigurableAccountSignature::try_new(account, config.clone(), vec![approval])
            .expect("one bounded owner approval"),
    );
    ISignatureVerifier::new(SIGNATURE_VERIFIER_ADDRESS, env.provider())
        .verifyConfigurableAccount(account, hash, signature.to_bytes())
        .call()
        .await
}

/// Estimates a no-op from the registered `account` modeled with one `key_type` approval.
async fn estimate(
    env: &Localnet,
    account: Address,
    config: &ConfigurableAccountConfig,
    owner: Address,
    key_type: PrimitiveSignatureType,
) -> eyre::Result<u64> {
    let request = TempoTransactionRequest {
        inner: TransactionRequest {
            from: Some(account),
            to: Some(noop().to),
            gas: None,
            ..Default::default()
        },
        fee_token: Some(DEFAULT_FEE_TOKEN),
        configurable_account_simulation: Some(ConfigurableAccountSimulationSpec {
            signer: None,
            config: config.clone(),
            approvals: vec![ConfigurableAccountSimulationApproval {
                owner,
                key_type: Some(key_type),
                key_data: None,
            }],
        }),
        ..Default::default()
    };
    Ok(tempo_provider(env).estimate_gas(request).latest().await?)
}

/// A 1-of-2 passkey + SLH-DSA account registers with an SLH-DSA send, drops the passkey with an
/// SLH-DSA-signed `updateConfig`, and then rejects a passkey-signed transaction.
#[tokio::test(flavor = "multi_thread")]
async fn slh_dsa_owner_signs_and_removes_the_passkey() -> eyre::Result<()> {
    let mut env = t15_environment().await?;
    let chain_id = env.chain_id();
    let passkey = P256Owner::new(0x61);
    let slh = SlhDsaOwner::new(0x62);
    let salt = B256::repeat_byte(0x63);
    let initial = config(salt, 0, &[passkey.address(), slh.address()]);
    let account = initial.derive_account().unwrap();
    env.fund_account(account).await?;

    // The first send, signed by the SLH-DSA owner, registers the account.
    let tx = create_basic_aa_tx(chain_id, 0, vec![noop()], GAS_LIMIT);
    let signature = signed_by(
        account,
        &initial,
        &tx,
        |target| Ok(slh.sign(&target.digest)),
    )?;
    let registration = submit(&mut env, tx, signature, true).await?;
    assert_eq!(
        commitment(&env, account).await?,
        initial.commitment().unwrap()
    );
    assert!(verify(&env, account, &initial, &slh).await?);

    // A registered no-op: the estimate covers the SLH-DSA verification and signature bytes, and
    // the signed transaction it models uses no more.
    let slh_estimate = estimate(
        &env,
        account,
        &initial,
        slh.address(),
        PrimitiveSignatureType::SlhDsa128,
    )
    .await?;
    let p256_estimate = estimate(
        &env,
        account,
        &initial,
        passkey.address(),
        PrimitiveSignatureType::P256,
    )
    .await?;
    // 400,000 - 8,000 verification plus 7,889 nonzero bytes against 130 P256 bytes.
    assert!(
        slh_estimate >= p256_estimate + 392_000 + 120_000,
        "SLH-DSA {slh_estimate} vs P256 {p256_estimate}"
    );
    let tx = create_basic_aa_tx(chain_id, 1, vec![noop()], slh_estimate);
    let signature = signed_by(
        account,
        &initial,
        &tx,
        |target| Ok(slh.sign(&target.digest)),
    )?;
    let send = submit(&mut env, tx, signature, true).await?;
    assert!(
        send.gas_used() <= slh_estimate,
        "{} > {slh_estimate}",
        send.gas_used()
    );
    assert!(registration.gas_used() > send.gas_used());

    // The SLH-DSA owner removes the passkey: the address stays, the version becomes one.
    let quantum_only = config(salt, 1, &[slh.address()]);
    let update = Call::new(
        CONFIGURABLE_ACCOUNT_ADDRESS,
        IConfigurableAccount::updateConfigCall {
            current: IConfigurableAccount::ConfigurableAccountConfig {
                salt,
                version: 0,
                threshold: initial.threshold,
                owners: abi_owners(&initial),
            },
            threshold: quantum_only.threshold,
            owners: abi_owners(&quantum_only),
        }
        .abi_encode(),
    );
    let tx = create_basic_aa_tx(chain_id, 2, vec![update], GAS_LIMIT);
    let signature = signed_by(
        account,
        &initial,
        &tx,
        |target| Ok(slh.sign(&target.digest)),
    )?;
    submit(&mut env, tx, signature, true).await?;
    assert_eq!(
        commitment(&env, account).await?,
        quantum_only.commitment().unwrap()
    );
    assert!(verify(&env, account, &quantum_only, &slh).await?);
    assert!(!verify(&env, account, &initial, &slh).await?);

    // The passkey no longer signs: not under the new configuration, which lacks it, so sender
    // recovery fails and the pool rejects the signature...
    let tx = create_basic_aa_tx(chain_id, 3, vec![noop()], GAS_LIMIT);
    let error = rejection(
        &env,
        tx.clone(),
        signed_by(account, &quantum_only, &tx, |target| {
            passkey.sign(target.digest)
        })?,
    )
    .await;
    assert_rpc_error(&error, INVALID_PARAMS_CODE, "invalid transaction signature")?;
    // ...nor under the old one, whose commitment was replaced.
    reject_with(
        &env,
        tx.clone(),
        signed_by(account, &initial, &tx, |target| passkey.sign(target.digest))?,
        TempoInvalidTransaction::ConfigurableAccount(
            ConfigurableAccountError::ConfigurationCommitmentMismatch {
                expected: quantum_only.commitment().unwrap(),
                actual: initial.commitment().unwrap(),
            },
        ),
    )
    .await?;
    // The SLH-DSA owner still signs.
    let signature = signed_by(account, &quantum_only, &tx, |target| {
        Ok(slh.sign(&target.digest))
    })?;
    submit(&mut env, tx, signature, true).await?;
    Ok(())
}

/// Before T15, a configurable account signature with an SLH-DSA approval is rejected before
/// execution, while the same account still signs with its passkey.
#[tokio::test(flavor = "multi_thread")]
async fn slh_dsa_owner_rejected_when_inactive() -> eyre::Result<()> {
    let mut env = environment().await?;
    let chain_id = env.chain_id();
    let passkey = P256Owner::new(0x71);
    let slh = SlhDsaOwner::new(0x72);
    let initial = config(
        B256::repeat_byte(0x73),
        0,
        &[passkey.address(), slh.address()],
    );
    let account = initial.derive_account().unwrap();
    env.fund_account(account).await?;
    let error = verify(&env, account, &initial, &slh)
        .await
        .expect_err("an inactive SLH-DSA approval is malformed");
    assert_eq!(
        error.as_revert_data(),
        Some(ISignatureVerifier::InvalidFormat {}.abi_encode().into())
    );

    let tx = create_basic_aa_tx(chain_id, 0, vec![noop()], GAS_LIMIT);
    reject_with(
        &env,
        tx.clone(),
        signed_by(
            account,
            &initial,
            &tx,
            |target| Ok(slh.sign(&target.digest)),
        )?,
        TempoInvalidTransaction::ConfigurableAccount(ConfigurableAccountError::SlhDsaInactive),
    )
    .await?;
    let signature = signed_by(account, &initial, &tx, |target| passkey.sign(target.digest))?;
    submit(&mut env, tx, signature, true).await?;
    Ok(())
}

/// A 2-of-2 account of one secp256k1 key and one SLH-DSA-SHAKE-128s key: both
/// approvals register it and send, either alone is short of the threshold, and the SLH-DSA
/// approval costs exactly its verification and encoding gas over a second ECDSA approval.
#[tokio::test(flavor = "multi_thread")]
async fn ecdsa_and_slh_dsa_128s_sign_two_of_two() -> eyre::Result<()> {
    let mut env = t15_environment().await?;
    let chain_id = env.chain_id();
    let ecdsa = signer(0x81);
    let slh = SlhDsaOwner::new(0x82);
    let config = two_of_two(B256::repeat_byte(0x83), [ecdsa.address(), slh.address()]);
    let account = config.derive_account().unwrap();
    env.fund_account(account).await?;
    let ecdsa_sign = |target: &Target| {
        PrimitiveSignature::Secp256k1(ecdsa.sign_hash_sync(&target.digest).unwrap())
    };
    let slh_sign = |target: &Target| slh.sign(&target.digest);
    // Approvals go in ascending owner order.
    let both: [&dyn Fn(&Target) -> PrimitiveSignature; 2] = if ecdsa.address() < slh.address() {
        [&ecdsa_sign, &slh_sign]
    } else {
        [&slh_sign, &ecdsa_sign]
    };

    let tx = create_basic_aa_tx(chain_id, 0, vec![noop()], GAS_LIMIT);
    let signature = signed_by_all(account, config.clone(), &tx, &both);
    submit(&mut env, tx, signature, true).await?;
    assert_eq!(
        commitment(&env, account).await?,
        config.commitment().unwrap()
    );

    // Either owner alone is short of the threshold, so sender recovery fails.
    let tx = create_basic_aa_tx(chain_id, 1, vec![noop()], GAS_LIMIT);
    for single in [
        &ecdsa_sign as &dyn Fn(&Target) -> PrimitiveSignature,
        &slh_sign,
    ] {
        let error = rejection(
            &env,
            tx.clone(),
            signed_by_all(account, config.clone(), &tx, &[single]),
        )
        .await;
        assert_rpc_error(&error, INVALID_PARAMS_CODE, "invalid transaction signature")?;
    }
    let signature = signed_by_all(account, config.clone(), &tx, &both);
    let slh_gas = signature
        .primitive_signatures()
        .iter()
        .find(|approval| approval.is_slh_dsa())
        .map(PrimitiveSignature::verification_gas)
        .unwrap();
    let slh_send = submit(&mut env, tx, signature, true).await?;

    // The same send from a registered 2-of-2 of two ECDSA keys.
    let other = signer(0x84);
    let ecdsa_config = two_of_two(B256::repeat_byte(0x85), [ecdsa.address(), other.address()]);
    let ecdsa_account = ecdsa_config.derive_account().unwrap();
    env.fund_account(ecdsa_account).await?;
    let other_sign = |target: &Target| {
        PrimitiveSignature::Secp256k1(other.sign_hash_sync(&target.digest).unwrap())
    };
    let both_ecdsa: [&dyn Fn(&Target) -> PrimitiveSignature; 2] =
        if ecdsa.address() < other.address() {
            [&ecdsa_sign, &other_sign]
        } else {
            [&other_sign, &ecdsa_sign]
        };
    for nonce in 0..2 {
        let tx = create_basic_aa_tx(chain_id, nonce, vec![noop()], GAS_LIMIT);
        let signature = signed_by_all(ecdsa_account, ecdsa_config.clone(), &tx, &both_ecdsa);
        let ecdsa_send = submit(&mut env, tx, signature, true).await?;
        // Registered sends of the same shape differ only by the second approval's verification.
        if nonce == 1 {
            assert_eq!(
                slh_send.gas_used() - ecdsa_send.gas_used(),
                slh_gas - SECP256K1_VERIFY_GAS
            );
        }
    }
    Ok(())
}

/// A standalone SLH-DSA-SHAKE-128s sender signs the transaction's signing hash.
fn standalone(slh: &SlhDsaOwner, tx: &TempoTransaction) -> TempoSignature {
    TempoSignature::Primitive(slh.sign(&tx.signature_hash()))
}

/// A standalone SLH-DSA EOA (`0x06`) sends from T15 for exactly its intrinsic verification gas
/// over an ECDSA EOA, its estimate covers the send, and a signature over another digest does not
/// recover the sender.
#[tokio::test(flavor = "multi_thread")]
async fn standalone_slh_dsa_eoa_sends() -> eyre::Result<()> {
    let mut env = t15_environment().await?;
    let chain_id = env.chain_id();
    let slh = SlhDsaOwner::new(0x91);
    let ecdsa = signer(0x92);
    env.fund_account(slh.address()).await?;
    env.fund_account(ecdsa.address()).await?;

    let estimate = tempo_provider(&env)
        .estimate_gas(TempoTransactionRequest {
            inner: TransactionRequest {
                from: Some(slh.address()),
                to: Some(noop().to),
                ..Default::default()
            },
            fee_token: Some(DEFAULT_FEE_TOKEN),
            key_type: Some(SignatureType::SlhDsa128s),
            ..Default::default()
        })
        .latest()
        .await?;

    // Signed over the hash of the signing hash, or over another transaction, the sender does not
    // recover.
    let tx = create_basic_aa_tx(chain_id, 0, vec![noop()], estimate);
    for wrong in [
        TempoSignature::Primitive(slh.sign(&keccak256(tx.signature_hash()))),
        standalone(
            &slh,
            &create_basic_aa_tx(chain_id, 1, vec![noop()], estimate),
        ),
    ] {
        let error = rejection(&env, tx.clone(), wrong).await;
        assert_rpc_error(&error, INVALID_PARAMS_CODE, "invalid transaction signature")?;
    }

    let signature = standalone(&slh, &tx);
    let TempoSignature::Primitive(primitive) = &signature else {
        unreachable!()
    };
    let intrinsic = primitive.intrinsic_verification_gas();
    let slh_send = submit(&mut env, tx, signature, true).await?;
    assert_eq!(slh_send.from(), slh.address());
    assert!(
        slh_send.gas_used() <= estimate,
        "{} > {estimate}",
        slh_send.gas_used()
    );

    let tx = create_basic_aa_tx(chain_id, 0, vec![noop()], estimate);
    let signature = TempoSignature::Primitive(PrimitiveSignature::Secp256k1(
        ecdsa.sign_hash_sync(&tx.signature_hash())?,
    ));
    let ecdsa_send = submit(&mut env, tx, signature, true).await?;
    assert_eq!(slh_send.gas_used() - ecdsa_send.gas_used(), intrinsic);
    Ok(())
}

/// Before T15, a standalone SLH-DSA sender and an SLH-DSA `recover` are rejected.
#[tokio::test(flavor = "multi_thread")]
async fn standalone_slh_dsa_rejected_when_inactive() -> eyre::Result<()> {
    let mut env = environment().await?;
    let slh = SlhDsaOwner::new(0x93);
    env.fund_account(slh.address()).await?;
    let tx = create_basic_aa_tx(env.chain_id(), 0, vec![noop()], GAS_LIMIT);
    reject_with(
        &env,
        tx.clone(),
        standalone(&slh, &tx),
        TempoInvalidTransaction::ConfigurableAccount(ConfigurableAccountError::SlhDsaInactive),
    )
    .await?;

    let hash = B256::repeat_byte(0x5b);
    let error = ISignatureVerifier::new(SIGNATURE_VERIFIER_ADDRESS, env.provider())
        .recover(hash, slh.sign(&hash).to_bytes())
        .call()
        .await
        .expect_err("an inactive SLH-DSA signature is malformed");
    assert_eq!(
        error.as_revert_data(),
        Some(ISignatureVerifier::InvalidFormat {}.abi_encode().into())
    );
    Ok(())
}

/// From T15, `recover` and `verify` accept an SLH-DSA signature over `hash`.
#[tokio::test(flavor = "multi_thread")]
async fn signature_verifier_recovers_slh_dsa() -> eyre::Result<()> {
    let env = t15_environment().await?;
    let slh = SlhDsaOwner::new(0x94);
    let verifier = ISignatureVerifier::new(SIGNATURE_VERIFIER_ADDRESS, env.provider());
    let hash = B256::repeat_byte(0x5c);
    let signature = slh.sign(&hash).to_bytes();
    assert_eq!(
        verifier.recover(hash, signature.clone()).call().await?,
        slh.address()
    );
    assert!(
        verifier
            .verify(slh.address(), hash, signature.clone())
            .call()
            .await?
    );
    assert!(
        !verifier
            .verify(Address::repeat_byte(1), hash, signature)
            .call()
            .await?
    );

    // A signature over another digest recovers no signer.
    let error = verifier
        .recover(hash, slh.sign(&keccak256(hash)).to_bytes())
        .call()
        .await
        .expect_err("a signature over another digest recovers no signer");
    assert_eq!(
        error.as_revert_data(),
        Some(ISignatureVerifier::InvalidSignature {}.abi_encode().into())
    );
    Ok(())
}

/// A standalone SLH-DSA EOA upgrades with `upgradeAccount`: afterwards its root key cannot send,
/// and the configuration witness can (TIP-1113, TIP-1190).
#[tokio::test(flavor = "multi_thread")]
async fn standalone_slh_dsa_eoa_upgrades() -> eyre::Result<()> {
    let mut env = t15_environment().await?;
    let slh = SlhDsaOwner::new(0x95);
    let mut account = ConfigurableAccount::migrated(slh.address(), 0x96, 2);
    env.fund_account(account.address).await?;

    let tx = account.transaction(&env, vec![account.upgrade_call()]);
    let signature = standalone(&slh, &tx);
    account.submit(&mut env, tx, signature, true).await?;
    assert_eq!(
        commitment(&env, account.address).await?,
        account.config.commitment().unwrap()
    );

    let tx = account.transaction(&env, vec![noop()]);
    reject_with(
        &env,
        tx.clone(),
        standalone(&slh, &tx),
        TempoInvalidTransaction::RootKeyRetired {
            account: account.address,
            role: RootKeyRole::Sender,
        },
    )
    .await?;
    let signature = account.sign(&tx)?;
    account.submit(&mut env, tx, signature, true).await?;
    Ok(())
}

/// Benchmarks cold import of SLH-DSA-heavy blocks into a node with a production-sized CPU pool.
///
/// Run with BENCH_CPUS and BENCH_ROUNDS, e.g.
/// BENCH_CPUS=16 cargo test -p tempo-node --release -- --ignored --nocapture slh_dsa_import_bench
#[tokio::test(flavor = "multi_thread")]
#[ignore]
async fn slh_dsa_import_bench() -> eyre::Result<()> {
    use alloy::consensus::BlockHeader;
    use alloy_rpc_types_engine::{ForkchoiceState, PayloadStatusEnum};
    use reth_node_api::BuiltPayload;
    use reth_primitives_traits::SealedBlock;
    use reth_provider::{BlockNumReader, BlockReader};
    use reth_tasks::{RuntimeBuilder, RuntimeConfig, TokioConfig};
    use std::{num::NonZeroUsize, sync::Arc, time::Instant};
    use tempo_payload_types::TempoExecutionData;

    struct SlhAccount {
        address: Address,
        config: ConfigurableAccountConfig,
        owners: Vec<SlhDsaOwner>,
        nonce: u64,
    }

    impl SlhAccount {
        fn new(index: u8) -> Self {
            let mut owners = (0..8)
                .map(|owner| SlhDsaOwner::new(0x80 + index * 8 + owner))
                .collect::<Vec<_>>();
            owners.sort_by_key(SlhDsaOwner::address);
            let addresses = owners.iter().map(SlhDsaOwner::address).collect::<Vec<_>>();
            let config = ConfigurableAccountConfig {
                threshold: 8,
                ..config(B256::repeat_byte(0x40 + index), 0, &addresses)
            };
            Self {
                address: config.derive_account().unwrap(),
                config,
                owners,
                nonce: 0,
            }
        }

        fn next(&mut self, chain_id: u64, gas_limit: u64) -> TempoTxEnvelope {
            let transfer = Call::new(
                DEFAULT_FEE_TOKEN,
                ITIP20::transferCall {
                    to: Address::repeat_byte(0x74),
                    amount: U256::from(1),
                }
                .abi_encode(),
            );
            let tx = create_basic_aa_tx(chain_id, self.nonce, vec![transfer], gas_limit);
            self.nonce += 1;
            let digest = Target::tx(&tx, self.address, 0).digest;
            let approvals = std::thread::scope(|scope| {
                let handles = self
                    .owners
                    .iter()
                    .map(|owner| scope.spawn(move || owner.sign(&digest)))
                    .collect::<Vec<_>>();
                handles
                    .into_iter()
                    .map(|handle| handle.join().unwrap())
                    .collect::<Vec<_>>()
            });
            let signature = TempoSignature::ConfigurableAccount(
                ConfigurableAccountSignature::try_new(self.address, self.config.clone(), approvals)
                    .expect("bounded owner approvals"),
            );
            tx.into_signed(signature).into()
        }
    }

    let cpus = std::env::var("BENCH_CPUS").map_or(16, |cpus| cpus.parse().unwrap());
    let rounds = std::env::var("BENCH_ROUNDS").map_or(5, |rounds| rounds.parse().unwrap());

    let mut env = t15_environment().await?;
    let chain_id = env.chain_id();
    let mut accounts = (0..8).map(SlhAccount::new).collect::<Vec<_>>();
    let provider = tempo_provider(&env);
    for account in &accounts {
        env.fund_account(account.address).await?;
        env.fund_account(account.address).await?;
    }
    // Registers every account.
    for account in &mut accounts {
        let tx = account.next(chain_id, 8_000_000);
        provider.send_raw_transaction(&tx.encoded_2718()).await?;
    }
    env.setup.node.advance_block().await?;

    // Each scenario sends txs_per_account transfers from every 8-of-8 SLH-DSA account.
    // After the first scenario, gas limits are tight so a full payment lane fits ~106 transfers.
    let mut scenarios = Vec::new();
    let mut gas_limit = 8_000_000;
    for (label, txs_per_account) in [
        ("8 txs x 8 SLH-DSA", 1),
        ("24 txs x 8 SLH-DSA", 3),
        ("32 txs x 8 SLH-DSA", 4),
        ("104 txs x 8 SLH-DSA", 13),
    ] {
        let mut sent = 0;
        for _ in 0..txs_per_account {
            for account in &mut accounts {
                let tx = account.next(chain_id, gas_limit);
                provider.send_raw_transaction(&tx.encoded_2718()).await?;
                sent += 1;
            }
        }
        let block = env.setup.node.advance_block().await?;
        let included = block.block().body().transactions.len();
        assert_eq!(
            included, sent,
            "{label}: {included} of {sent} transactions in one block"
        );
        scenarios.push((block.block().number(), label));
        gas_limit = block.block().gas_used() / included as u64 + 20_000;
        println!("BENCH {label}: block gas used {}", block.block().gas_used());
    }

    // Decoding the blocks drops the verification caches of their signatures.
    let head = env.setup.node.inner.provider.best_block_number()?;
    let blocks = (1..=head)
        .map(|number| {
            let block = env
                .setup
                .node
                .inner
                .provider
                .block_by_number(number)?
                .unwrap();
            let encoded = alloy_rlp::encode(&block);
            let decoded: tempo_primitives::Block = alloy_rlp::Decodable::decode(&mut &encoded[..])?;
            Ok(SealedBlock::seal_slow(decoded))
        })
        .collect::<eyre::Result<Vec<_>>>()?;
    let spec = env.setup.node.inner.chain_spec();

    let mut timings = vec![Vec::new(); scenarios.len()];
    for _ in 0..rounds {
        let runtime = RuntimeBuilder::new(
            RuntimeConfig::default()
                .with_cpu_cores(NonZeroUsize::new(cpus).unwrap())
                .with_tokio(TokioConfig::existing_handle(
                    tokio::runtime::Handle::current(),
                )),
        )
        .build()?;
        let (receiver, _) = crate::utils::tempo_test_setup(1, Arc::clone(&spec))
            .with_dev_mode(true)
            .with_runtime(runtime)
            .build_single()
            .await?;
        let engine = receiver.inner.add_ons_handle.beacon_engine_handle.clone();
        for block in &blocks {
            let hash = block.hash();
            let number = block.number();
            let start = Instant::now();
            let status = engine
                .new_payload(TempoExecutionData {
                    block: block.clone().into(),
                })
                .await?;
            let elapsed = start.elapsed();
            assert_eq!(status.status, PayloadStatusEnum::Valid, "block {number}");
            if let Some(index) = scenarios.iter().position(|(n, _)| *n == number) {
                timings[index].push(elapsed);
            }
            engine
                .fork_choice_updated(
                    ForkchoiceState {
                        head_block_hash: hash,
                        safe_block_hash: hash,
                        finalized_block_hash: hash,
                    },
                    None,
                )
                .await?;
        }
        drop(receiver);
    }

    println!("BENCH cpus={cpus} rounds={rounds}");
    for ((_, label), mut times) in scenarios.into_iter().zip(timings) {
        times.sort();
        let ms = |d: std::time::Duration| d.as_secs_f64() * 1000.0;
        println!(
            "BENCH {label}: median {:.1} ms, min {:.1} ms, max {:.1} ms, all {:?}",
            ms(times[times.len() / 2]),
            ms(times[0]),
            ms(times[times.len() - 1]),
            times.iter().map(|t| ms(*t).round()).collect::<Vec<_>>()
        );
    }
    Ok(())
}
