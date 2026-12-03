//! SLH-DSA owner approvals (TIP-1190 signature types `0x06` and `0x07`) and `configV1` accounts
//! on a chain that enables them at genesis, and their rejection on one that does not.
use super::*;
use alloy::{
    primitives::B512,
    sol_types::{SolError, SolEvent},
};
use jsonrpsee::types::error::INVALID_PARAMS_CODE;
use tempo_contracts::precompiles::{ISignatureVerifier, SIGNATURE_VERIFIER_ADDRESS};
use tempo_evm::transaction_error::ConfigurableAccountError;
use tempo_primitives::{
    crypto::{slh_dsa_128s_message, slh_dsa_256s_message},
    gas::SECP256K1_VERIFY_GAS,
    transaction::{
        AccountConfig, ConfigurableAccountConfigV1, ConfigurableAccountOwnerV1,
        SlhDsa128sSignature, SlhDsa256sSignature, derive_slh_dsa_128s_address,
        derive_slh_dsa_256s_owner_id,
    },
};

/// An SLH-DSA-SHA2-128s owner key.
struct SlhDsaOwner {
    secret_key: [u8; 64],
    public_key: B256,
}

impl SlhDsaOwner {
    fn new(seed: u8) -> Self {
        let mut secret_key = [0u8; 64];
        let mut public_key = [0u8; 32];
        slhdsa::sha2_128s::keygen(&[seed; 48], &mut secret_key, &mut public_key);
        Self {
            secret_key,
            public_key: B256::from(public_key),
        }
    }

    fn address(&self) -> Address {
        derive_slh_dsa_128s_address(&self.public_key)
    }

    /// Deterministic HashSLH-DSA signature over `digest` (FIPS 205 Algorithm 23).
    fn sign(&self, digest: B256) -> PrimitiveSignature {
        let addrnd: [u8; 16] = self.public_key[..16].try_into().unwrap();
        let signature = slhdsa::sha2_128s::slh_sign_internal(
            &slh_dsa_128s_message(digest.as_slice()),
            &self.secret_key,
            &addrnd,
        );
        PrimitiveSignature::SlhDsa128s(SlhDsa128sSignature {
            public_key: self.public_key,
            signature: signature.into(),
        })
    }
}

/// An SLH-DSA-SHAKE-256s owner key, whose owner is a 32-byte owner ID.
struct SlhDsa256sOwner {
    secret_key: [u8; 128],
    public_key: B512,
}

impl SlhDsa256sOwner {
    fn new(seed: u8) -> Self {
        let mut secret_key = [0u8; 128];
        let mut public_key = [0u8; 64];
        slhdsa::shake_256s::keygen(&[seed; 96], &mut secret_key, &mut public_key);
        Self {
            secret_key,
            public_key: B512::from(public_key),
        }
    }

    fn owner_id(&self) -> B256 {
        derive_slh_dsa_256s_owner_id(&self.public_key).expect("seed derives an allowed owner ID")
    }

    /// Deterministic HashSLH-DSA signature over `digest` (FIPS 205 Algorithm 23).
    fn sign(&self, digest: B256) -> PrimitiveSignature {
        let addrnd: [u8; 32] = self.public_key[..32].try_into().unwrap();
        let signature = slhdsa::shake_256s::slh_sign_internal(
            &slh_dsa_256s_message(digest.as_slice()),
            &self.secret_key,
            &addrnd,
        );
        PrimitiveSignature::SlhDsa256s(SlhDsa256sSignature {
            public_key: self.public_key,
            signature: signature.into(),
        })
    }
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

/// A 2-of-2 `configV1` of `owner_ids`, each of weight one.
fn two_of_two_v1(salt: B256, mut owner_ids: [B256; 2]) -> ConfigurableAccountConfigV1 {
    owner_ids.sort();
    ConfigurableAccountConfigV1 {
        salt,
        version: 0,
        threshold: 2,
        owners: owner_ids
            .into_iter()
            .map(|owner_id| ConfigurableAccountOwnerV1 {
                owner_id,
                weight: 1,
            })
            .collect(),
    }
}

/// The outer signature of `tx` under `config` by the owner `approvals`, each signing the
/// configurable account digest, in the order given.
fn signed_by_all(
    account: Address,
    config: impl Into<AccountConfig>,
    tx: &TempoTransaction,
    approvals: &[&dyn Fn(B256) -> PrimitiveSignature],
) -> TempoSignature {
    let config = config.into();
    let digest = configurable_account_digest(tx.signature_hash(), account, config.version());
    TempoSignature::ConfigurableAccount(
        ConfigurableAccountSignature::try_new(
            account,
            config,
            approvals.iter().map(|approve| approve(digest)).collect(),
        )
        .expect("bounded owner approvals"),
    )
}

/// The outer signature of `tx` by one owner `approval` under `config`.
fn signed_by(
    account: Address,
    config: &ConfigurableAccountConfig,
    tx: &TempoTransaction,
    approve: impl FnOnce(B256) -> eyre::Result<PrimitiveSignature>,
) -> eyre::Result<TempoSignature> {
    let digest = configurable_account_digest(tx.signature_hash(), account, config.version);
    Ok(TempoSignature::ConfigurableAccount(
        ConfigurableAccountSignature::try_new(account, config.clone(), vec![approve(digest)?])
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
    let approval = slh.sign(configurable_account_digest(hash, account, config.version));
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
    let mut env = environment_with_genesis(|genesis| {
        genesis["config"]["slhDsaTime"] = json!(0);
    })
    .await?;
    let chain_id = env.chain_id();
    let passkey = P256Owner::new(0x61);
    let slh = SlhDsaOwner::new(0x62);
    let salt = B256::repeat_byte(0x63);
    let initial = config(salt, 0, &[passkey.address(), slh.address()]);
    let account = initial.derive_account().unwrap();
    env.fund_account(account).await?;

    // The first send, signed by the SLH-DSA owner, registers the account.
    let tx = create_basic_aa_tx(chain_id, 0, vec![noop()], GAS_LIMIT);
    let signature = signed_by(account, &initial, &tx, |digest| Ok(slh.sign(digest)))?;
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
        PrimitiveSignatureType::SlhDsa,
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
    // 200,000 - 8,000 verification plus 7,889 nonzero bytes against 130 P256 bytes.
    assert!(
        slh_estimate >= p256_estimate + 192_000 + 120_000,
        "SLH-DSA {slh_estimate} vs P256 {p256_estimate}"
    );
    let tx = create_basic_aa_tx(chain_id, 1, vec![noop()], slh_estimate);
    let signature = signed_by(account, &initial, &tx, |digest| Ok(slh.sign(digest)))?;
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
    let signature = signed_by(account, &initial, &tx, |digest| Ok(slh.sign(digest)))?;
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
        signed_by(account, &quantum_only, &tx, |digest| passkey.sign(digest))?,
    )
    .await;
    assert_rpc_error(&error, INVALID_PARAMS_CODE, "invalid transaction signature")?;
    // ...nor under the old one, whose commitment was replaced.
    reject_with(
        &env,
        tx.clone(),
        signed_by(account, &initial, &tx, |digest| passkey.sign(digest))?,
        TempoInvalidTransaction::ConfigurableAccount(
            ConfigurableAccountError::ConfigurationCommitmentMismatch {
                expected: quantum_only.commitment().unwrap(),
                actual: initial.commitment().unwrap(),
            },
        ),
    )
    .await?;
    // The SLH-DSA owner still signs.
    let signature = signed_by(account, &quantum_only, &tx, |digest| Ok(slh.sign(digest)))?;
    submit(&mut env, tx, signature, true).await?;
    Ok(())
}

/// Without `slhDsaTime` in genesis, a configurable account signature with an SLH-DSA approval is
/// rejected before execution, while the same account still signs with its passkey.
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
        signed_by(account, &initial, &tx, |digest| Ok(slh.sign(digest)))?,
        TempoInvalidTransaction::ConfigurableAccount(ConfigurableAccountError::SlhDsaInactive),
    )
    .await?;
    let signature = signed_by(account, &initial, &tx, |digest| passkey.sign(digest))?;
    submit(&mut env, tx, signature, true).await?;
    Ok(())
}

/// A 2-of-2 account of one secp256k1 key and one SLH-DSA-SHA2-128s key (`configV0`): both
/// approvals register it and send, either alone is short of the threshold, and the SLH-DSA
/// approval costs exactly its verification and encoding gas over a second ECDSA approval.
#[tokio::test(flavor = "multi_thread")]
async fn ecdsa_and_slh_dsa_128s_sign_two_of_two() -> eyre::Result<()> {
    let mut env = environment_with_genesis(|genesis| {
        genesis["config"]["slhDsaTime"] = json!(0);
    })
    .await?;
    let chain_id = env.chain_id();
    let ecdsa = signer(0x81);
    let slh = SlhDsaOwner::new(0x82);
    let config = two_of_two(B256::repeat_byte(0x83), [ecdsa.address(), slh.address()]);
    let account = config.derive_account().unwrap();
    env.fund_account(account).await?;
    let ecdsa_sign =
        |digest: B256| PrimitiveSignature::Secp256k1(ecdsa.sign_hash_sync(&digest).unwrap());
    let slh_sign = |digest: B256| slh.sign(digest);
    // Approvals go in ascending owner order.
    let both: [&dyn Fn(B256) -> PrimitiveSignature; 2] = if ecdsa.address() < slh.address() {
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
        &ecdsa_sign as &dyn Fn(B256) -> PrimitiveSignature,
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
    let other_sign =
        |digest: B256| PrimitiveSignature::Secp256k1(other.sign_hash_sync(&digest).unwrap());
    let both_ecdsa: [&dyn Fn(B256) -> PrimitiveSignature; 2] = if ecdsa.address() < other.address()
    {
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

/// A 2-of-2 `configV1` account of one secp256k1 key (owner ID `0x00 * 12 || address`) and one
/// SLH-DSA-SHAKE-256s key (32-byte owner ID): both approvals register it with
/// `ConfigurableAccountConfigV1Updated` and send, either alone is short of the threshold, and
/// `verifyConfigurableAccount` accepts the quorum over a message.
#[tokio::test(flavor = "multi_thread")]
async fn ecdsa_and_slh_dsa_256s_sign_two_of_two_config_v1() -> eyre::Result<()> {
    let mut env = environment_with_genesis(|genesis| {
        genesis["config"]["slhDsaTime"] = json!(0);
    })
    .await?;
    let chain_id = env.chain_id();
    let ecdsa = signer(0x91);
    let slh = SlhDsa256sOwner::new(0x92);
    let config = two_of_two_v1(
        B256::repeat_byte(0x93),
        [ecdsa.address().into_word(), slh.owner_id()],
    );
    let account = config.derive_account().unwrap();
    env.fund_account(account).await?;
    let ecdsa_sign =
        |digest: B256| PrimitiveSignature::Secp256k1(ecdsa.sign_hash_sync(&digest).unwrap());
    let slh_sign = |digest: B256| slh.sign(digest);
    // A 20-byte owner ID starts with 12 zero bytes, so it always sorts first.
    let both: [&dyn Fn(B256) -> PrimitiveSignature; 2] = [&ecdsa_sign, &slh_sign];

    let tx = create_basic_aa_tx(chain_id, 0, vec![noop()], GAS_LIMIT);
    let signature = signed_by_all(account, config.clone(), &tx, &both);
    let expected = match &signature {
        TempoSignature::ConfigurableAccount(signature) => signature.config_commitment(),
        _ => unreachable!(),
    };
    let registration = submit(&mut env, tx, signature, true).await?;
    assert_eq!(commitment(&env, account).await?, expected);
    let registered = registration
        .logs()
        .iter()
        .filter(|log| log.address() == CONFIGURABLE_ACCOUNT_ADDRESS)
        .map(|log| IConfigurableAccount::ConfigurableAccountConfigV1Updated::decode_log(&log.inner))
        .collect::<Result<Vec<_>, _>>()?;
    assert_eq!(registered.len(), 1);
    assert_eq!(
        registered[0].data,
        IConfigurableAccount::ConfigurableAccountConfigV1Updated {
            account,
            commitment: expected,
            salt: config.salt,
            version: 0,
            threshold: 2,
            owners: config
                .owners
                .iter()
                .map(|owner| IConfigurableAccount::ConfigurableAccountOwnerV1 {
                    ownerId: owner.owner_id,
                    weight: owner.weight,
                })
                .collect(),
        }
    );

    let tx = create_basic_aa_tx(chain_id, 1, vec![noop()], GAS_LIMIT);
    for single in [
        &ecdsa_sign as &dyn Fn(B256) -> PrimitiveSignature,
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
    submit(&mut env, tx, signature, true).await?;

    // ERC-1271-style verification of the same 2-of-2 quorum over a message.
    let hash = B256::repeat_byte(0x5a);
    let digest = configurable_account_digest(hash, account, 0);
    let signature = TempoSignature::ConfigurableAccount(
        ConfigurableAccountSignature::try_new(
            account,
            config.clone(),
            vec![ecdsa_sign(digest), slh.sign(digest)],
        )
        .expect("bounded owner approvals"),
    );
    let verifier = ISignatureVerifier::new(SIGNATURE_VERIFIER_ADDRESS, env.provider());
    assert!(
        verifier
            .verifyConfigurableAccount(account, hash, signature.to_bytes())
            .call()
            .await?
    );
    Ok(())
}

/// Without `slhDsaTime` in genesis, a `configV1` account is rejected before execution even when
/// signed only by classical owners.
#[tokio::test(flavor = "multi_thread")]
async fn config_v1_rejected_when_inactive() -> eyre::Result<()> {
    let mut env = environment().await?;
    let chain_id = env.chain_id();
    let first = signer(0xa1);
    let second = signer(0xa2);
    let config = two_of_two_v1(
        B256::repeat_byte(0xa3),
        [first.address().into_word(), second.address().into_word()],
    );
    let account = config.derive_account().unwrap();
    env.fund_account(account).await?;
    let mut keys = [first, second];
    keys.sort_by_key(|key| key.address());
    let sign = |key: &PrivateKeySigner, digest: B256| {
        PrimitiveSignature::Secp256k1(key.sign_hash_sync(&digest).unwrap())
    };
    let tx = create_basic_aa_tx(chain_id, 0, vec![noop()], GAS_LIMIT);
    reject_with(
        &env,
        tx.clone(),
        signed_by_all(
            account,
            config,
            &tx,
            &[&|digest| sign(&keys[0], digest), &|digest| {
                sign(&keys[1], digest)
            }],
        ),
        TempoInvalidTransaction::ConfigurableAccount(ConfigurableAccountError::SlhDsaInactive),
    )
    .await
}
