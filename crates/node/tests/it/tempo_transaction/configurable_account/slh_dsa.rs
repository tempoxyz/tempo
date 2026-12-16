//! SLH-DSA-SHAKE-128s configurable account owner approvals (TIP-1190, signature type `0x06`)
//! from T15, and their rejection before it.
use super::*;
use alloy::sol_types::SolError;
use jsonrpsee::types::error::INVALID_PARAMS_CODE;
use reth_transaction_pool::validate::DEFAULT_MAX_TX_INPUT_BYTES;
use tempo_contracts::precompiles::{
    ACCOUNT_KEYCHAIN_ADDRESS, ISignatureVerifier, SIGNATURE_VERIFIER_ADDRESS,
    account_keychain::IAccountKeychain::{KeyRestrictions, SignatureType as KeychainSignatureType},
    authorizeKeyCall,
};
use tempo_evm::transaction_error::ConfigurableAccountError;
use tempo_primitives::{
    crypto::slh_dsa_test_utils,
    gas::{SECP256K1_VERIFY_GAS, SLH_DSA_128S_VERIFY_GAS},
    transaction::{
        KeyAuthorization, SignedKeyAuthorization, SlhDsa128sSignature, derive_slh_dsa_128s_address,
    },
};
use tempo_transaction_pool::transaction::MAX_AA_TX_ENCODED_BYTES;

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
        PrimitiveSignature::SlhDsa128s(Box::new(SlhDsa128sSignature {
            public_key: self.public_key,
            signature: alloy::primitives::FixedBytes::from_slice(&slh_dsa_test_utils::sign(
                &key, digest,
            )),
        }))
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
    // 128,000 - 8,000 verification plus 7,889 nonzero bytes against 130 P256 bytes.
    assert!(
        slh_estimate >= p256_estimate + 120_000 + 120_000,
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
        TempoInvalidTransaction::ConfigurableAccount(
            ConfigurableAccountError::InactiveSignatureType,
        ),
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
        // Registered sends of the same shape differ only by the second approval's verification
        // and the calldata of the account and owner addresses they carry.
        if nonce == 1 {
            let address_gas = |address: Address| -> u64 {
                address
                    .iter()
                    .map(|&byte| if byte == 0 { 4 } else { 16 })
                    .sum()
            };
            assert_eq!(
                slh_send.gas_used() + address_gas(ecdsa_account) + address_gas(other.address()),
                ecdsa_send.gas_used() + slh_gas - SECP256K1_VERIFY_GAS
                    + address_gas(account)
                    + address_gas(slh.address())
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
        TempoInvalidTransaction::ConfigurableAccount(
            ConfigurableAccountError::InactiveSignatureType,
        ),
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

/// Before T15, RPC rejects an SLH-DSA sender as inactive without verifying its signature: one
/// over other transaction bytes gets the same error as a valid one, not a signature error.
#[tokio::test(flavor = "multi_thread")]
async fn unverifiable_slh_dsa_rejected_as_inactive() -> eyre::Result<()> {
    let env = environment().await?;
    let slh = SlhDsaOwner::new(0x94);
    let tx = create_basic_aa_tx(env.chain_id(), 0, vec![noop()], GAS_LIMIT);
    let other = create_basic_aa_tx(env.chain_id(), 1, vec![noop()], GAS_LIMIT);
    reject_with(
        &env,
        tx,
        standalone(&slh, &other),
        TempoInvalidTransaction::ConfigurableAccount(
            ConfigurableAccountError::InactiveSignatureType,
        ),
    )
    .await
}

/// RPC rejects a Tempo transaction above the pool's encoded size limit before recovering its
/// sender: its unverifiable signature gets the size error, not a signature error, and the error
/// reports the pool's admission limit rather than the 256 KiB cap.
#[tokio::test(flavor = "multi_thread")]
async fn oversized_tempo_transaction_rejected_before_recovery() -> eyre::Result<()> {
    let env = t15_environment().await?;
    let call = Call::new(
        Address::repeat_byte(0x73),
        vec![0u8; MAX_AA_TX_ENCODED_BYTES],
    );
    let tx = create_basic_aa_tx(env.chain_id(), 0, vec![call], GAS_LIMIT);
    // An all-zero secp256k1 signature, which recovers no sender.
    let signature = TempoSignature::default();
    let size = TempoTxEnvelope::from(tx.clone().into_signed(signature.clone())).encode_2718_len();
    assert_rpc_error(
        &rejection(&env, tx, signature).await,
        EthRpcErrorCode::InvalidInput.code(),
        &format!("oversized data: transaction size {size}, limit {DEFAULT_MAX_TX_INPUT_BYTES}"),
    )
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

/// A Keychain V2 signature of `tx` for `account` by the SLH-DSA access key `slh`.
fn slh_access_key_signed(
    slh: &SlhDsaOwner,
    tx: &TempoTransaction,
    account: Address,
) -> TempoSignature {
    TempoSignature::Keychain(KeychainSignature::new(
        account,
        slh.sign(&KeychainSignature::signing_hash(
            tx.signature_hash(),
            account,
        )),
    ))
}

/// A Keychain V2 signature of `tx` for `account` by the secp256k1 access key `key`.
fn secp_access_key_signed(
    key: &PrivateKeySigner,
    tx: &TempoTransaction,
    account: Address,
) -> eyre::Result<TempoSignature> {
    let digest = KeychainSignature::signing_hash(tx.signature_hash(), account);
    Ok(TempoSignature::Keychain(KeychainSignature::new(
        account,
        PrimitiveSignature::Secp256k1(key.sign_hash_sync(&digest)?),
    )))
}

/// An unrestricted grant of the SLH-DSA access key `slh`, signed by the secp256k1 `root`.
fn slh_grant(
    chain_id: u64,
    slh: &SlhDsaOwner,
    root: &PrivateKeySigner,
) -> eyre::Result<SignedKeyAuthorization> {
    let grant = KeyAuthorization::unrestricted(chain_id, SignatureType::SlhDsa128s, slh.address());
    let signature = PrimitiveSignature::Secp256k1(root.sign_hash_sync(&grant.signature_hash())?);
    Ok(grant.into_signed(signature))
}

/// `verifyKeychain` of `signature` over `hash` for `account`.
async fn verify_keychain(
    env: &Localnet,
    account: Address,
    hash: B256,
    signature: TempoSignature,
) -> Result<bool, alloy::contract::Error> {
    ISignatureVerifier::new(SIGNATURE_VERIFIER_ADDRESS, env.provider())
        .verifyKeychain(account, hash, signature.to_bytes())
        .call()
        .await
}

/// From T15 a secp256k1 root grants an SLH-DSA access key inline and with `authorizeKey`; each
/// key sends Keychain V2 transactions by signing the keychain signing hash, and `verifyKeychain`
/// accepts its signatures over the keychain message hash.
#[tokio::test(flavor = "multi_thread")]
async fn slh_dsa_access_key_grants_and_sends() -> eyre::Result<()> {
    let mut env = t15_environment().await?;
    let chain_id = env.chain_id();
    let root = signer(0xa1);
    let account = root.address();
    let inline = SlhDsaOwner::new(0xa2);
    let called = SlhDsaOwner::new(0xa3);
    env.fund_account(account).await?;

    // The inline grant's transaction, signed by the granted key itself.
    let mut tx = create_basic_aa_tx(chain_id, 0, vec![noop()], GAS_LIMIT);
    tx.key_authorization = Some(slh_grant(chain_id, &inline, &root)?);
    // A signature over the bare transaction hash names no keychain key.
    let wrong = TempoSignature::Keychain(KeychainSignature::new(
        account,
        inline.sign(&tx.signature_hash()),
    ));
    rejection(&env, tx.clone(), wrong).await;
    let signature = slh_access_key_signed(&inline, &tx, account);
    let receipt = submit(&mut env, tx, signature, true).await?;
    assert_eq!(receipt.from(), account);

    // The root authorizes a second SLH-DSA key with `authorizeKey`; both keys then send.
    let authorize = authorizeKeyCall {
        keyId: called.address(),
        signatureType: KeychainSignatureType::SlhDsa128,
        config: KeyRestrictions::unrestricted(),
    };
    let tx = create_basic_aa_tx(
        chain_id,
        1,
        vec![Call::new(ACCOUNT_KEYCHAIN_ADDRESS, authorize.abi_encode())],
        GAS_LIMIT,
    );
    let signature = TempoSignature::from(root.sign_hash_sync(&tx.signature_hash())?);
    submit(&mut env, tx, signature, true).await?;
    let tx = create_basic_aa_tx(chain_id, 2, vec![noop()], GAS_LIMIT);
    let signature = slh_access_key_signed(&called, &tx, account);
    submit(&mut env, tx, signature, true).await?;
    let tx = create_basic_aa_tx(chain_id, 3, vec![noop()], GAS_LIMIT);
    let signature = slh_access_key_signed(&inline, &tx, account);
    submit(&mut env, tx, signature, true).await?;

    let hash = B256::repeat_byte(0x5d);
    let message = |slh: &SlhDsaOwner, digest: B256| {
        TempoSignature::Keychain(KeychainSignature::new(account, slh.sign(&digest)))
    };
    for key in [&inline, &called] {
        assert!(
            verify_keychain(
                &env,
                account,
                hash,
                message(key, KeychainSignature::signing_hash(hash, account))
            )
            .await?
        );
    }
    assert!(
        !verify_keychain(
            &env,
            Address::repeat_byte(1),
            hash,
            message(&inline, KeychainSignature::signing_hash(hash, account))
        )
        .await?
    );
    // A signature over the bare hash is not a keychain signature.
    verify_keychain(&env, account, hash, message(&inline, hash))
        .await
        .expect_err("a bare-hash signature names no keychain key");
    Ok(())
}

/// A standalone SLH-DSA root signs an inline key authorization's signature hash, and its granted
/// secp256k1 key sends for it.
#[tokio::test(flavor = "multi_thread")]
async fn slh_dsa_root_signs_a_key_authorization() -> eyre::Result<()> {
    let mut env = t15_environment().await?;
    let chain_id = env.chain_id();
    let slh = SlhDsaOwner::new(0xa4);
    let account = slh.address();
    let key = signer(0xa5);
    env.fund_account(account).await?;

    let grant = KeyAuthorization::unrestricted(chain_id, SignatureType::Secp256k1, key.address());
    let mut tx = create_basic_aa_tx(chain_id, 0, vec![noop()], GAS_LIMIT);
    // A signature over another digest recovers no grant signer.
    tx.key_authorization = Some(grant.clone().into_signed(slh.sign(
        &KeychainSignature::signing_hash(grant.signature_hash(), account),
    )));
    rejection(
        &env,
        tx.clone(),
        secp_access_key_signed(&key, &tx, account)?,
    )
    .await;

    tx.key_authorization = Some(grant.clone().into_signed(slh.sign(&grant.signature_hash())));
    let signature = secp_access_key_signed(&key, &tx, account)?;
    let receipt = submit(&mut env, tx, signature, true).await?;
    assert_eq!(receipt.from(), account);
    let tx = create_basic_aa_tx(chain_id, 1, vec![noop()], GAS_LIMIT);
    let signature = secp_access_key_signed(&key, &tx, account)?;
    submit(&mut env, tx, signature, true).await?;
    Ok(())
}

/// A configurable parent with an SLH-DSA owner grants a configurable delegate with an SLH-DSA
/// owner: each approval signs the same configurable account digest a classical owner would, for the
/// grant, the delegate's transaction, and the delegate's `verifyKeychain` message.
#[tokio::test(flavor = "multi_thread")]
async fn slh_dsa_configurable_delegate_grants_and_sends() -> eyre::Result<()> {
    let mut env = t15_environment().await?;
    let chain_id = env.chain_id();
    let parent_owner = SlhDsaOwner::new(0xa6);
    let delegate_owner = SlhDsaOwner::new(0xa7);
    let parent_config = config(B256::repeat_byte(0xa8), 0, &[parent_owner.address()]);
    let delegate_config = config(B256::repeat_byte(0xa9), 0, &[delegate_owner.address()]);
    let parent = parent_config.derive_account().unwrap();
    let delegate = delegate_config.derive_account().unwrap();
    env.fund_account(parent).await?;

    let grant =
        KeyAuthorization::unrestricted(chain_id, SignatureType::ConfigurableAccount, delegate)
            .with_account(parent);
    let approval = parent_owner.sign(&configurable_account_digest(
        grant.signature_hash(),
        parent,
        0,
    ));
    let grant_signature =
        ConfigurableAccountSignature::try_new(parent, parent_config.clone(), vec![approval])
            .expect("one bounded owner approval");
    let delegate_signed = |digest: B256| {
        TempoSignature::Keychain(KeychainSignature::new(
            parent,
            ConfigurableAccountSignature::try_new(
                delegate,
                delegate_config.clone(),
                vec![delegate_owner.sign(&digest)],
            )
            .expect("one bounded owner approval"),
        ))
    };
    let mut tx = create_basic_aa_tx(chain_id, 0, vec![noop()], GAS_LIMIT);
    tx.key_authorization = Some(grant.into_signed(grant_signature));
    // The direct keychain digest, without the delegate's configurable account binding, is not the
    // delegate's.
    let wrong = delegate_signed(KeychainSignature::signing_hash(tx.signature_hash(), parent));
    rejection(&env, tx.clone(), wrong).await;
    let signature = delegate_signed(configurable_account_digest(
        KeychainSignature::signing_hash(tx.signature_hash(), parent),
        delegate,
        0,
    ));
    let receipt = submit(&mut env, tx, signature, true).await?;
    assert_eq!(receipt.from(), parent);
    assert_eq!(
        commitment(&env, parent).await?,
        parent_config.commitment().unwrap()
    );

    let hash = B256::repeat_byte(0x5e);
    assert!(
        verify_keychain(
            &env,
            parent,
            hash,
            delegate_signed(configurable_account_digest(
                KeychainSignature::signing_hash(hash, parent),
                delegate,
                0,
            ))
        )
        .await?
    );
    let tx = create_basic_aa_tx(chain_id, 1, vec![noop()], GAS_LIMIT);
    let signature = delegate_signed(configurable_account_digest(
        KeychainSignature::signing_hash(tx.signature_hash(), parent),
        delegate,
        0,
    ));
    submit(&mut env, tx, signature, true).await?;
    Ok(())
}

/// Before T15, an SLH-DSA access key grant and an SLH-DSA-signed key authorization are rejected
/// before execution.
#[tokio::test(flavor = "multi_thread")]
async fn slh_dsa_access_keys_rejected_when_inactive() -> eyre::Result<()> {
    let mut env = environment().await?;
    let chain_id = env.chain_id();
    let root = signer(0xaa);
    let slh = SlhDsaOwner::new(0xab);
    env.fund_account(root.address()).await?;
    env.fund_account(slh.address()).await?;
    let inactive = || {
        TempoInvalidTransaction::ConfigurableAccount(
            ConfigurableAccountError::InactiveSignatureType,
        )
    };

    let mut tx = create_basic_aa_tx(chain_id, 0, vec![noop()], GAS_LIMIT);
    tx.key_authorization = Some(slh_grant(chain_id, &slh, &root)?);
    let signature = slh_access_key_signed(&slh, &tx, root.address());
    reject_with(&env, tx, signature, inactive()).await?;

    let key = signer(0xac);
    let grant = KeyAuthorization::unrestricted(chain_id, SignatureType::Secp256k1, key.address());
    let mut tx = create_basic_aa_tx(chain_id, 0, vec![noop()], GAS_LIMIT);
    tx.key_authorization = Some(grant.clone().into_signed(slh.sign(&grant.signature_hash())));
    let signature = secp_access_key_signed(&key, &tx, slh.address())?;
    reject_with(&env, tx, signature, inactive()).await?;
    Ok(())
}

/// `eth_estimateGas` for a Keychain V2 transaction by a registered SLH-DSA access key covers its
/// send when the request names the key type. A request that omits it is modeled with a
/// secp256k1 signature, which the key does not accept, so estimation fails rather than returning
/// a limit too low for the SLH-DSA verification.
#[tokio::test(flavor = "multi_thread")]
async fn slh_dsa_access_key_estimate_covers_the_send() -> eyre::Result<()> {
    let mut env = t15_environment().await?;
    let chain_id = env.chain_id();
    let root = signer(0xad);
    let account = root.address();
    let slh = SlhDsaOwner::new(0xae);
    env.fund_account(account).await?;

    let authorize = authorizeKeyCall {
        keyId: slh.address(),
        signatureType: KeychainSignatureType::SlhDsa128,
        config: KeyRestrictions::unrestricted(),
    };
    let tx = create_basic_aa_tx(
        chain_id,
        0,
        vec![Call::new(ACCOUNT_KEYCHAIN_ADDRESS, authorize.abi_encode())],
        GAS_LIMIT,
    );
    let signature = TempoSignature::from(root.sign_hash_sync(&tx.signature_hash())?);
    submit(&mut env, tx, signature, true).await?;

    let request = |key_type: Option<SignatureType>| TempoTransactionRequest {
        inner: TransactionRequest {
            from: Some(account),
            to: Some(noop().to),
            ..Default::default()
        },
        fee_token: Some(DEFAULT_FEE_TOKEN),
        key_id: Some(slh.address()),
        key_type,
        ..Default::default()
    };
    let estimate = tempo_provider(&env)
        .estimate_gas(request(Some(SignatureType::SlhDsa128s)))
        .latest()
        .await?;
    tempo_provider(&env)
        .estimate_gas(request(None))
        .latest()
        .await
        .expect_err("a secp256k1 model of an SLH-DSA access key must not estimate");

    let tx = create_basic_aa_tx(chain_id, 1, vec![noop()], estimate);
    let signature = slh_access_key_signed(&slh, &tx, account);
    let send = submit(&mut env, tx, signature, true).await?;
    assert!(
        send.gas_used() <= estimate,
        "{} > {estimate}",
        send.gas_used()
    );
    assert!(
        send.gas_used() > SLH_DSA_128S_VERIFY_GAS,
        "{}",
        send.gas_used()
    );
    Ok(())
}
