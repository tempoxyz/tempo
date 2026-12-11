//! ML-DSA-87 standalone senders, configurable account owner approvals and `ISignatureVerifier`
//! signatures (TIP-1193, signature type `0x0a`) from T16, and their rejection before it.
use super::{
    slh_dsa::{SlhDsaOwner, Target, config, signed_by_all, t15_environment, t16_environment},
    *,
};
use alloy::{consensus::SignableTransaction, sol_types::SolError};
use jsonrpsee::types::error::INVALID_PARAMS_CODE;
use tempo_contracts::precompiles::{ISignatureVerifier, SIGNATURE_VERIFIER_ADDRESS};
use tempo_evm::transaction_error::ConfigurableAccountError;
use tempo_primitives::{
    crypto::{SlhDsaPayload, ml_dsa_test_utils},
    gas::{ML_DSA_87_VERIFY_GAS, SECP256K1_VERIFY_GAS},
    transaction::{MlDsa87Signature, derive_ml_dsa_87_address},
};

/// An ML-DSA-87 key.
struct MlDsaOwner {
    seed: u8,
    public_key: Bytes,
}

impl MlDsaOwner {
    fn new(seed: u8) -> Self {
        Self {
            seed,
            public_key: ml_dsa_test_utils::public_key(&ml_dsa_test_utils::signing_key(seed)).into(),
        }
    }

    fn address(&self) -> Address {
        derive_ml_dsa_87_address(&self.public_key)
    }

    /// Deterministic pure ML-DSA-87 signature over `SHA-512(X)` of a TIP-1190 role `payload`.
    fn sign(&self, payload: &SlhDsaPayload) -> PrimitiveSignature {
        let key = ml_dsa_test_utils::signing_key(self.seed);
        PrimitiveSignature::MlDsa87(MlDsa87Signature {
            public_key: self.public_key.clone(),
            signature: ml_dsa_test_utils::sign(&key, payload).into(),
        })
    }
}

/// An owner approval of a role's [`Target`].
type Approve<'a> = &'a dyn Fn(&Target) -> PrimitiveSignature;

/// The approvals of `approvals` in ascending owner order, the order a quorum lists them in.
fn ascending<'a>(mut approvals: Vec<(Address, Approve<'a>)>) -> Vec<Approve<'a>> {
    approvals.sort_by_key(|(owner, _)| *owner);
    approvals.into_iter().map(|(_, approve)| approve).collect()
}

/// The verification gas of a configurable account `signature`.
fn verification_gas(signature: &TempoSignature) -> u64 {
    signature
        .as_configurable_account()
        .and_then(ConfigurableAccountSignature::verification_gas)
        .expect("a bounded configurable account signature")
}

/// A standalone ML-DSA-87 sender signs over TIP-1190 `tx`.
fn standalone(ml: &MlDsaOwner, tx: &TempoTransaction) -> TempoSignature {
    let mut signing_bytes = Vec::new();
    tx.encode_for_signing(&mut signing_bytes);
    TempoSignature::Primitive(ml.sign(&SlhDsaPayload::tx(&signing_bytes)))
}

/// A 3-of-3 account of one secp256k1, one SLH-DSA-SHAKE-128s and one ML-DSA-87 key registers and
/// sends with all three approvals, any two are short of the threshold, the ML-DSA approval costs
/// exactly its verification and encoding gas over an ECDSA one, and `verifyConfigurableAccount`
/// accepts the mixed quorum.
#[tokio::test(flavor = "multi_thread")]
async fn ecdsa_slh_dsa_and_ml_dsa_sign_three_of_three() -> eyre::Result<()> {
    let mut env = t16_environment().await?;
    let chain_id = env.chain_id();
    let ecdsa = signer(0xa1);
    let slh = SlhDsaOwner::new(0xa2);
    let ml = MlDsaOwner::new(0xa3);
    let mixed = ConfigurableAccountConfig {
        threshold: 3,
        ..config(
            B256::repeat_byte(0xa4),
            0,
            &[ecdsa.address(), slh.address(), ml.address()],
        )
    };
    let account = mixed.derive_account().unwrap();
    env.fund_account(account).await?;
    let ecdsa_sign = |target: &Target| {
        PrimitiveSignature::Secp256k1(ecdsa.sign_hash_sync(&target.digest).unwrap())
    };
    let slh_sign = |target: &Target| slh.sign(&target.payload);
    let ml_sign = |target: &Target| ml.sign(&target.payload);
    let ecdsa_approval: (Address, Approve<'_>) = (ecdsa.address(), &ecdsa_sign);
    let slh_approval: (Address, Approve<'_>) = (slh.address(), &slh_sign);
    let ml_approval: (Address, Approve<'_>) = (ml.address(), &ml_sign);
    let all = ascending(vec![ecdsa_approval, slh_approval, ml_approval]);

    let tx = create_basic_aa_tx(chain_id, 0, vec![noop()], GAS_LIMIT);
    submit(
        &mut env,
        tx.clone(),
        signed_by_all(account, mixed.clone(), &tx, &all),
        true,
    )
    .await?;
    assert_eq!(
        commitment(&env, account).await?,
        mixed.commitment().unwrap()
    );

    // Any two owners are short of the threshold, so sender recovery fails.
    let tx = create_basic_aa_tx(chain_id, 1, vec![noop()], GAS_LIMIT);
    for pair in [
        vec![ecdsa_approval, slh_approval],
        vec![ecdsa_approval, ml_approval],
        vec![slh_approval, ml_approval],
    ] {
        let error = rejection(
            &env,
            tx.clone(),
            signed_by_all(account, mixed.clone(), &tx, &ascending(pair)),
        )
        .await;
        assert_rpc_error(&error, INVALID_PARAMS_CODE, "invalid transaction signature")?;
    }
    let signature = signed_by_all(account, mixed.clone(), &tx, &all);
    let mixed_gas = verification_gas(&signature);
    let mixed_send = submit(&mut env, tx, signature, true).await?;

    // The same registered send with the ML-DSA owner swapped for a second ECDSA key.
    let other = signer(0xa5);
    let other_config = ConfigurableAccountConfig {
        threshold: 3,
        ..config(
            B256::repeat_byte(0xa6),
            0,
            &[ecdsa.address(), slh.address(), other.address()],
        )
    };
    let other_account = other_config.derive_account().unwrap();
    env.fund_account(other_account).await?;
    let other_sign = |target: &Target| {
        PrimitiveSignature::Secp256k1(other.sign_hash_sync(&target.digest).unwrap())
    };
    let approvals = ascending(vec![
        ecdsa_approval,
        slh_approval,
        (other.address(), &other_sign),
    ]);
    for nonce in 0..2 {
        let tx = create_basic_aa_tx(chain_id, nonce, vec![noop()], GAS_LIMIT);
        let signature = signed_by_all(other_account, other_config.clone(), &tx, &approvals);
        let ecdsa_gas = verification_gas(&signature);
        let ecdsa_send = submit(&mut env, tx, signature, true).await?;
        // Registered sends of the same shape differ only by their quorums' verification gas: the
        // ML-DSA approval's 150,000 plus its encoding against a secp256k1 recovery, and the
        // calldata of the other approvals.
        if nonce == 1 {
            assert_eq!(
                mixed_send.gas_used() - ecdsa_send.gas_used(),
                mixed_gas - ecdsa_gas
            );
            assert!(mixed_gas - ecdsa_gas > ML_DSA_87_VERIFY_GAS - SECP256K1_VERIFY_GAS);
        }
    }

    // `verifyConfigurableAccount` accepts the quorum over the message role only.
    let hash = B256::repeat_byte(0x5d);
    let target = Target::message(hash, account, mixed.version);
    let message = TempoSignature::ConfigurableAccount(
        ConfigurableAccountSignature::try_new(
            account,
            mixed.clone(),
            all.iter().map(|approve| approve(&target)).collect(),
        )
        .expect("bounded owner approvals"),
    );
    let verifier = ISignatureVerifier::new(SIGNATURE_VERIFIER_ADDRESS, env.provider());
    assert!(
        verifier
            .verifyConfigurableAccount(account, hash, message.to_bytes())
            .call()
            .await?
    );
    let other_hash = verifier
        .verifyConfigurableAccount(account, B256::repeat_byte(0x5e), message.to_bytes())
        .call()
        .await
        .expect_err("approvals of another hash do not verify");
    assert_eq!(
        other_hash.as_revert_data(),
        Some(ISignatureVerifier::InvalidSignature {}.abi_encode().into())
    );
    Ok(())
}

/// A standalone ML-DSA-87 EOA (`0x0a`) sends from T16 for exactly its intrinsic verification gas
/// over an ECDSA EOA, its estimate covers the send, and a signature in the message context or over
/// other transaction bytes does not recover the sender.
#[tokio::test(flavor = "multi_thread")]
async fn standalone_ml_dsa_eoa_sends() -> eyre::Result<()> {
    let mut env = t16_environment().await?;
    let chain_id = env.chain_id();
    let ml = MlDsaOwner::new(0xb1);
    let ecdsa = signer(0xb2);
    env.fund_account(ml.address()).await?;
    env.fund_account(ecdsa.address()).await?;

    let estimate = tempo_provider(&env)
        .estimate_gas(TempoTransactionRequest {
            inner: TransactionRequest {
                from: Some(ml.address()),
                to: Some(noop().to),
                ..Default::default()
            },
            fee_token: Some(DEFAULT_FEE_TOKEN),
            key_type: Some(SignatureType::MlDsa87),
            ..Default::default()
        })
        .latest()
        .await?;

    let tx = create_basic_aa_tx(chain_id, 0, vec![noop()], estimate);
    for wrong in [
        TempoSignature::Primitive(ml.sign(&SlhDsaPayload::message(tx.signature_hash()))),
        standalone(
            &ml,
            &create_basic_aa_tx(chain_id, 1, vec![noop()], estimate),
        ),
    ] {
        let error = rejection(&env, tx.clone(), wrong).await;
        assert_rpc_error(&error, INVALID_PARAMS_CODE, "invalid transaction signature")?;
    }

    let signature = standalone(&ml, &tx);
    let TempoSignature::Primitive(primitive) = &signature else {
        unreachable!()
    };
    let intrinsic = primitive.intrinsic_verification_gas();
    let ml_send = submit(&mut env, tx, signature, true).await?;
    assert_eq!(ml_send.from(), ml.address());
    assert!(
        ml_send.gas_used() <= estimate,
        "{} > {estimate}",
        ml_send.gas_used()
    );

    let tx = create_basic_aa_tx(chain_id, 0, vec![noop()], estimate);
    let signature = TempoSignature::Primitive(PrimitiveSignature::Secp256k1(
        ecdsa.sign_hash_sync(&tx.signature_hash())?,
    ));
    let ecdsa_send = submit(&mut env, tx, signature, true).await?;
    assert_eq!(ml_send.gas_used() - ecdsa_send.gas_used(), intrinsic);
    Ok(())
}

/// Before T16, a standalone ML-DSA sender, an ML-DSA owner approval and an ML-DSA `recover` are
/// rejected.
#[tokio::test(flavor = "multi_thread")]
async fn ml_dsa_rejected_when_inactive() -> eyre::Result<()> {
    let mut env = t15_environment().await?;
    let chain_id = env.chain_id();
    let ml = MlDsaOwner::new(0xb3);
    env.fund_account(ml.address()).await?;
    let tx = create_basic_aa_tx(chain_id, 0, vec![noop()], GAS_LIMIT);
    reject_with(
        &env,
        tx.clone(),
        standalone(&ml, &tx),
        TempoInvalidTransaction::ConfigurableAccount(ConfigurableAccountError::PostQuantumInactive),
    )
    .await?;

    let owned = config(B256::repeat_byte(0xb4), 0, &[ml.address()]);
    let account = owned.derive_account().unwrap();
    env.fund_account(account).await?;
    let ml_sign = |target: &Target| ml.sign(&target.payload);
    reject_with(
        &env,
        tx.clone(),
        signed_by_all(account, owned, &tx, &[&ml_sign as Approve<'_>]),
        TempoInvalidTransaction::ConfigurableAccount(ConfigurableAccountError::PostQuantumInactive),
    )
    .await?;

    let hash = B256::repeat_byte(0x5f);
    let error = ISignatureVerifier::new(SIGNATURE_VERIFIER_ADDRESS, env.provider())
        .recover(hash, ml.sign(&SlhDsaPayload::message(hash)).to_bytes())
        .call()
        .await
        .expect_err("an inactive ML-DSA signature is malformed");
    assert_eq!(
        error.as_revert_data(),
        Some(ISignatureVerifier::InvalidFormat {}.abi_encode().into())
    );
    Ok(())
}

/// From T16, `recover` and `verify` accept an ML-DSA signature in the `tempo:message:v1` context
/// only.
#[tokio::test(flavor = "multi_thread")]
async fn signature_verifier_recovers_ml_dsa() -> eyre::Result<()> {
    let env = t16_environment().await?;
    let ml = MlDsaOwner::new(0xb5);
    let verifier = ISignatureVerifier::new(SIGNATURE_VERIFIER_ADDRESS, env.provider());
    let hash = B256::repeat_byte(0x60);
    let signature = ml.sign(&SlhDsaPayload::message(hash)).to_bytes();
    assert_eq!(
        verifier.recover(hash, signature.clone()).call().await?,
        ml.address()
    );
    assert!(
        verifier
            .verify(ml.address(), hash, signature.clone())
            .call()
            .await?
    );
    assert!(
        !verifier
            .verify(Address::repeat_byte(1), hash, signature)
            .call()
            .await?
    );
    let error = verifier
        .recover(
            hash,
            ml.sign(&SlhDsaPayload::tx(hash.as_slice())).to_bytes(),
        )
        .call()
        .await
        .expect_err("a transaction-context signature recovers no message signer");
    assert_eq!(
        error.as_revert_data(),
        Some(ISignatureVerifier::InvalidSignature {}.abi_encode().into())
    );
    Ok(())
}
