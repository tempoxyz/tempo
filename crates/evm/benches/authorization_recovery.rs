//! Authorization recovery cost of converting signed transactions into EVM transactions.
//!
//! Each case converts one transaction carrying `n` authorizations, which recovers every authority
//! up front. The `sequential` cases recover the same list one signature at a time for comparison.

use alloy_consensus::{SignableTransaction, TxEip7702, transaction::Recovered};
use alloy_eips::eip7702::{Authorization, SignedAuthorization};
use alloy_primitives::{Address, B256, Bytes, U256, keccak256};
use alloy_signer::SignerSync;
use alloy_signer_local::PrivateKeySigner;
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use criterion::{BatchSize, BenchmarkId, Criterion, criterion_group, criterion_main};
use p256::ecdsa::{SigningKey, signature::hazmat::PrehashSigner};
use sha2::{Digest, Sha256};
use std::hint::black_box;
use tempo_chainspec::constants::gas::TEMPO_T1_TX_GAS_LIMIT_CAP;
use tempo_evm::TempoEvmTx;
use tempo_primitives::{
    AASigned, TempoTransaction, TempoTxEnvelope,
    transaction::{
        TempoSignedAuthorization,
        tt_authorization::MAGIC,
        tt_signature::{
            P256SignatureWithPreHash, PrimitiveSignature, TempoSignature, WebAuthnSignature,
            normalize_p256_s, p256_keypair,
        },
    },
};

#[cfg(not(target_env = "msvc"))]
#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

/// Authorization list lengths: the parallel threshold, a large list, and the most the T1+ gas cap
/// can pay for.
const COUNTS: [usize; 3] = [16, 256, 2_400];

#[derive(Clone, Copy)]
enum AuthorizationSignature {
    Secp256k1,
    P256,
    WebAuthn,
}

impl AuthorizationSignature {
    const fn name(self) -> &'static str {
        match self {
            Self::Secp256k1 => "secp256k1",
            Self::P256 => "p256",
            Self::WebAuthn => "webauthn",
        }
    }
}

fn authorization(index: usize) -> Authorization {
    Authorization {
        chain_id: U256::ONE,
        address: Address::with_last_byte(0x42),
        nonce: index as u64,
    }
}

fn sign_p256(key: &SigningKey, hash: B256) -> (B256, B256) {
    let signature: p256::ecdsa::Signature = key.sign_prehash(hash.as_slice()).unwrap();
    let bytes = signature.to_bytes();
    (
        B256::from_slice(&bytes[..32]),
        normalize_p256_s(&bytes[32..]).unwrap(),
    )
}

fn sign_webauthn(key: &SigningKey, challenge: B256) -> WebAuthnSignature {
    let mut webauthn_data = vec![0xAA; 32];
    webauthn_data.extend_from_slice(&[0x01, 0, 0, 0, 0]);
    let client_data_json = format!(
        r#"{{"type":"webauthn.get","challenge":"{}","origin":"https://example.com","crossOrigin":false}}"#,
        URL_SAFE_NO_PAD.encode(challenge)
    );
    let mut hasher = Sha256::new();
    hasher.update(&webauthn_data);
    hasher.update(Sha256::digest(client_data_json.as_bytes()));
    let (r, s) = sign_p256(key, B256::from_slice(&hasher.finalize()));
    webauthn_data.extend_from_slice(client_data_json.as_bytes());

    let point = key.verifying_key().to_encoded_point(false);
    WebAuthnSignature {
        webauthn_data: Bytes::from(webauthn_data),
        r,
        s,
        pub_key_x: B256::from_slice(point.x().unwrap()),
        pub_key_y: B256::from_slice(point.y().unwrap()),
    }
}

fn tempo_authorizations(
    signature: AuthorizationSignature,
    count: usize,
) -> Vec<TempoSignedAuthorization> {
    let secp256k1 = PrivateKeySigner::random();
    let (p256, pub_key_x, pub_key_y, _) = p256_keypair();
    (0..count)
        .map(|index| {
            let authorization = authorization(index);
            let mut buf = vec![MAGIC];
            alloy_rlp::Encodable::encode(&authorization, &mut buf);
            let hash = keccak256(buf);
            let signature = match signature {
                AuthorizationSignature::Secp256k1 => {
                    PrimitiveSignature::Secp256k1(secp256k1.sign_hash_sync(&hash).unwrap())
                }
                AuthorizationSignature::P256 => {
                    let (r, s) = sign_p256(&p256, hash);
                    PrimitiveSignature::P256(P256SignatureWithPreHash {
                        r,
                        s,
                        pub_key_x,
                        pub_key_y,
                        pre_hash: false,
                    })
                }
                AuthorizationSignature::WebAuthn => {
                    PrimitiveSignature::WebAuthn(sign_webauthn(&p256, hash))
                }
            };
            TempoSignedAuthorization::new_unchecked(
                authorization,
                TempoSignature::Primitive(signature),
            )
        })
        .collect()
}

fn eip7702_transaction(count: usize) -> Recovered<TempoTxEnvelope> {
    let signer = PrivateKeySigner::random();
    let authorization_list = (0..count)
        .map(|index| {
            let authorization = authorization(index);
            let signature = signer
                .sign_hash_sync(&authorization.signature_hash())
                .unwrap();
            SignedAuthorization::new_unchecked(
                authorization,
                u8::from(signature.v()),
                signature.r(),
                signature.s(),
            )
        })
        .collect();
    let transaction = TxEip7702 {
        gas_limit: TEMPO_T1_TX_GAS_LIMIT_CAP,
        authorization_list,
        ..Default::default()
    };
    Recovered::new_unchecked(
        TempoTxEnvelope::Eip7702(
            transaction.into_signed(alloy_primitives::Signature::test_signature()),
        ),
        signer.address(),
    )
}

fn aa_transaction(authorizations: Vec<TempoSignedAuthorization>) -> Recovered<TempoTxEnvelope> {
    let transaction = TempoTransaction {
        gas_limit: TEMPO_T1_TX_GAS_LIMIT_CAP,
        tempo_authorization_list: authorizations,
        ..Default::default()
    };
    let signature = TempoSignature::Primitive(PrimitiveSignature::Secp256k1(
        alloy_primitives::Signature::test_signature(),
    ));
    Recovered::new_unchecked(
        TempoTxEnvelope::AA(AASigned::new_unhashed(transaction, signature)),
        Address::with_last_byte(1),
    )
}

fn bench_conversion(
    c: &mut Criterion,
    group: &str,
    count: usize,
    transaction: &Recovered<TempoTxEnvelope>,
    sequential: impl Fn() -> usize,
) {
    let mut group = c.benchmark_group(group);
    group.sample_size(10);
    group.bench_function(BenchmarkId::new("convert", count), |b| {
        b.iter_batched(
            || transaction.clone(),
            |transaction| black_box(TempoEvmTx::from(transaction)),
            BatchSize::LargeInput,
        )
    });
    group.bench_function(BenchmarkId::new("sequential", count), |b| {
        b.iter(|| black_box(sequential()))
    });
    group.finish();
}

fn authorization_recovery(c: &mut Criterion) {
    for count in COUNTS {
        let transaction = eip7702_transaction(count);
        let TempoTxEnvelope::Eip7702(signed) = transaction.inner() else {
            unreachable!()
        };
        let authorizations = signed.tx().authorization_list.clone();
        bench_conversion(c, "eip7702/secp256k1", count, &transaction, || {
            authorizations
                .iter()
                .filter_map(|authorization| authorization.recover_authority().ok())
                .count()
        });
    }

    for signature in [
        AuthorizationSignature::Secp256k1,
        AuthorizationSignature::P256,
        AuthorizationSignature::WebAuthn,
    ] {
        for count in COUNTS {
            let authorizations = tempo_authorizations(signature, count);
            let transaction = aa_transaction(authorizations.clone());
            bench_conversion(
                c,
                &format!("aa/{}", signature.name()),
                count,
                &transaction,
                || {
                    authorizations
                        .iter()
                        .filter_map(|authorization| authorization.recover_authority().ok())
                        .count()
                },
            );
        }
    }
}

criterion_group!(benches, authorization_recovery);
criterion_main!(benches);
