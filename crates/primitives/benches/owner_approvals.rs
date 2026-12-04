//! Owner approval verification cost: secp256k1 and P256 against SLH-DSA-SHA2-128s (`0x06`) and
//! SLH-DSA-SHAKE-256s (`0x07`), alone and in a 2-of-2 configurable account quorum with ECDSA.
#![allow(missing_docs)]

use alloy_primitives::{Address, B256};
use alloy_signer::SignerSync;
use alloy_signer_local::PrivateKeySigner;
use criterion::{BatchSize, Criterion, criterion_group, criterion_main};
use p256::ecdsa::{SigningKey, signature::hazmat::PrehashSigner};
use std::hint::black_box;
use tempo_primitives::{
    crypto::{
        SlhDsaPayload, slh_dsa_128s_message, slh_dsa_256s_message, verify_slh_dsa_128s,
        verify_slh_dsa_256s,
    },
    transaction::{
        AccountConfig, ConfigurableAccountConfig, ConfigurableAccountConfigV1,
        ConfigurableAccountOwner, ConfigurableAccountOwnerV1, ConfigurableAccountSignature,
        PrimitiveSignature, SlhDsa128sSignature, SlhDsa256sSignature, configurable_account_digest,
        derive_slh_dsa_128s_address, derive_slh_dsa_256s_owner_id,
        tt_signature::{P256SignatureWithPreHash, normalize_p256_s},
    },
};

const INNER_DIGEST: B256 = B256::repeat_byte(0x11);

/// Stand-in transaction signing bytes; verification does not recompute `INNER_DIGEST` from them.
const SIGNING_BYTES: &[u8] = &[0x76; 160];

/// Signs an owner approval: classical keys sign the digest, SLH-DSA keys the role payload.
type Signer<'a> = &'a dyn Fn(B256, &SlhDsaPayload) -> PrimitiveSignature;

struct Keys {
    ecdsa: PrivateKeySigner,
    ecdsa2: PrivateKeySigner,
    p256: SigningKey,
    slh128: ([u8; 64], [u8; 32]),
    slh256: ([u8; 128], [u8; 64]),
}

impl Keys {
    fn new() -> Self {
        let mut slh128 = ([0u8; 64], [0u8; 32]);
        slhdsa::sha2_128s::keygen(&[1; 48], &mut slh128.0, &mut slh128.1);
        let mut slh256 = ([0u8; 128], [0u8; 64]);
        slhdsa::shake_256s::keygen(&[2; 96], &mut slh256.0, &mut slh256.1);
        Self {
            ecdsa: PrivateKeySigner::from_bytes(&B256::repeat_byte(3)).unwrap(),
            ecdsa2: PrivateKeySigner::from_bytes(&B256::repeat_byte(4)).unwrap(),
            p256: SigningKey::from_bytes(&[5; 32].into()).unwrap(),
            slh128,
            slh256,
        }
    }

    fn ecdsa(key: &PrivateKeySigner, digest: B256) -> PrimitiveSignature {
        PrimitiveSignature::Secp256k1(key.sign_hash_sync(&digest).unwrap())
    }

    fn p256(&self, digest: B256) -> PrimitiveSignature {
        let signature: p256::ecdsa::Signature = self.p256.sign_prehash(digest.as_slice()).unwrap();
        let point = self.p256.verifying_key().to_encoded_point(false);
        PrimitiveSignature::P256(P256SignatureWithPreHash {
            r: B256::from_slice(&signature.r().to_bytes()),
            s: normalize_p256_s(&signature.s().to_bytes()).unwrap(),
            pub_key_x: B256::from_slice(point.x().unwrap()),
            pub_key_y: B256::from_slice(point.y().unwrap()),
            pre_hash: false,
        })
    }

    fn slh128(&self, payload: &SlhDsaPayload) -> PrimitiveSignature {
        let signature = slhdsa::sha2_128s::slh_sign_internal(
            &slh_dsa_128s_message(payload.context, &payload.message),
            &self.slh128.0,
            &[0; 16],
        );
        PrimitiveSignature::SlhDsa128s(SlhDsa128sSignature {
            public_key: self.slh128.1.into(),
            signature: signature.into(),
        })
    }

    fn slh256(&self, payload: &SlhDsaPayload) -> PrimitiveSignature {
        let signature = slhdsa::shake_256s::slh_sign_internal(
            &slh_dsa_256s_message(payload.context, &payload.message),
            &self.slh256.0,
            &[0; 32],
        );
        PrimitiveSignature::SlhDsa256s(SlhDsa256sSignature {
            public_key: self.slh256.1.into(),
            signature: signature.into(),
        })
    }
}

/// A 2-of-2 signature over `INNER_DIGEST` by `owners`, each an owner ID and its signer.
fn two_of_two(
    config: AccountConfig,
    mut owners: Vec<(B256, Signer<'_>)>,
) -> ConfigurableAccountSignature {
    let account = config.derive_account().unwrap();
    let digest = configurable_account_digest(INNER_DIGEST, account, 0);
    let payload = SlhDsaPayload::configurable_tx(SIGNING_BYTES, account, 0);
    owners.sort_by_key(|(owner, _)| *owner);
    ConfigurableAccountSignature::try_new(
        account,
        config,
        owners
            .into_iter()
            .map(|(_, sign)| sign(digest, &payload))
            .collect(),
    )
    .unwrap()
}

fn config_v0(owners: [Address; 2]) -> AccountConfig {
    let mut owners = owners.map(|owner| ConfigurableAccountOwner { owner, weight: 1 });
    owners.sort_by_key(|owner| owner.owner);
    ConfigurableAccountConfig {
        salt: B256::repeat_byte(0x22),
        version: 0,
        threshold: 2,
        owners: owners.to_vec(),
    }
    .into()
}

fn config_v1(owners: [B256; 2]) -> AccountConfig {
    let mut owners = owners.map(|owner_id| ConfigurableAccountOwnerV1 {
        owner_id,
        weight: 1,
    });
    owners.sort_by_key(|owner| owner.owner_id);
    ConfigurableAccountConfigV1 {
        salt: B256::repeat_byte(0x22),
        version: 0,
        threshold: 2,
        owners: owners.to_vec(),
    }
    .into()
}

fn owner_approvals(c: &mut Criterion) {
    let keys = Keys::new();
    let digest = B256::repeat_byte(0x33);

    let mut group = c.benchmark_group("primitive_verify");
    for (name, signature) in [
        ("secp256k1", Keys::ecdsa(&keys.ecdsa, digest)),
        ("p256", keys.p256(digest)),
    ] {
        group.bench_function(name, |b| {
            b.iter(|| {
                black_box(&signature)
                    .recover_signer(black_box(&digest))
                    .unwrap()
            })
        });
    }
    let payload = SlhDsaPayload::configurable_tx(SIGNING_BYTES, Address::ZERO, 0);
    let PrimitiveSignature::SlhDsa128s(slh128) = keys.slh128(&payload) else {
        unreachable!()
    };
    group.bench_function("slh_dsa_sha2_128s", |b| {
        b.iter(|| {
            assert!(verify_slh_dsa_128s(
                black_box(&slh128.public_key),
                black_box(&slh128.signature),
                black_box(&payload),
            ))
        })
    });
    let PrimitiveSignature::SlhDsa256s(slh256) = keys.slh256(&payload) else {
        unreachable!()
    };
    group.bench_function("slh_dsa_shake_256s", |b| {
        b.iter(|| {
            assert!(verify_slh_dsa_256s(
                black_box(&slh256.public_key),
                black_box(&slh256.signature),
                black_box(&payload),
            ))
        })
    });
    group.finish();

    let ecdsa = |digest, _: &SlhDsaPayload| Keys::ecdsa(&keys.ecdsa, digest);
    let ecdsa2 = |digest, _: &SlhDsaPayload| Keys::ecdsa(&keys.ecdsa2, digest);
    let slh128 = |_, payload: &SlhDsaPayload| keys.slh128(payload);
    let slh256 = |_, payload: &SlhDsaPayload| keys.slh256(payload);
    let ecdsa_id = keys.ecdsa.address().into_word();
    let ecdsa2_id = keys.ecdsa2.address().into_word();
    let slh128_id = derive_slh_dsa_128s_address(&keys.slh128.1.into()).into_word();
    let slh256_id = derive_slh_dsa_256s_owner_id(&keys.slh256.1.into()).unwrap();
    let mut group = c.benchmark_group("two_of_two_quorum_verify");
    for (name, signature) in [
        (
            "ecdsa_ecdsa_v0",
            two_of_two(
                config_v0([keys.ecdsa.address(), keys.ecdsa2.address()]),
                vec![(ecdsa_id, &ecdsa), (ecdsa2_id, &ecdsa2)],
            ),
        ),
        (
            "ecdsa_slh_dsa_128s_v0",
            two_of_two(
                config_v0([keys.ecdsa.address(), Address::from_word(slh128_id)]),
                vec![(ecdsa_id, &ecdsa), (slh128_id, &slh128)],
            ),
        ),
        (
            "ecdsa_slh_dsa_256s_v1",
            two_of_two(
                config_v1([ecdsa_id, slh256_id]),
                vec![(ecdsa_id, &ecdsa), (slh256_id, &slh256)],
            ),
        ),
    ] {
        // Decoding a fresh copy each round defeats the verified-digest cache.
        let encoded = alloy_rlp::encode(&signature);
        group.bench_function(name, |b| {
            b.iter_batched(
                || alloy_rlp::decode_exact::<ConfigurableAccountSignature>(&encoded).unwrap(),
                |signature| {
                    signature
                        .verify_tx_approvals(INNER_DIGEST, SIGNING_BYTES)
                        .unwrap()
                },
                BatchSize::SmallInput,
            )
        });
    }
    group.finish();

    let mut group = c.benchmark_group("sign");
    group.sample_size(10);
    group.bench_function("secp256k1", |b| {
        b.iter(|| Keys::ecdsa(&keys.ecdsa, black_box(digest)))
    });
    group.bench_function("slh_dsa_sha2_128s", |b| {
        b.iter(|| keys.slh128(black_box(&payload)))
    });
    group.bench_function("slh_dsa_shake_256s", |b| {
        b.iter(|| keys.slh256(black_box(&payload)))
    });
    group.finish();
}

criterion_group!(benches, owner_approvals);
criterion_main!(benches);
