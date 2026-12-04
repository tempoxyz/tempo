//! Recovery of 256 signatures: libsecp256k1 one at a time against [`recover_batch`] in batches.
#![allow(missing_docs)]

use criterion::{BenchmarkId, Criterion, Throughput, criterion_group, criterion_main};
use secp256k1::{Message, SecretKey, ecdsa::RecoverableSignature};
use std::hint::black_box;
use tempo_ecrecover_batch::{Input, recover, recover_batch};

fn signatures(count: u64) -> Vec<Input> {
    (1..=count)
        .map(|i| {
            let mut secret = [0u8; 32];
            secret[24..].copy_from_slice(&(i * 0x9E37_79B9_7F4A_7C15).to_be_bytes());
            secret[0] = 1;
            let key = SecretKey::from_secret_bytes(secret).expect("valid key");
            let mut msg = [0u8; 32];
            msg[..8].copy_from_slice(&i.to_be_bytes());
            let (id, rs) =
                RecoverableSignature::sign_ecdsa_recoverable(Message::from_digest(msg), &key)
                    .serialize_compact();
            let mut sig = [0u8; 65];
            sig[..64].copy_from_slice(&rs);
            sig[64] = u8::from(id);
            Input { msg, sig }
        })
        .collect()
}

fn bench_recover(c: &mut Criterion) {
    let inputs = signatures(256);
    let mut group = c.benchmark_group("recover");
    group.throughput(Throughput::Elements(inputs.len() as u64));
    group.bench_function("libsecp256k1", |b| {
        b.iter(|| {
            for input in &inputs {
                black_box(recover(&input.msg, &input.sig));
            }
        })
    });
    for batch in [8, 64, 256] {
        group.bench_with_input(BenchmarkId::new("batch", batch), &batch, |b, &batch| {
            b.iter(|| {
                for chunk in inputs.chunks(batch) {
                    black_box(recover_batch(chunk));
                }
            })
        });
    }
    group.finish();
}

criterion_group!(benches, bench_recover);
criterion_main!(benches);
