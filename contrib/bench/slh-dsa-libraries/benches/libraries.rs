//! Verify (and sign) cost of SLH-DSA across Rust libraries, for the two TIP-1190 parameter sets.
//! Message: a 32-byte digest, pure SLH-DSA with an empty context unless stated.
use criterion::{criterion_group, criterion_main, Criterion};
use std::hint::black_box;

const MSG: [u8; 32] = [0x33; 32];

struct NoRng;
impl rand_core_06::RngCore for NoRng {
    fn next_u32(&mut self) -> u32 { unreachable!() }
    fn next_u64(&mut self) -> u64 { unreachable!() }
    fn fill_bytes(&mut self, _: &mut [u8]) { unreachable!() }
    fn try_fill_bytes(&mut self, _: &mut [u8]) -> Result<(), rand_core_06::Error> { unreachable!() }
}
impl rand_core_06::CryptoRng for NoRng {}

fn label() -> &'static str {
    if cfg!(feature = "platform") { "rust-pq+platform-sha2" } else { "rust-pq" }
}

fn verify(c: &mut Criterion) {
    // ---------------- SHA2-128s
    let mut g = c.benchmark_group("verify_sha2_128s");
    {
        let (mut sk, mut pk) = ([0u8; 64], [0u8; 32]);
        slhdsa::sha2_128s::keygen(&[1; 48], &mut sk, &mut pk);
        let mprime = [&[0u8, 0u8][..], &MSG].concat();
        let sig = slhdsa::sha2_128s::slh_sign_internal(&mprime, &sk, &[0; 16]);
        g.bench_function(label(), |b| b.iter(|| assert!(slhdsa::sha2_128s::slh_verify_internal(black_box(&mprime), black_box(&sig), black_box(&pk)))));
    }
    if !cfg!(feature = "platform") {
        use slh_dsa::{Sha2_128s, SigningKey, VerifyingKey};
        let sk = SigningKey::<Sha2_128s>::slh_keygen_internal(&[1; 16], &[2; 16], &[3; 16]);
        let vk: VerifyingKey<Sha2_128s> = sk.as_ref().clone();
        let sig = sk.try_sign_with_context(&MSG, &[], None).unwrap();
        g.bench_function("rustcrypto-slh-dsa", |b| b.iter(|| vk.try_verify_with_context(black_box(&MSG), &[], black_box(&sig)).unwrap()));

        use fips205::slh_dsa_sha2_128s as p;
        use fips205::traits::{KeyGen, Signer as _, Verifier as _};
        let (pk, sk) = p::KG::keygen_from_seed(&[1; 16], &[2; 16], &[3; 16]);
        let sig = sk.try_sign_with_rng(&mut NoRng, &MSG, &[], false).unwrap();
        g.bench_function("fips205", |b| b.iter(|| assert!(pk.verify(black_box(&MSG), black_box(&sig), &[]))));

        use pqcrypto_sphincsplus::sphincssha2128ssimple as q;
        let (pk, sk) = q::keypair();
        let sig = q::detached_sign(&MSG, &sk);
        g.bench_function("pqclean-sphincs+-r3", |b| b.iter(|| q::verify_detached_signature(black_box(&sig), black_box(&MSG), &pk).unwrap()));
    }
    g.finish();

    // ---------------- SHAKE-256s
    let mut g = c.benchmark_group("verify_shake_256s");
    {
        let (mut sk, mut pk) = ([0u8; 128], [0u8; 64]);
        slhdsa::shake_256s::keygen(&[1; 96], &mut sk, &mut pk);
        let mprime = [&[0u8, 0u8][..], &MSG].concat();
        let sig = slhdsa::shake_256s::slh_sign_internal(&mprime, &sk, &[0; 32]);
        g.bench_function(label(), |b| b.iter(|| assert!(slhdsa::shake_256s::slh_verify_internal(black_box(&mprime), black_box(&sig), black_box(&pk)))));
    }
    if !cfg!(feature = "platform") {
        use slh_dsa::{Shake256s, SigningKey, VerifyingKey};
        let sk = SigningKey::<Shake256s>::slh_keygen_internal(&[1; 32], &[2; 32], &[3; 32]);
        let vk: VerifyingKey<Shake256s> = sk.as_ref().clone();
        let sig = sk.try_sign_with_context(&MSG, &[], None).unwrap();
        g.bench_function("rustcrypto-slh-dsa", |b| b.iter(|| vk.try_verify_with_context(black_box(&MSG), &[], black_box(&sig)).unwrap()));

        use fips205::slh_dsa_shake_256s as p;
        use fips205::traits::{KeyGen, Signer as _, Verifier as _};
        let (pk, sk) = p::KG::keygen_from_seed(&[1; 32], &[2; 32], &[3; 32]);
        let sig = sk.try_sign_with_rng(&mut NoRng, &MSG, &[], false).unwrap();
        g.bench_function("fips205", |b| b.iter(|| assert!(pk.verify(black_box(&MSG), black_box(&sig), &[]))));

        use pqcrypto_sphincsplus::sphincsshake256ssimple as q;
        let (pk, sk) = q::keypair();
        let sig = q::detached_sign(&MSG, &sk);
        g.bench_function("pqclean-sphincs+-r3", |b| b.iter(|| q::verify_detached_signature(black_box(&sig), black_box(&MSG), &pk).unwrap()));
    }
    g.finish();
}

fn sign(c: &mut Criterion) {
    let mut g = c.benchmark_group("sign_sha2_128s");
    g.sample_size(10);
    {
        let (mut sk, mut pk) = ([0u8; 64], [0u8; 32]);
        slhdsa::sha2_128s::keygen(&[1; 48], &mut sk, &mut pk);
        let mprime = [&[0u8, 0u8][..], &MSG].concat();
        g.bench_function(label(), |b| b.iter(|| slhdsa::sha2_128s::slh_sign_internal(black_box(&mprime), &sk, &[0; 16])));
    }
    if !cfg!(feature = "platform") {
        use slh_dsa::{Sha2_128s, SigningKey};
        let sk = SigningKey::<Sha2_128s>::slh_keygen_internal(&[1; 16], &[2; 16], &[3; 16]);
        g.bench_function("rustcrypto-slh-dsa", |b| b.iter(|| sk.try_sign_with_context(black_box(&MSG), &[], None).unwrap()));
        use fips205::slh_dsa_sha2_128s as p;
        use fips205::traits::{KeyGen, Signer as _};
        let (_pk, sk) = p::KG::keygen_from_seed(&[1; 16], &[2; 16], &[3; 16]);
        g.bench_function("fips205", |b| b.iter(|| sk.try_sign_with_rng(&mut NoRng, black_box(&MSG), &[], false).unwrap()));
        use pqcrypto_sphincsplus::sphincssha2128ssimple as q;
        let (_pk, sk) = q::keypair();
        g.bench_function("pqclean-sphincs+-r3", |b| b.iter(|| q::detached_sign(black_box(&MSG), &sk)));
    }
    g.finish();
    let mut g = c.benchmark_group("sign_shake_256s");
    g.sample_size(10);
    {
        let (mut sk, mut pk) = ([0u8; 128], [0u8; 64]);
        slhdsa::shake_256s::keygen(&[1; 96], &mut sk, &mut pk);
        let mprime = [&[0u8, 0u8][..], &MSG].concat();
        g.bench_function(label(), |b| b.iter(|| slhdsa::shake_256s::slh_sign_internal(black_box(&mprime), &sk, &[0; 32])));
    }
    if !cfg!(feature = "platform") {
        use slh_dsa::{Shake256s, SigningKey};
        let sk = SigningKey::<Shake256s>::slh_keygen_internal(&[1; 32], &[2; 32], &[3; 32]);
        g.bench_function("rustcrypto-slh-dsa", |b| b.iter(|| sk.try_sign_with_context(black_box(&MSG), &[], None).unwrap()));
        use fips205::slh_dsa_shake_256s as p;
        use fips205::traits::{KeyGen, Signer as _};
        let (_pk, sk) = p::KG::keygen_from_seed(&[1; 32], &[2; 32], &[3; 32]);
        g.bench_function("fips205", |b| b.iter(|| sk.try_sign_with_rng(&mut NoRng, black_box(&MSG), &[], false).unwrap()));
        use pqcrypto_sphincsplus::sphincsshake256ssimple as q;
        let (_pk, sk) = q::keypair();
        g.bench_function("pqclean-sphincs+-r3", |b| b.iter(|| q::detached_sign(black_box(&MSG), &sk)));
    }
    g.finish();
}

criterion_group!(benches, verify, sign);
criterion_main!(benches);
