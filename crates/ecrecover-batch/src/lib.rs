//! Batched secp256k1 public key recovery.
//!
//! [`recover_batch`] recovers many signatures at once. On CPUs with AVX-512 IFMA it runs eight
//! signatures at a time in vector registers and shares the two modular inversions of every
//! recovery across the batch; elsewhere, and for anything outside its fast path, it calls
//! libsecp256k1 ([`recover`]). Its results equal libsecp256k1's for every input, including the
//! inputs libsecp256k1 rejects.
//!
//! Public key recovery handles public data only, so the vector path is not constant time.

#[cfg(target_arch = "x86_64")]
mod ifma;
mod scalar;

use secp256k1::{
    Message,
    ecdsa::{RecoverableSignature, RecoveryId},
};

/// One signature to recover.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Input {
    /// The 32-byte message hash.
    pub msg: [u8; 32],
    /// `r || s || recovery id`, as alloy's crypto provider passes it.
    pub sig: [u8; 65],
}

/// Recovers one public key with libsecp256k1: the 64-byte uncompressed key without its prefix
/// byte, or `None` when the recovery id is above 3, `r` or `s` is 0 or at least the group order,
/// `r` is not a point's x, or the result is the point at infinity.
pub fn recover(msg: &[u8; 32], sig: &[u8; 65]) -> Option<[u8; 64]> {
    let id = RecoveryId::try_from(i32::from(sig[64])).ok()?;
    let sig = RecoverableSignature::from_compact(&sig[..64], id).ok()?;
    let key = sig.recover_ecdsa(Message::from_digest(*msg)).ok()?;
    let mut out = [0u8; 64];
    out.copy_from_slice(&key.serialize_uncompressed()[1..]);
    Some(out)
}

/// Whether [`recover_batch`] runs the vector path on this CPU.
pub fn is_accelerated() -> bool {
    #[cfg(target_arch = "x86_64")]
    {
        std::is_x86_feature_detected!("avx512f") && std::is_x86_feature_detected!("avx512ifma")
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        false
    }
}

/// Recovers every input, in order, with the same result as [`recover`] for each.
pub fn recover_batch(inputs: &[Input]) -> Vec<Option<[u8; 64]>> {
    let mut out = vec![None; inputs.len()];
    #[cfg(target_arch = "x86_64")]
    if is_accelerated() {
        for (inputs, out) in inputs.chunks(256).zip(out.chunks_mut(256)) {
            // SAFETY: the CPU has the target features ifma::recover_batch needs.
            unsafe { ifma::recover_batch(inputs, out) };
        }
        return out;
    }
    for (input, out) in inputs.iter().zip(&mut out) {
        *out = recover(&input.msg, &input.sig);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy_primitives::{U256, hex};
    use rand_09::{Rng, SeedableRng, rngs::StdRng};
    use secp256k1::{PublicKey, SecretKey};

    const N: [u8; 32] = hex!("fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141");
    const P: [u8; 32] = hex!("fffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2f");

    fn be_add(a: &[u8; 32], k: i64) -> [u8; 32] {
        let mut v = U256::from_be_bytes(*a);
        v = if k >= 0 {
            v.wrapping_add(U256::from(k))
        } else {
            v.wrapping_sub(U256::from(-k))
        };
        v.to_be_bytes()
    }

    fn edge_values() -> Vec<[u8; 32]> {
        let n = U256::from_be_bytes(N);
        let p = U256::from_be_bytes(P);
        let mut v = vec![
            [0; 32],
            be_add(&[0; 32], 1),
            be_add(&[0; 32], 2),
            [0xff; 32],
        ];
        for d in [-2, -1, 0, 1, 2] {
            v.push(be_add(&N, d));
            v.push(be_add(&P, d));
            v.push(be_add(&(n >> 1usize).to_be_bytes(), d));
            v.push(be_add(&(p - n).to_be_bytes(), d));
        }
        v
    }

    /// A signature whose recovery reaches the point at infinity: R = (z / s) G.
    fn infinity_case(rng: &mut StdRng) -> Option<Input> {
        let n = U256::from_be_bytes(N);
        let msg: [u8; 32] = rng.random();
        let z = U256::from_be_bytes(msg).reduce_mod(n);
        let s = U256::from_be_bytes(rng.random::<[u8; 32]>()).reduce_mod(n);
        let k = z.mul_mod(s.inv_mod(n)?, n);
        let key = SecretKey::from_secret_bytes(k.to_be_bytes()).ok()?;
        let point = PublicKey::from_secret_key(&key).serialize_uncompressed();
        if U256::from_be_slice(&point[1..33]) >= n {
            return None;
        }
        let mut sig = [0u8; 65];
        sig[..32].copy_from_slice(&point[1..33]);
        sig[32..64].copy_from_slice(&s.to_be_bytes::<32>());
        sig[64] = point[64] & 1;
        Some(Input { msg, sig })
    }

    fn random_input(rng: &mut StdRng, edges: &[[u8; 32]]) -> Input {
        let pick = |rng: &mut StdRng| -> [u8; 32] {
            if rng.random_bool(0.5) {
                edges[rng.random_range(0..edges.len())]
            } else {
                rng.random()
            }
        };
        match rng.random_range(0..10) {
            0..=4 => {
                let mut sig = [0u8; 65];
                rng.fill(&mut sig[..64]);
                sig[64] = if rng.random_bool(0.9) {
                    rng.random_range(0..2)
                } else {
                    rng.random_range(0..6)
                };
                Input {
                    msg: rng.random(),
                    sig,
                }
            }
            5 | 6 => {
                let key = SecretKey::from_secret_bytes(rng.random()).expect("random key");
                let msg: [u8; 32] = rng.random();
                let (id, rs) = secp256k1::ecdsa::RecoverableSignature::sign_ecdsa_recoverable(
                    Message::from_digest(msg),
                    &key,
                )
                .serialize_compact();
                let mut sig = [0u8; 65];
                sig[..64].copy_from_slice(&rs);
                sig[64] = u8::from(id);
                if rng.random_bool(0.3) {
                    // The high-s twin, which libsecp256k1 recovers too.
                    let s = U256::from_be_slice(&rs[32..]);
                    sig[32..64].copy_from_slice(&(U256::from_be_bytes(N) - s).to_be_bytes::<32>());
                    sig[64] ^= 1;
                }
                Input { msg, sig }
            }
            7 => {
                let mut sig = [0u8; 65];
                sig[..32].copy_from_slice(&pick(rng));
                sig[32..64].copy_from_slice(&pick(rng));
                sig[64] = rng.random_range(0..5);
                Input {
                    msg: pick(rng),
                    sig,
                }
            }
            8 => infinity_case(rng).unwrap_or(Input {
                msg: [0; 32],
                sig: [1; 65],
            }),
            _ => {
                // u1 = 0 (message 0 or n), so only u2 R remains.
                let mut sig = [0u8; 65];
                rng.fill(&mut sig[..64]);
                sig[64] = rng.random_range(0..2);
                Input {
                    msg: if rng.random() { [0; 32] } else { N },
                    sig,
                }
            }
        }
    }

    /// Random and adversarial batches from `seed`: (inputs, recovered, vector lanes).
    fn differential(rounds: usize, seed: u64) -> (usize, usize, usize) {
        let mut rng = StdRng::seed_from_u64(seed);
        let edges = edge_values();
        let (mut total, mut recovered) = (0, 0);
        #[cfg(target_arch = "x86_64")]
        ifma::COUNTS.with(|c| c.set((0, 0)));
        for round in 0..rounds {
            let len = match round % 6 {
                0 => rng.random_range(0..10),
                1 => 8,
                _ => rng.random_range(1..=300),
            };
            let mut inputs: Vec<Input> = (0..len).map(|_| random_input(&mut rng, &edges)).collect();
            if len > 2 && rng.random_bool(0.2) {
                // Repeated signatures in one batch.
                let i = rng.random_range(0..len);
                inputs[rng.random_range(0..len)] = inputs[i];
            }
            let got = recover_batch(&inputs);
            for (input, got) in inputs.iter().zip(&got) {
                assert_eq!(*got, recover(&input.msg, &input.sig), "input {input:?}");
                recovered += usize::from(got.is_some());
            }
            total += len;
        }
        #[cfg(target_arch = "x86_64")]
        let vector = ifma::COUNTS.with(|c| c.get().0);
        #[cfg(not(target_arch = "x86_64"))]
        let vector = 0;
        (total, recovered, vector)
    }

    /// `ECRECOVER_DIFF_ROUNDS` (default 300) rounds of up to 300 signatures, split across threads.
    #[test]
    fn batch_matches_libsecp256k1() {
        let rounds: usize =
            std::env::var("ECRECOVER_DIFF_ROUNDS").map_or(300, |r| r.parse().expect("rounds"));
        let threads = std::thread::available_parallelism()
            .map_or(1, usize::from)
            .min(rounds.max(1));
        let results: Vec<_> = std::thread::scope(|s| {
            let handles: Vec<_> = (0..threads)
                .map(|t| {
                    s.spawn(move || {
                        differential(
                            rounds / threads + usize::from(t < rounds % threads),
                            42 + t as u64,
                        )
                    })
                })
                .collect();
            handles
                .into_iter()
                .map(|h| h.join().expect("differential thread"))
                .collect()
        });
        let (total, recovered, vector) = results
            .iter()
            .fold((0, 0, 0), |a, r| (a.0 + r.0, a.1 + r.1, a.2 + r.2));
        eprintln!(
            "differential: {total} inputs, {recovered} recovered, {vector} by the vector code"
        );
        assert!(recovered > total / 4, "{recovered} of {total}");
        if is_accelerated() {
            assert!(
                vector > recovered * 8 / 10,
                "{vector} vector of {recovered} recovered"
            );
        }
    }

    #[test]
    fn signatures_take_the_vector_path() {
        if !is_accelerated() {
            return;
        }
        let mut rng = StdRng::seed_from_u64(6);
        let inputs: Vec<Input> = (0..1000)
            .map(|_| {
                let key = SecretKey::from_secret_bytes(rng.random()).expect("random key");
                let msg: [u8; 32] = rng.random();
                let (id, rs) = secp256k1::ecdsa::RecoverableSignature::sign_ecdsa_recoverable(
                    Message::from_digest(msg),
                    &key,
                )
                .serialize_compact();
                let mut sig = [0u8; 65];
                sig[..64].copy_from_slice(&rs);
                sig[64] = u8::from(id);
                Input { msg, sig }
            })
            .collect();
        ifma::COUNTS.with(|c| c.set((0, 0)));
        let got = recover_batch(&inputs);
        assert_eq!(ifma::COUNTS.with(|c| c.get()), (1000, 0));
        for (input, got) in inputs.iter().zip(got) {
            assert_eq!(got, recover(&input.msg, &input.sig));
        }
    }

    #[test]
    fn infinity_is_rejected() {
        let mut rng = StdRng::seed_from_u64(5);
        let inputs: Vec<Input> = (0..40).filter_map(|_| infinity_case(&mut rng)).collect();
        assert!(inputs.len() > 30);
        #[cfg(target_arch = "x86_64")]
        ifma::COUNTS.with(|c| c.set((0, 0)));
        assert!(recover_batch(&inputs).iter().all(Option::is_none));
        // The vector code meets Z = 0 and hands every one of them to libsecp256k1.
        #[cfg(target_arch = "x86_64")]
        if is_accelerated() {
            assert_eq!(ifma::COUNTS.with(|c| c.get()), (0, inputs.len()));
        }
    }
}
