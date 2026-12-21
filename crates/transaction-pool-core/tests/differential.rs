//! Runs the compiled pool (proof annotations erased) against an independent naive pool on
//! random operation sequences, and checks they hold the same transactions after every step.
use std::collections::{BTreeMap, BTreeSet};
use tempo_transaction_pool_core::*;

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
}

#[derive(Clone)]
struct T {
    nonce_key: u64,
    nonce: u64,
    bal_key: u64,
    fee: u64,
    liq: Vec<u64>,
    need: u64,
}

/// The spec, written directly: no recorder, no footprint.
fn naive_valid(t: &T, s: &BTreeMap<u64, u64>) -> bool {
    let g = |k: &u64| *s.get(k).unwrap_or(&0);
    g(&t.nonce_key) == t.nonce && g(&t.bal_key) >= t.fee && t.liq.iter().any(|k| g(k) >= t.need)
}

fn to_fee(t: &T) -> FeeTx {
    FeeTx {
        nonce_key: t.nonce_key,
        nonce: t.nonce,
        bal_key: t.bal_key,
        fee: t.fee,
        liq_keys: t.liq.clone(),
        need: t.need,
    }
}

fn run(seed: u64, steps: usize, keys: u64) {
    let mut rng = Rng(seed | 1);
    let mut model: BTreeMap<u64, u64> = BTreeMap::new();
    let mut st = MapState::new();
    let mut pool = Pool::new(FeeValidator, &st);
    let mut naive: BTreeMap<u64, T> = BTreeMap::new();
    let mut next_id = 0u64;
    for step in 0..steps {
        match rng.below(10) {
            0..=4 => {
                let n_liq = rng.below(4) as usize;
                let t = T {
                    nonce_key: rng.below(keys),
                    nonce: rng.below(3),
                    bal_key: rng.below(keys),
                    fee: rng.below(4),
                    liq: (0..n_liq).map(|_| rng.below(keys)).collect(),
                    need: rng.below(4),
                };
                // sometimes reuse an id, to exercise the duplicate path
                let id = if rng.below(8) == 0 && next_id > 0 {
                    rng.below(next_id)
                } else {
                    next_id += 1;
                    next_id - 1
                };
                let expect = !naive.contains_key(&id) && naive_valid(&t, &model);
                let got = pool.add(id, to_fee(&t), &st);
                assert_eq!(got, expect, "seed {seed} step {step}: add verdict");
                if expect {
                    naive.insert(id, t);
                }
            }
            5 => {
                if next_id > 0 {
                    let id = rng.below(next_id);
                    let got = pool.remove(id);
                    assert_eq!(
                        got,
                        naive.remove(&id).is_some(),
                        "seed {seed} step {step}: remove"
                    );
                }
            }
            _ => {
                let n = 1 + rng.below(4);
                let mut changed = Vec::new();
                for _ in 0..n {
                    let k = rng.below(keys);
                    let v = rng.below(4);
                    if *model.get(&k).unwrap_or(&0) != v {
                        model.insert(k, v);
                        st.set(k, v);
                        changed.push(k);
                    }
                }
                let evicted: BTreeSet<u64> = pool.on_block(&changed, &st).into_iter().collect();
                let expect: BTreeSet<u64> = naive
                    .iter()
                    .filter(|(_, t)| !naive_valid(t, &model))
                    .map(|(id, _)| *id)
                    .collect();
                assert_eq!(evicted, expect, "seed {seed} step {step}: evicted set");
                naive.retain(|_, t| naive_valid(t, &model));
            }
        }
        assert_eq!(pool.len(), naive.len(), "seed {seed} step {step}: size");
        for id in 0..next_id {
            assert_eq!(
                pool.contains(id),
                naive.contains_key(&id),
                "seed {seed} step {step}: id {id}"
            );
        }
    }
}

#[test]
fn matches_naive_pool_small_keyspace() {
    for seed in 1..=300 {
        run(seed, 400, 6);
    }
}

#[test]
fn matches_naive_pool_wide_keyspace() {
    for seed in 1000..=1100 {
        run(seed, 600, 40);
    }
}
