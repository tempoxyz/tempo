//! Runs the compiled index (proof annotations erased) against a naive tracker on random
//! operation sequences, and checks they agree after every step.
use std::collections::{BTreeMap, BTreeSet};
use tempo_transaction_pool_core::FootprintIndex;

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

    fn keys(&mut self, max_len: u64, keys: u64) -> Vec<u64> {
        (0..self.below(max_len + 1))
            .map(|_| self.below(keys))
            .collect()
    }
}

fn run(seed: u64, steps: usize, keys: u64) {
    let mut rng = Rng(seed | 1);
    let mut index = FootprintIndex::new();
    // The spec, written directly: every transaction and the keys it read. No index.
    let mut naive: BTreeMap<u64, Vec<u64>> = BTreeMap::new();
    let mut next_id = 0u64;
    for step in 0..steps {
        match rng.below(10) {
            0..=4 => {
                let reads = rng.keys(5, keys);
                // sometimes reuse an id, to exercise the duplicate path
                let id = if rng.below(8) == 0 && next_id > 0 {
                    rng.below(next_id)
                } else {
                    next_id += 1;
                    next_id - 1
                };
                let expect = !naive.contains_key(&id);
                assert_eq!(
                    index.add(id, reads.clone()),
                    expect,
                    "seed {seed} step {step}: add"
                );
                if expect {
                    naive.insert(id, reads);
                }
            }
            5 => {
                if next_id > 0 {
                    let id = rng.below(next_id);
                    let expect = naive.remove(&id).is_some();
                    assert_eq!(index.remove(id), expect, "seed {seed} step {step}: remove");
                }
            }
            _ => {
                let changed = rng.keys(4, keys);
                let stale: BTreeSet<u64> = index.take_stale(&changed).into_iter().collect();
                let expect: BTreeSet<u64> = naive
                    .iter()
                    .filter(|(_, reads)| reads.iter().any(|key| changed.contains(key)))
                    .map(|(id, _)| *id)
                    .collect();
                assert_eq!(stale, expect, "seed {seed} step {step}: stale set");
                naive.retain(|id, _| !expect.contains(id));
            }
        }
        assert_eq!(index.len(), naive.len(), "seed {seed} step {step}: size");
        for id in 0..next_id {
            assert_eq!(
                index.contains(id),
                naive.contains_key(&id),
                "seed {seed} step {step}: id {id}"
            );
        }
        for key in 0..keys {
            assert_eq!(
                index.has_readers(key),
                naive.values().any(|reads| reads.contains(&key)),
                "seed {seed} step {step}: key {key}"
            );
        }
    }
}

#[test]
fn matches_naive_tracker_small_keyspace() {
    for seed in 1..=300 {
        run(seed, 400, 6);
    }
}

#[test]
fn matches_naive_tracker_wide_keyspace() {
    for seed in 1000..=1100 {
        run(seed, 600, 40);
    }
}
