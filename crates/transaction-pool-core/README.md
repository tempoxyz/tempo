# tempo-transaction-pool-core

An index from state key to the pooled transactions whose validation read it, verified with
[Verus](https://github.com/verus-lang/verus) against a naive tracker.

## Layout

- src/spec.rs: the specification. The file to review.
- src/footprints.rs: the index, with each operation's contract and proof.
- src/by_key.rs: the per-key lists the index is built from.
- src/lemmas.rs: helper lemmas. Proof only.

## Spec

What is tracked is a map from transaction to the list of keys it read.

- naive_add starts tracking a transaction, unless its id is already tracked.
- naive_remove stops tracking one.
- naive_take_stale stops tracking every transaction that read one of the changed keys.

## Proved

FootprintIndex::add, remove and take_stale leave the tracked set equal to naive_add,
naive_remove and naive_take_stale. take_stale returns exactly the transactions it removed,
and visits only the transactions listed under a changed key.

The invariant behind it: a transaction is listed under a key iff it is tracked and read that
key, and no list is empty.

The crate has no assume, admit or external_body, and its contracts ask nothing of callers
beyond the invariant, which new establishes and every operation keeps.

## Assumed

Verus, Z3 and vstd's specification of the standard hash map.

## Checks

    ./verify.sh              # needs verus on PATH; expects "27 verified, 0 errors"
    cargo test -p tempo-transaction-pool-core
    python3 mutants.py       # injects bugs one at a time; Verus must reject each

Verification is not wired into CI. A normal build erases the contracts and proofs.
