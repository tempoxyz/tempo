# tempo-pool-core

The decisions of the 2D nonce pool, verified with [Verus](https://github.com/verus-lang/verus):
which transactions are pending, which is evicted next and which are turned away. AA2dPool in
tempo-transaction-pool holds the transactions and does what this crate decides.

To change the pool's rules, change src/spec.rs and make the proof pass again. To review such a
change, read the diff of src/spec.rs.

## Layout

- src/spec.rs: the specification. The file to review.
- src/properties.rs: what is proved about the specification itself.
- src/pool.rs: PoolCore, with each operation's contract and proof.
- src/lane.rs, moves.rs, subpool.rs, authorities.rs: the indexes it is built from.
- src/lemmas.rs: helper lemmas. Proof only.

## Proved

Each PoolCore operation changes the pool exactly as the function of the same name in spec.rs
says, reports exactly what it promoted, removed or displaced, and terminates without panicking
or overflowing.

About the specification itself:

- Eviction never leaves a queued transaction that was pending before it.
- After discard the oversized transactions and both subpools are within their limits.
- If no authority is over the limit, adding a transaction to a lane leaves none over it.

The crate has no assume, admit or external_body.

## Assumed

- Verus, Z3 and vstd's specifications of the standard maps.
- The lane and account types have lawful Eq, Ord and Hash, and the hasher is deterministic.
- AA2dPool, which is not verified: it has to pass in the right sizes, fees, authorities and
  nonces, and to apply every reported change to the transactions it holds.

## Checks

    ./verify.sh              # needs verus on PATH; expects "124 verified, 0 errors"
    python3 mutants.py       # injects bugs one at a time; Verus must reject each

Verification is not wired into CI. A normal build erases the contracts and proofs.
