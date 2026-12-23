# tempo-pool-core

The 2D nonce pool, verified with [Verus](https://github.com/verus-lang/verus). PoolCore holds the
transactions and decides which are pending, which is evicted next, which are turned away and which
a block builder gets next. AA2dPool in tempo-transaction-pool is the adapter to the rest of the
node: it turns validated transactions into what the core compares, reads nonces from state changes
and keeps metrics.

To change the pool's rules, change src/spec.rs and make the proof pass again. To review such a
change, read the diff of src/spec.rs.

## Layout

- src/spec.rs: the specification. The file to review.
- src/properties.rs: what is proved about the specification itself.
- src/pool.rs: PoolCore, with each operation's contract and proof.
- src/best.rs: Best, the transactions of a block being built, in order.
- src/lane.rs, moves.rs, subpool.rs, index.rs, authorities.rs: the indexes PoolCore is built from.
- src/lemmas.rs: helper lemmas. Proof only.
- src/trusted.rs: tells Verus what NonceId and alloy's B256 and Address are.

## Proved

Each PoolCore operation changes the pool exactly as the function of the same name in spec.rs
says, returns exactly the transactions it promoted, removed or displaced, and terminates without
panicking or overflowing. The same holds for Best: next returns the ready transaction that every
other one ranks below, and returns none only if none is ready.

About the specification itself:

- Eviction never leaves a queued transaction that was pending before it, unless it is for the limit of
  oversized transactions, which evicts no others.
- After add, add_expiring and update the oversized transactions and both subpools are within their
  limits.
- If no authority is over the limit, adding a transaction leaves none over it.
- After a transaction of a lane, a block builder can only take the lane's next nonce.
- A transaction that arrives while a block is built never changes the next nonce of a lane that
  was taken from or skipped.

The crate has no assume, admit or external_body.

## Assumed

- Verus, Z3 and vstd's specifications of the standard library.
- src/trusted.rs.
- NonceId, Address and B256 have lawful Eq and Hash, and the hashers are deterministic.
- AA2dPool, which is not verified. It has to:
  - pass in the right hash, storage slot, size, fees, authorities and nonces of a transaction,
  - pass every NonceId to update at most once, or what update returns can be wrong,
  - give Best only transactions that became pending after it was created, each with its lane's
    nonce. Best::add requires that no other transaction has the same id, which holds for
    transactions of one pool.

## Checks

    ./verify.sh              # needs cargo-verus on PATH; expects "0 errors"
    python3 mutants.py       # injects bugs one at a time; Verus must reject each

CI runs both when this crate changes. A normal build erases the contracts and proofs.
