# tempo-pool-core

The 2D nonce pool, verified with [Verus](https://github.com/verus-lang/verus). PoolCore holds the
transactions and decides which are pending, which is evicted next, which are turned away and which
a block builder gets next. AA2dPool in tempo-transaction-pool is the adapter to the rest of the
node: it tells the core what it needs of a validated transaction, reads nonces from state changes and
keeps metrics.

To change the pool's rules, change `src/spec/` and make the proof pass again. To review such a
change, read the diff of `src/spec/` and `src/trusted.rs`.

## Layout

`src/spec/` is the specification. It has no implementation, not one function body:

- `rules.rs`: what the pool is and what each operation does to it. Start here.
- `examples.rs`: the rules applied to small pools.
- `properties.rs`: what is proved about the rules.
- `results.rs`: what the operations take and return.
- `interface.rs`: the operations, each with its contract.

`src/trusted.rs` is what the proof takes for granted. These two are all there is to review.

The rest is implementation and proof: `pool_core.rs` has the types to use, `pool.rs` and `best.rs` do the operations, `lane.rs`,
`moves.rs`, `subpool.rs`, `authorities.rs` and `index.rs` are the indexes, `lemmas.rs` is proof only.

## Proved

Each operation in `interface.rs` has the same contract. The pool stays `wf()`, and the pool after it
together with what it returns equals what the rule of the same name gives for the same arguments:

    (final(self)@, removed.deep_view()) == old(self)@.remove(hashes@)

The rules are functions, so this leaves nothing open, including the order of returned transactions.
Only `Best::add` requires more than `wf()`. Each operation also terminates without
panicking or overflowing.

About the rules themselves:

- Every limit (pending, queued, per authority) holds after every operation.
- A lane has at most `max_txs_per_authority` transactions if each names the lane's account.
- No lane has a transaction below its next nonce.
- Evicting never makes a pending transaction queued.
- A replacement that pays the price bump, isn't larger and counts against no other account is
  accepted and evicts nothing.
- A transaction is rejected over a limit only if it is the one that would be evicted.
- After a transaction of a lane, a block builder can only take the lane's next nonce.
- A transaction that arrives while a block is built never changes the next nonce of a lane that
  was taken from or skipped.

`verify.sh` passes `--no-cheating`, so Verus rejects an assumption anywhere but in `trusted.rs`.

## Assumed

- Verus, Z3 and vstd's specifications of the standard library.
- `src/trusted.rs`: `NonceId`, `Address` and `B256` have lawful `Eq` and `Hash`, and alloy's hashers are
  deterministic. `BTreeMap::pop_first` takes out the entry with the lowest key; vstd has no
  specification of it.
- `AA2dPool`, which is not verified. It has to:
  - fill in each `Tx` with the right hash, storage slot, size, fees, authorities and nonce, which
    `pool_tx` does,
  - give a priority fee that is at most the maximum fee,
  - name the lane's account among the authorities of each of its transactions,
  - add a transaction only with a `state_nonce` at least as recent as the last `update`,
  - pass `update` everything a block or reorg changed,
  - give `Best` only transactions that became pending after it was created, each with its lane's
    nonce. `Best::add` requires that no other transaction has the same id, which holds for
    transactions of one pool.

## Checks

    ./verify.sh              # needs cargo-verus on PATH; expects "0 errors"
    python3 check_contracts.py  # every contract has the form above, the pool has no other
                                # functions, and no property or example is gone
    python3 mutants.py       # injects bugs one at a time; Verus must reject each

CI runs all three when this crate changes, and the first two when a dependency does. A normal build
erases the contracts and proofs.
