# tempo-transaction-pool-core

The validity layer of a transaction pool, verified with [Verus](https://github.com/verus-lang/verus)
against a naive pool.

## Layout

- src/spec.rs: the specification. The file to review.
- src/pool.rs: the indexed pool, with each operation's contract and proof.
- src/index.rs, src/recorder.rs, src/state.rs: the index, the read recorder, an in-memory state.
- src/lemmas.rs: helper lemmas. Proof only.
- src/example.rs: a validator proved to meet the footprint rule.

## Spec

The pool is a map from id to transaction.

- naive_add admits a transaction iff its id is new and valid(tx, tip) holds.
- naive_on_block keeps exactly the transactions with valid(tx, new_state).

## Implementation

Validation reads state only through a Recorder, which logs every read. A pooled transaction
keeps that log as its footprint, and an index maps each state key to the transactions that
read it. A state change only visits the transactions indexed under a changed key.

## Proved

For any validity predicate, with Pool::inv as the invariant:

- the index is exact: id is listed under key k iff id is pooled and its footprint reads k
- every stored footprint holds on the tip, and wherever it holds the transaction is valid

On top of that:

- Pool::add and Pool::on_block equal naive_add and naive_on_block.
- Pool::add_recorded and Pool::take_stale equal naive_add_recorded and naive_take_stale: a
  transaction validated elsewhere is admitted iff its recorded reads still hold, and a state
  change removes exactly the transactions whose recorded reads no longer hold.
- FeeValidator (nonce, fee balance, any of N liquidity pools, with early exits) meets the
  Validator contract, including the footprint rule.

The crate has no assume, admit or external_body.

## Assumed

- Verus, Z3 and vstd's specification of the standard hash map.
- Callers pass on_block and take_stale every key whose value changed, and pass add and
  add_recorded the tip state.
- For add_recorded, the recorded reads justify the transaction: any state on which they
  return the same values gives the same verdict.

## Checks

    ./verify.sh              # needs verus on PATH; expects "45 verified, 0 errors"
    cargo test -p tempo-transaction-pool-core
    python3 mutants.py       # injects bugs one at a time; Verus must reject each

Verification is not wired into CI. A normal build erases the contracts and proofs.
