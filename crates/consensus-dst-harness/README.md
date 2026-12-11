# Tempo Consensus DST Harness

A deterministic simulation of the consensus executor actor, built as a cdylib so that a
coverage-guided fuzzer can drive it in-process. The scenario itself lives in
[`tempo_consensus::dst::executor`](../consensus/src/dst/executor.rs), behind the
`tempo-consensus` feature `dst`; this crate exports it as a C ABI.

The scenario runs the actor in commonware's deterministic runtime against the stateful
execution-layer and marshal fakes of the executor test harness. Without the runtime's `external`
feature the runtime is a pure simulator: one thread, task order drawn from the input, idle
simulated time skipped. Keep it that way: nothing in this crate's dependency tree may enable
`commonware-runtime/external` (the `tempo-consensus` feature `follow` does).

```bash
cargo build -p tempo-consensus-dst-harness --release
cargo test -p tempo-consensus-dst-harness --release
cargo run -p tempo-consensus-dst-harness --release --example throughput -- 30
# Must print nothing:
cargo tree -p tempo-consensus-dst-harness -e features,normal -i commonware-runtime | grep external
```

Run the tests from this crate rather than from `tempo-consensus`: the latter's dev-dependencies
enable `external`, under which every simulated millisecond costs a real one.

## C ABI

```c
int tempo_consensus_dst_execute_v1(const uint8_t *in_ptr, size_t in_len,
                                   uint8_t *out_ptr, size_t out_len, size_t *out_written);
```

Runs the scenario the input describes and writes its report as UTF-8 JSON. Returns `1` once
written; `0` if an argument is null or `out_len` is too small, with `*out_written` set to the size
needed (the scenario runs again on the next call; 64 KiB always suffices in practice); `-1` if
the harness panicked outside the simulation. Panics inside the simulation become violations.
The same input always yields the same report, including `auditor_digest`, a digest of the
runtime's whole event history.

The report holds `violations` (`signature`, `details`), `ops_decoded`, `ops_executed`,
`heights`, coarse `features` for fuzzer feedback (forkchoice updates, new payloads, reorgs and
their depth, orphaned blocks, verdict and build counts, marshal fetches, finalized reports,
whether a fatal fault was injected and whether the actor exited), `auditor_digest` and
`simulated_ms`.

## Input layout

Every byte string is valid. A cursor reads the structured prefix one byte at a time, returning 0
past the end; the bytes after the prefix seed commonware's `FuzzRng`, which orders tasks in the
runtime with mutation locality.

| Byte | Meaning |
| ---- | ------- |
| 0 | `L = b % 25` blocks of finalized prehistory, one chain at views equal to heights |
| 1 | execution-layer head `h = b % (L + 1)` (seeded canonical) |
| 2 | execution-layer finalized `e = b % (h + 1)` |
| 3 | marshal's finalized tip `t = e + b % (L - e + 1)` (never below `e`) |
| 4 | marshal floor `b % (t + 1)`; below `e` is a snapshot restore |
| 5 | heartbeat interval: 50 ms, 300 ms, 1 s, 5 s, 30 s or 1 h |
| 6 | bit 0: validator key set; bit 1: manual persistence at start |
| 7 | operation count `b % 129` |
| … | operations: a tag byte (`b % 64`) and zero to two parameter bytes |

Parameter bytes pick, modulo the count, among the candidates that exist when the operation runs.
A live block is a valid block that descends from the announced finalized tip.

| Tags | Operation |
| ---- | --------- |
| 0-7, 59-62 | sleep 0, 1, 5, 20, 100, 500 ms, 2 or 10 s of simulated time |
| 8-13, 18 | create a block on the highest live block |
| 14-17, 19 | create a block on a live block (forks) |
| 20-23 | finalize a live block up to four heights above the tip whose ancestry has no nullified view; announce it as the tip |
| 24-29 | deliver the next 1-4 finalized blocks, never past the announced tip |
| 30-32 | verify an existing block in its own round |
| 33-37 | propose a new block on a live block (one in four marked invalid) and verify it |
| 38-40 | report a consensus context selecting a live block |
| 41-43 | request a build on a live block |
| 44-45 | complete every pending payload build with a new block on its parent |
| 46 | abort a pending payload build |
| 47 | drop a pending verification or build request |
| 48-50 | serve one open marshal fetch, or all of them |
| 51 | make marshal give up on an open fetch |
| 52-53 | hold or release every engine response |
| 54 | toggle accepting build updates without a payload id |
| 55 | toggle returning payload ids without a job |
| 56 | toggle manual persistence |
| 57-58 | run a persistence run up to a canonical block at or above the durable fork point |
| 63 | sleep, or with parameter `0xfa`, reject every forkchoice update (fatal) and end the operations |

### Staying within the actor's preconditions

- Finalized blocks extend one chain and arrive in height order, no further than the announced
  tip; marshal stores each before announcing it.
- A block or consensus context in view `v` on a parent from view `p` nullifies the views between
  them, as simplex requires. A block in a nullified view is never finalized, so a request the
  actor sees for a round above finality always descends from the finalized tip.
- Invalid blocks are only verification candidates, never parents.
- The execution layer persists only canonical blocks and never unwinds below where its durable
  and canonical chains meet.
- Forkchoice rejections are fatal by design, so the only rejection fault ends the scenario.

After the operations the scenario lifts every fault, delivers the finalized chain up to the
announced tip, reports a new consensus context on the newest selected live block (or the tip),
serves fetches and builds, and lets the actor settle for about a simulated minute.

## Invariants

| Signature | Guarantee | Motivated by |
| --------- | --------- | ------------ |
| `EXEC-FINALIZED-NOT-MONOTONIC` | finalized reports strictly increase in height | `Finalized` docs |
| `EXEC-FINALIZED-WRONG-BLOCK` | each report is the delivered finalized block at its height | `Finalized` docs, `finalized_blocks_are_reported_once_finalized_before_they_are_durable` |
| `EXEC-FINALIZED-FIRST-NOT-STARTUP` | the first report is the floor block the actor started from | `reports_the_finalized_floor_once_after_startup_backfill`, `reports_the_floor_below_execution_finality_after_snapshot_restore` |
| `EXEC-FCU-UNKNOWN-BLOCK` | forkchoice updates only name blocks that exist | stateful fake contract |
| `EXEC-FCU-FINALIZED-NOT-FINAL` | an update only finalizes blocks of the finalized chain | `finalizing_a_conflicting_branch_moves_the_head` |
| `EXEC-FCU-FINALIZED-UNDELIVERED` | an update only finalizes blocks marshal already delivered | `finalized_blocks_are_forwarded_in_order` |
| `EXEC-FCU-FINALIZED-REGRESSED` | finalized heights in updates never decrease (the readiness probe aside) | `finalizing_below_a_previous_head_uses_delivered_finality` |
| `EXEC-FCU-HEAD-NOT-DESCENDANT` | an update's head descends from its finalized block | `a_valid_pending_head_on_another_finalized_branch_is_ineligible` |
| `EXEC-FCU-INVALID-HEAD` | an invalid block never becomes head | `rejected_pending_head_delivery_waits_for_a_newer_context` |
| `EXEC-FCU-UNREQUESTED-BUILD-HEAD` | an update with payload attributes builds on a requested parent | `build_converges_onto_its_verified_parent` |
| `EXEC-VERIFY-ACCEPTED-INVALID`, `EXEC-VERIFY-REJECTED-VALID` | verdicts match the candidate's validity | `verify.rs`, `walk.rs` |
| `EXEC-BUILD-WRONG-PARENT` | a build delivers the payload built on its parent | `build.rs` |
| `EXEC-ACK-BEFORE-FINALIZED`, `EXEC-ACK-NOT-DURABLE` | acknowledgements wait for the finalizing update and persistence | `finalized_blocks_are_acknowledged_once_durable` |
| `EXEC-ACK-DROPPED` | a running actor never drops a finalized block | `syncing_finalized_block_is_fatal` |
| `EXEC-ACTOR-EXITED` | the actor survives every non-fatal scenario | fatal-error docs in `actor.rs` |
| `EXEC-FATAL-NO-SHUTDOWN` | a rejected forkchoice update shuts the actor down | `rejected_heartbeat_is_fatal`, `rejected_notarized_fcu_is_fatal` |
| `EXEC-FATAL-CALLS-AFTER-REJECTION` | no engine call follows a rejected update | `invalid_finalized_block_is_fatal` |
| `EXEC-LIVENESS-NOT-FINALIZED` | after healing, the execution layer is finalized at the tip | `finalization.rs` |
| `EXEC-LIVENESS-NOT-REPORTED` | after healing, the tip is the last finalized report | `Finalized` docs |
| `EXEC-LIVENESS-NOT-ACKNOWLEDGED` | after healing, every delivered block is acknowledged | `finalization.rs` |
| `EXEC-LIVENESS-HEAD-NOT-CONVERGED` | after healing, the head is the selected block (or, if that is the finalized tip, a descendant) | `convergence.rs` |
| `EXEC-LIVENESS-VERIFY-PENDING`, `EXEC-LIVENESS-BUILD-PENDING` | after healing, every request has an answer | `verify.rs`, `build.rs` |
| `EXEC-PANIC`, `EXEC-RUNTIME-TIMEOUT`, `EXEC-RUNTIME-STALLED`, `EXEC-INIT-FAILED` | the simulation itself completes | runtime |
