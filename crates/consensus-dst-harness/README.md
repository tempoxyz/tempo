# Consensus executor simulation

The [scenario](../consensus/src/dst/executor.rs) drives the real executor actor with a
stateful engine and marshal in Commonware's deterministic runtime. Use the Rust entry point
`tempo_consensus::dst::executor::run(&input)` from a fuzzer, or replay one or more raw inputs:

```sh
cargo run --release -p tempo-consensus-dst-harness --features dst -- ./input.bin
cargo test --release -p tempo-consensus-dst-harness --features dst
cargo run --release -p tempo-consensus-dst-harness --features dst --example throughput -- 30
```

Build this package **alone**. The node and the consensus crate's dev dependencies enable
`commonware-runtime/external`, which makes the runtime sleep in real time instead of skipping
idle time. The binary and tests are opt-in to avoid pacing them in workspace CI.

Each report includes the first violation of each guarantee, simulated duration, final heights,
event counts, and the runtime's audit digest. Replay returns a nonzero exit code if any input
breaks a guarantee.

## Input layout

Every byte string is valid. A cursor reads the structured prefix one byte at a time, returning 0
past the end; the bytes after the prefix seed commonware's `FuzzRng`, which orders tasks in the
runtime with mutation locality.

| Byte | Meaning |
| ---- | ------- |
| 0 | `L = b % 25` blocks of finalized prehistory, one chain at even views, leaving the odd views nullified |
| 1 | execution-layer head `h = b % (L + 1)` (seeded canonical) |
| 2 | execution-layer finalized `e = b % (h + 1)` |
| 3 | marshal's finalized tip `t = e + b % (L - e + 1)` (never below `e`) |
| 4 | marshal floor `b % (t + 1)`; below `e` is a snapshot restore |
| 5 | heartbeat interval: 50 ms, 300 ms, 1 s, 5 s, 30 s or 1 h |
| 6 | bit 0: validator key set; bit 1: manual persistence; bit 2: side-branch head; bit 3: pruned marshal; bits 4–5: readiness delay |
| 7 | operation count `b % 129` |
| … | operations: a tag byte (`b % 64`) and zero to two parameter bytes |

Parameter bytes pick, modulo the count, among the candidates that exist when the operation runs.
A live block is a valid block that descends from the announced finalized tip.

| Tags | Operation |
| ---- | --------- |
| 0-7 | sleep 0, 1, 5, 20, 100, 500 ms, 2 or 10 s of simulated time |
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
| 59-60 | fail the next new-payload or forkchoice call with a transport error |
| 61 | toggle execution-layer block lookup failures |
| 62 | select the newest context's live parent again |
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
- Forkchoice rejections and transport errors are fatal. Failed block lookups fall back to marshal except during startup backfill.

After the operations the scenario lifts every fault, delivers the finalized chain up to the
announced tip, reports a new consensus context on the newest selected live block (or the tip),
serves fetches and builds, and lets the actor settle for about a simulated minute.

## Invariants

The verification observer records response readiness when the sender wakes it, before the
requester runs again. A failed fetch or ACCEPTED response excuses only the verification whose
response channels close in that handler, never a concurrent convergence walk.

| Signature | Guarantee | Motivated by |
| --------- | --------- | ------------ |
| `EXEC-FINALIZED-NOT-MONOTONIC` | finalized reports strictly increase in height | `Finalized` docs |
| `EXEC-FINALIZED-WRONG-BLOCK` | each report is the delivered finalized block at its height | `Finalized` docs, `finalized_blocks_are_reported_once_finalized_before_they_are_durable` |
| `EXEC-FINALIZED-FIRST-NOT-STARTUP` | the first report is the floor block the actor started from | `reports_the_finalized_floor_once_after_startup_backfill`, `reports_the_floor_below_execution_finality_after_snapshot_restore` |
| `EXEC-FCU-HISTORICAL-HEAD` | no update selects an injected sibling of an announced finalized block, even before delivery | historical head control |
| `EXEC-FCU-UNKNOWN-BLOCK` | forkchoice updates only name blocks that exist | stateful fake contract |
| `EXEC-FCU-FINALIZED-NOT-FINAL` | an update only finalizes blocks of the finalized chain | `finalizing_a_conflicting_branch_moves_the_head` |
| `EXEC-FCU-FINALIZED-UNDELIVERED` | an update only finalizes blocks marshal already delivered | `finalized_blocks_are_forwarded_in_order` |
| `EXEC-FCU-FINALIZED-REGRESSED` | finalized heights in updates never decrease (the readiness probe aside) | `finalizing_below_a_previous_head_uses_delivered_finality` |
| `EXEC-FCU-HEAD-NOT-DESCENDANT` | an update's head descends from its finalized block | `a_valid_pending_head_on_another_finalized_branch_is_ineligible` |
| `EXEC-FCU-INVALID-HEAD` | an invalid block never becomes head | `rejected_pending_head_delivery_waits_for_a_newer_context` |
| `EXEC-FCU-UNREQUESTED-BUILD-HEAD` | an update with payload attributes builds on a requested parent | `build_converges_onto_its_verified_parent` |
| `EXEC-VERIFY-ACCEPTED-INVALID`, `EXEC-VERIFY-REJECTED-VALID` | verdicts match the candidate's validity | `verify.rs`, `walk.rs` |
| `EXEC-VERIFY-DROPPED` | a running actor must answer a live verification unless its requester canceled, an ancestor fetch failed, or the engine returned ACCEPTED on the walk | `verify.rs`, `walk.rs` |
| `EXEC-BUILD-WRONG-PARENT` | a build delivers the payload built on its parent | `build.rs` |
| `EXEC-ACK-BEFORE-FINALIZED`, `EXEC-ACK-NOT-DURABLE` | acknowledgements wait for the finalizing update and persistence | `finalized_blocks_are_acknowledged_once_durable` |
| `EXEC-ACK-DROPPED` | a running actor never drops a finalized block | `syncing_finalized_block_is_fatal` |
| `EXEC-ACTOR-EXITED` | the actor survives every non-fatal scenario | fatal-error docs in `actor.rs` |
| `EXEC-FATAL-NO-FORKCHOICE` | when rejection is armed, an idle actor still sends an update within two heartbeats and a grace period | forkchoice heartbeat |
| `EXEC-FATAL-NO-SHUTDOWN` | a rejected forkchoice update shuts the actor down | `rejected_heartbeat_is_fatal`, `rejected_notarized_fcu_is_fatal` |
| `EXEC-FATAL-CALLS-AFTER-REJECTION` | no engine call follows a rejected update | `invalid_finalized_block_is_fatal` |
| `EXEC-LIVENESS-NOT-FINALIZED` | after healing, the execution layer is finalized at the tip | `finalization.rs` |
| `EXEC-LIVENESS-NOT-REPORTED` | after healing, the tip is the last finalized report | `Finalized` docs |
| `EXEC-LIVENESS-NOT-ACKNOWLEDGED` | after healing, every delivered block is acknowledged | `finalization.rs` |
| `EXEC-LIVENESS-HEAD-NOT-CONVERGED` | after healing, the head is the selected block (or, if that is the finalized tip, a descendant) | `convergence.rs` |
| `EXEC-LIVENESS-VERIFY-PENDING`, `EXEC-LIVENESS-BUILD-PENDING` | after healing, every request has an answer | `verify.rs`, `build.rs` |
| `EXEC-PANIC`, `EXEC-RUNTIME-TIMEOUT`, `EXEC-RUNTIME-STALLED`, `EXEC-INIT-FAILED` | the simulation itself completes | runtime |

## Directed operations

The raw tag `0xbf` uses the same two bytes as a parameterized sleep. The following parameters
drive sequences that are unlikely under byte-wise mutation:

| Parameter | Effect |
| --- | --- |
| `0x30` | Have the engine answer ACCEPTED once for the newest unexecuted live block. Select the block, serve it, then reselect to restart the stopped walk. |
| `0x31` | Supply a conflicting sibling in a later round at the finalized height. The executor must not move its head there. |
| `0x32` | Return a built payload with a mismatched transactions root. Selecting its digest must not deliver the malformed body from the actor's retained builds. |
| `0x33` | Replay the already-finalized floor before delivering the next height. |
| `0x34` | Drop open fetches for ancestors of the selected head; the convergence walk should retry. |
| `0x35–0x37` | As the first operation of a restore below execution finality, return a conflicting canonical hash, no hash, or an error for the floor. Only the readiness probe may reach the engine. |

The conflicting sibling, malformed build and canonicality faults are negative controls, not
ordinary histories. The simulation never finalizes the sibling or broadcasts the malformed body.

### Executor restart

`0xbf 0x38–0x3f` interrupts the actor, including in-flight engine, verification, build and
fetch work. Even parameters resume at the highest contiguous acknowledgment observed by marshal;
odd ones restore the previous checkpoint. The same execution layer, durable frontier, block
archives and network tip survive. The mailbox and actor-local state do not. Subsequent deliveries
start after the recovered floor. The runner checks reports and calls separately for each actor
lifetime, and still checks that execution finality never regresses across starts. A run permits up
to four restarts. This is an executor crash, not a crash of the execution database.

A restart may interrupt outstanding verifications. Before cleaning up the fake engine, the
runner checks that every pending payload with a started resolver was canceled and removed
(`EXEC-BUILD-NOT-CANCELED`). Jobs registered but never polled have no resolver to cancel.

### Epoch changes and boundary builds

A trace with an epoch advance or boundary build uses a fixed epoch length of
`max(4, prehistory + 2)`. The last block must finalize before the next epoch can build on it.
The runner keeps a logical view order for its tree, but uses real epoch/view pairs on the
mailbox and blocks. View zero is the boundary **parent**; the first proposal has view one.
Delayed payload jobs keep the context from their request, rather than getting a new view on
completion.

| Parameter after `0xbf` | Effect |
| --- | --- |
| `0x40`, `0x42` | Extend and finalize through the epoch boundary, without forcing delivery. |
| `0x41`, `0x43` | Stop one height earlier for a boundary build. |
| `0x44–0x45` | Request a boundary build if the tip is its parent. |
| `0x46`, `0x48` | Release deferred ceremony outputs. |
| `0x47`, `0x49` | Fail outstanding ceremony requests. |

Ordinary builds at the boundary also defer their output. Check that parent validation precedes
the request and that the build FCU carries the right ceremony output, never a failed or unresolved
one. The DKG result is a seeded fixture, not a simulation of the DKG protocol.

## Commonware marshal

Prefix a tape with the five bytes `MRSH\0` to replace the scripted marshal with
Commonware's standard marshal, its immutable certificate archive, Tempo's hybrid block
store and the opaque resolver. The executor still uses the in-memory engine. A simulated
Simplex reporter supplies signed finalizations, and an in-memory peer supplies encoded
responses to real resolver requests. This exercises resolution, verification, repair,
delivery, acknowledgment and reopening storage, not validator voting or network transport.

The fixture has one chain, 3–10 blocks after genesis (`3 + L % 8`), and four heights per
epoch. Genesis and closing blocks carry the next signing scheme's DKG outcome. The first
block of the next epoch cannot be announced until marshal delivers the boundary. The
acknowledgment window is `1 + floor % 4`. Manual persistence and initially unavailable
peers use setup bits 1 and 3. Immutable signed blocks are shared across simulations;
clocks, stores, actors, requests and the peer are fresh for every input.

- Extend/fork caches a block in marshal. Verify/propose requests execution of a signed-chain
  candidate. Successful validation also puts that block in the verified cache.
- Announce advances the signed tip; marshal chooses which ancestors to fetch and when to
  dispatch. Deliver samples the processed cursor instead of pushing a block.
- Drop/fulfil disables or restores the peer. Tag 61 with an odd parameter truncates the
  next peer reply; an even parameter cancels it. Build, complete, abort, cancel, select parent,
  hold engine, manual persistence and persist operate through the same interfaces as above.
- Restart aborts both actors and reopens the same storage partitions, at most twice.
  The runner uses the recovered cursor, the archived certificate range and the same
  initial-epoch gap check as the node. It keeps the execution layer and its pending
  durability state. Commands specific to the scripted marshal are ignored.

After healing, the peer and engine respond normally and the reporter announces through the
last epoch. Deliveries must be canonical and consecutive from the recovered position.
The durable cursor cannot outrun finalized, persisted blocks (the predecessor of an installed
floor is a cursor, not an acknowledgment). Reports must not regress within an actor lifetime.
The cursor, execution head, finality and last report must all reach the signed tip.

A two-command regression input announces block 2 and restarts while its parent is missing:

```sh
printf '4d5253480000000000000000021401bf38ff' | xxd -r -p > restart.bin
cargo run --release -p tempo-consensus-dst-harness --features dst -- restart.bin
```

It must record one prefix repair and finish at height 3. No private keys from a live chain,
RPC endpoint or external fixture files are needed.

## Canonical ancestors and storage failures

These controls apply **only as the first command** (`0xbf` followed by the byte below).
Elsewhere they keep their original sleep behavior.

| Parameter | Effect |
| --- | --- |
| `0x4a` | Both lanes: model reth returning VALID for a strict canonical ancestor without unwinding the head or advancing its finalized marker. |
| `0x4b` | Set the startup floor above the archive tip. Initialization must fail. |
| `0x4c`, `0x4d` | Restore below execution finality. Return a missing canonical hash or a storage error during initialization, respectively. |
| `0x4e` | Re-deliver a nonzero floor already finalized by the engine and fail its canonical lookup. |
| `0x4f` | From genesis with a nonempty tip and no readiness delay, finalize one block, then fail the durable lookup on the persistence notification. |

The final five controls use the scripted marshal. A control without its prerequisite does
nothing. An expected initialization failure sets `rejected_start`; a failed storage read on a
running actor must end it without more engine calls.

In ancestor mode, the oracle separately records the target accepted by the engine and the
head and finalized markers the engine actually exposes. An acknowledgment still requires a
matching durable block and accepted finality. The next actor starts from the real markers,
not the accepted target. The report's `execution_finalized` can therefore lag `last_reported`
until the next update at the current head or a new block.

### Deferred verification

In the marshal lane, `0xbf 0x50–0x5f` drives Commonware's standard deferred adapter. The low
two bits choose optimistic verification, certification, proposal plus relay, or a signed
notarization. Each group of four targets the next block, its child, and so on within the
current epoch. A small application bridge passes proposals and verification to the executor.
Simplex voting, Tempo's transaction/header policy and transport are not under test.

Certification with no local vote exercises recovery from a block's embedded context.
Certification while verification waits for the body exercises the adapter's notarized fetch.
A proposal goes through the build job; use command 44 to deliver it. Once finalized, a round
is retired by the same adapter that saw the votes.

`0xbf 0x60–0x63` adds a liveness check after restoring engine and peer availability, before
sending more finalizations. A fresh adapter must certify the next block (or the last block
of the current epoch for 0x62/0x63) within five simulated seconds. Odd values also require a
positive optimistic vote. The check only runs when an unfinalized fixture block remains.

### Four validators

Prefix a tape with `SMPL\0` instead of `MRSH\0`. This starts four Simplex engines with
threshold signatures on Commonware's simulated network. Each validator runs its own
buffered broadcast, P2P resolver, marshal, hybrid store, executor and Tempo DKG manager.
The DKG managers exchange dealings, publish signed dealer logs and supply the boundary
output. They decide when to exit and enter each epoch. Epoch channels are multiplexed:
a vote for a later epoch tells a lagging node where to request its boundary certificate.

The execution layer is still in memory. A small application bridge builds empty blocks,
checks the embedded consensus context and DKG data, and keeps the committee fixed. It does
not execute the EVM, run Tempo's proposal estimator or model changes to validator membership.
A journal restart stops only the selected Simplex engine. Its application adapter is new;
marshal, DKG, execution and their stores remain running.

The setup reuses the eight-byte prefix. Byte 0 picks `6 + b % 25` heights per epoch.
Bytes 1 and 2 independently select latency (`1 + b % 5` ms) and jitter (`b % 2` ms).
Byte 5 selects the executor heartbeat.
Byte 6 bit 0 selects two epochs instead of one, bit 2 preserves the engine's canonical
head on ancestor updates, and bit 3 enables leader skipping. Only the first 20 commands
run. The scheduler seed still begins after all the encoded commands.

| Command | Effect |
| --- | --- |
| 0–7 | Advance time by the normal sleep, capped at 500 ms |
| 38–40 | Select validator `argument % 4`, initially zero |
| 46 | Abort pending payload builds on the selected validator |
| 48–50 | Repair the links of validator `argument % 4` |
| 51 | Select validator `argument % 4` and change its links. `(argument / 4) % 5` chooses isolation, outbound cut, inbound cut, 50% loss or added latency and jitter |
| 52–56 | Toggle holding the engine, suppressing payload IDs, omitting jobs or manual persistence |
| `0xbf 0x38–0x3f` | Reopen the selected Simplex journal, up to three times |
| `0xbf 0x40–0x43` | Wait for the selected validator to finalize the boundary (even) or its parent (odd) |
| `0xbf 0x44–0x45` | Pause the next leader’s ceremony request until the following command |
| `0xbf 0x46–0x49` | Resolve promptly (even) or late (odd). Apply to the intercepted request, otherwise to the selected validator’s future builds |

An intercepted request resumes with its local setting if the next command is not a
timing change. A milestone waits at most 1.2 simulated seconds. Other commands advance the schedule without
changing a fault. After healing, the next epoch continues voting without proposing past
the target. This lets laggards observe future votes even after three peers finish first.

The witness compares votes and certificates by round across all peers and journal lifetimes.
It permits duplicate broadcasts and a notarize followed by a nullify. It also checks the
marshal cursors against the height and hash of the durable block, agreement at every reported height, and that all four
validators finish on the same block. At every epoch entry it compares the installed
polynomial and signers with the finalized boundary outcome, including the last epoch
that does not propose any blocks. Every member of the fixed committee must enter with
its own signing share, even when a failed ceremony carries the old polynomial forward.
Feature counts
sum events across validators and can include repeated certificates; heights are per chain.
