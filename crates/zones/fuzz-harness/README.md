# Zone Fuzz Harness

Tempo Zone's stateless block executor, built as a cdylib for fuzzing and replay.
It is [`tempo-fuzz-harness`](../../fuzz-harness) on a zone: the same C ABI,
outcomes and protocol invariants, from
[`tempo-fuzz-engine`](../../fuzz-engine), so the same loader runs either.

```bash
cargo build -p zone-fuzz-harness --release
```

An input is a `ZoneHarnessInput`: a `TempoHarnessInput` whose chain ID is a
zone chain ID, with the Tempo L1 the zone reads, one of:

- `State`: fixed L1 storage and TIP-1108 commitments (the portal's TIP-1160
  transfer opt-in and token configuration, TIP-20 pause flags, the TIP-1022
  address registry), the same at every L1 block. Each zone block imports a
  header made up as the child of the last.
- `Chain`: a Tempo chain from its genesis, which the harness executes first
  with the Tempo engine. Zone block `i` imports Tempo block `i`'s header and
  reads Tempo's state after it, as a sequencer anchors each zone block to the
  next Tempo block, so the zone sees what Tempo transactions did. The zone
  takes the chain's hardfork schedule and its blocks' timestamps, and may have
  no more blocks than the chain; what the chain breaks is reported with its
  subjects prefixed `on Tempo:`.
- `Recorded`: the state a zone read at each L1 block, as a zone corpus records
  it, a read at L1 block `n` served from block `n`'s state. A recorded zone
  block given as its RLP header imports the real Tempo headers it imported, so
  replay reads exactly what the node read; a block whose header the harness
  builds imports a made-up header, as with `State`.

Blocks execute with the zone node's `ZoneEvmConfig` and block executor, after
its consensus checks, from the zone dev genesis, on hardforks T13 and later;
`Transaction` inputs are not supported.

A block whose header the harness builds opens with the `advanceTempo` system
transaction the sequencer adds, and closes with `finalizeWithdrawalBatch` when
it left withdrawals pending; their receipts are `TxIndex::Synthesized`. A block
given as an RLP header executes exactly its own transactions, as the node
imports it, so a zone block replays with its own `advanceTempo`.

Zones run no fee AMM or stablecoin DEX, so their invariants are skipped. A zone mirrors Tempo's
configurable account commitments rather than keeping its own, so in place of the TIP-1107
commitment and leaf invariants (the signature, quorum and grant checks still run) every step from
T14 checks TIP-1154 (`TEMPO-ZONE-ACCOUNT-*`, in
[`tempo-invariants`](../../invariants/src/zone_account)): what the zone shows of its system
contracts, the input's accounts and those L1 commits to, against L1's commitments at the zone's
anchor. On L1 state given as storage, the same at every block, they cannot see a commitment change
from one anchor to the next, and they compare the zone with the same commitments its overlay reads;
on a Tempo chain the harness executes, commitments change as its transactions configure accounts.

Every step after the pre-state is also judged against the zone's own protocol rules
(`TEMPO-ZONE-TRANSFER-ADMISSION`, `TEMPO-ZONE-MINT-BURN-AUTHORITY`, `TEMPO-ZONE-IDENTITY-*`,
`TEMPO-ZONE-WITHDRAWAL-*`, `TEMPO-ZONE-RESERVED-NO-CREDIT` and `TEMPO-ZONE-T15-PREDEPLOYS`,
in [`tempo-invariants`](../../invariants/src/zone_protocol)): the TIP-20 transfers, mints and burns
its logs show, its ZoneIdentity calls and events, and its withdrawal requests, beside the
ZoneIdentity registry before the step and the portal's enforcement flag and registrar at the zone's
anchor. A transfer's org route, and what the registry allowed a withdrawal's sender (its own rules
run read-only on the state before the step), are read only when the step left the registry
unchanged.
