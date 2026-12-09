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
  subjects prefixed `on Tempo:`. Its `advanceTempo` carries the portal work
  the sequencer would import with that block, as [Deposits](#deposits-from-a-tempo-chain)
  describes.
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
it left withdrawals pending or imported deposits; their receipts are
`TxIndex::Synthesized`. A block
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
unchanged. The outbox's Tempo gas rate and withdrawal cap around a user step, its committed
`setTempoGasRate` and `setMaxWithdrawalsPerBlock` calls with whether each caller held the portal's
sequencer role at the anchor, and the portal's `maxTempoGasRate` and pause expiry there back
`TEMPO-ZONE-OUTBOX-CONFIG`, `TEMPO-ZONE-WITHDRAWAL-PAUSE` and `TEMPO-ZONE-WITHDRAWAL-FEE`.

A zone whose blocks cross into T15 mid-run, an earlier block at T14 and a later one at T15, is also
compared with one started at T15 (`TEMPO-ZONE-T15-BOUNDARY`): at its first T15 step, each genesis
predeploy, Permit2, Multicall3, the address registry and ZoneIdentity must hold the code a zone
started at T15 on the zone genesis holds after its first block, which the harness runs once per
process. A predeploy the input's pre-state gave other code than genesis is left out.

## Deposits from a Tempo chain

On a `Chain`, the zone's portal is `portal_address(zone_id)`, its zone ID taken from the zone
chain ID, and the sequencer holds one encryption key, `SEQUENCER_ENCRYPTION_KEY` (account 0 of the
`test test ... junk` mnemonic, the zone dev node's key). Each `advanceTempo` imports what the
node's `zone-l1` would prepare for its Tempo block, built by the same code
(`L1PortalEvents`, `EncryptionKeyRing`, `L1BlockDeposits::prepare_many`):

- the portal's queue entries the zone's inbox has not processed, in queue order: encrypted
  deposits, each decrypted to the key it names or with the proof that it cannot be, TIP-1094
  deposits to zone deposit addresses, and withdrawal bounce-backs. Entries an earlier import
  deferred come first, under the header of the block before. From T15 an import takes only the
  range up to the portal's next deposit checkpoint (every 230 entries), as `zone_l1::range_len`
  reads it at the anchor, and the next import takes the rest;
- the tokens the block enabled on the portal.

A Tempo block whose portal registers an encryption key other than `SEQUENCER_ENCRYPTION_KEY`
stops the zone at that block, as an unknown key stops the node. A block that imports deposits
closes with `finalizeWithdrawalBatch`, as the sequencer finalizes one, empty or not, whenever it
imports deposits.

For a deposit to reach the zone, the Tempo chain (chain ID 1337, a genesis pre-state on the dev
genesis) creates the zone and registers the key before depositing, for example in its first block:

1. `TIP403Registry.migrateTransferPolicyIds([pathUSD])`: `createZone` needs the initial token's
   transfer policy in the registry, which the dev genesis leaves on pathUSD.
2. From the ZoneFactory owner `0xf39f…2266`, `ZoneFactory.createZone` with pathUSD as the initial
   token and itself as admin and sole sequencer (threshold 1), with at least 15M gas. The first
   zone is zone 1, the zone chain ID `zone_chain_id(1337, 1)`.
3. From the sequencer, `ZonePortal.setSequencerEncryptionKey(x, yParity, v, r, s)`: the key's
   compressed public key and its proof of possession, a signature by the key over
   `keccak256(abi.encode(portal, x, uint256(yParity)))` with `v` 27 or 28.
4. From a funded depositor, `pathUSD.approve(portal, amount)`, then
   `ZonePortal.depositEncrypted(token, amount, 0, payload, refundRecipient)`, the payload
   `zone_precompiles::ecies::encrypt_deposit` of the recipient and memo to the registered key.

The fresh portal charges no deposit fee, so the recipient is minted the whole amount on the zone.
The tests in `src/tests.rs` build such chains.

A `ZoneHarnessInput::checkpoints` directive makes a zone block after the first checkpoint-only,
as a node catching up builds it: its sole transaction is `advanceTempoHeaders` over the next
Tempo headers (made up on a fixed or recorded L1), and the next full block imports the deposits
and token enablements of the Tempo blocks it crossed, then finalizes a batch. On a Tempo chain a
directive never takes the Tempo blocks the zone blocks after it need.

Not yet delivered: the empty batches the sequencer finalizes every `--zone.batch-interval-blocks` blocks; the
TIP-1094 address key a sequencer configured with one initializes after `advanceTempo`, without
which a deposit to a zone deposit address resolves to no account; and keys the sequencer rotates
to, as the harness holds only one.
