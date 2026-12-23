# Validator Config V3: clients and operators

This guide accompanies [TIP-1199](../tips/tip-1199.md). It describes the proposed rollout, not functionality available today.
The [state encoding](#v3-state-encoding) specifies the execution state for the TIP. The client and operator sections explain how to use it.

## Operator setup

**Before `<HF>`**, resolve any unowned V2 addresses needed for migration. Verify that each wallet can operate the correct active V2 entry.
Prefer a [configurable account](../tips/tip-1107.md) so you can rotate wallet keys without changing the operator address.
You can [migrate an existing account](../tips/tip-1113.md) in place.

**While voting with BLS:**

1. Keep the existing Ed25519 key running. Generate a separate SLH-DSA-SHAKE-128s key. Commonware's [private key encoding](https://github.com/commonwarexyz/monorepo/blob/e8a221123b02f97fb8d248595fd8f44fad412b08/cryptography/slh-dsa/src/scheme.rs#L286-L298) is 48 bytes (`SK.seed || SK.prf || PK.seed`). Never reuse it across networks or as a wallet key.
2. Once allowlisted, submit [`addNode`](../tips/tip-1199.md#register-a-node) and check both stored public keys, operator, endpoints and fee recipient. Do not start a second peer process with the same Ed25519 key.
3. When addresses change, call `V2.setIpAddresses` by index and `V3.setIpAddresses` by node ID, optionally in one atomic account abstraction batch. Compare the finalized entries and test the intended V3 addresses, not just the currently connected V2 addresses.
4. Prepare the [voting tree](../tips/tip-1199.md#authorize-a-voting-tree) in the background. Persist its secret and [journal](#signing-and-recovery), publish for the target epoch, and compare `getRoots` with the local tree. Exercise both sides of the cutoff with **separate test keys and a test tree**, never a live one-time key.
5. Before scheduling, compare actual BLS voters with registered V3 nodes, **not** V2's active list or the next DKG players. Require [a quorum of both sets](../tips/tip-1199.md#schedule-the-switch) in the overlap and roots from every incoming node. Check live connectivity separately.

**Lost the staged SLH-DSA key?** If a switch is pending, the owner must cancel it before the switch boundary. Use [`rotateNode`](../tips/tip-1199.md#rotate-a-node) with the active V2 Ed25519 key, a new identity and its signed roots. This does not deactivate the V2 validator. Recheck both quorums and the target epoch before rescheduling.

**After the switch**, keep the Ed25519 peer key running and the SLH-DSA signer available for votes, not just root publication. Publish early each epoch and monitor the signed view against the [cutoff](../tips/tip-1199.md#vote-signing-and-fallback).

**If you miss publication**, check [committee membership](../tips/tip-1199.md#committee-storage) at the finalized boundary. You remain registered but cannot propose or vote in the new epoch, even on fallback. Publish a fresh tree for the following epoch. If the publication lands and the node stays registered through that boundary, it rejoins without a new `addNode` call.

**For a planned rotation**, submit the new proofs and tree in one `rotateNode` call. If the node has ever been on a V3 committee, use a fresh peer key as well as a fresh identity. Keep the outgoing voter running through the finalized boundary. Use different sockets if running both processes at once.
Re-read the replacement's `getRoots` after finalization, even if the old node had already published. The old node's pending publication no longer counts.

**Emergency address recovery.** A node may override the ingress/egress for a known Ed25519 key locally, even without new blocks. Apply the override after registry lookup and before handing the address to the peer manager. Do not admit an unknown peer, disable authentication or change a voter, key or fee recipient. Repair the on-chain record after connectivity returns and remove the override.

## Signing and recovery

Commonware's `TreeLayout<1024, 8>` means 1,024 subtrees, each of height 8 with 256 leaves. Recompute the [label](../tips/tip-1199.md#authorize-a-voting-tree) for each node and target epoch before generating the tree.

Use a single signer per identity and a [separate durable journal per epoch tree](https://github.com/commonwarexyz/monorepo/blob/e8a221123b02f97fb8d248595fd8f44fad412b08/cryptography/wots-c/src/consensus.rs#L24-L35).
Keep the identity key online or reachable through a signer. Separate its access from tree-seed storage where possible. A signer must enforce the same voting history across both paths.
Under both schemes, persist each signed vote [before sending it](https://github.com/commonwarexyz/monorepo/blob/e8a221123b02f97fb8d248595fd8f44fad412b08/consensus/src/simplex/actors/voter/actor.rs#L409-L450). On retry, retransmit the recorded bytes.

On restart, recover Simplex voting history and [mark each retained WOTS+C slot spent](https://github.com/commonwarexyz/monorepo/blob/e8a221123b02f97fb8d248595fd8f44fad412b08/consensus/src/simplex/scheme/wots_c/fallback/scheme.rs#L289-L307) before signing.
Keep every vote whose slot Simplex can still request, including delayed votes. Recording only the highest slot is insufficient because a delayed vote can use a lower slot.
Never sign a second message with a spent slot. If the journal may have rolled back, do not resume voting under either key until the voting history is trustworthy.

## Consensus RPC

Keep the existing [`CertifiedBlock` encoding](https://github.com/tempoxyz/tempo/blob/0d02dcf07ffbf51889c0bd59116ab100cc2c965c/crates/consensus/src/feed/actor.rs#L64-L82) for `consensus_getFinalization`, `consensus_getLatest` and `consensus_subscribe`. Add a `scheme` field (`"bls12381_threshold"` or `"slh_dsa_shake_128s_wots_c"`).
The PQ value names the **combined** scheme for the entire epoch, not the signature type in a particular view.
The hex `certificate` field carries the [encoded finalization](https://github.com/commonwarexyz/monorepo/blob/e8a221123b02f97fb8d248595fd8f44fad412b08/consensus/src/simplex/types.rs#L1616-L1636): the signed proposal followed by the [ordinary certificate](../tips/tip-1199.md#verify-votes-and-certificates). The proposal's signed view determines which certificate part is valid.

Add `consensus_getLightFinalization({"height": H})` for PQ blocks. Return the same fields with `certificate` encoding `proposal || LightCertificate`, using the same hex convention. Use the same signed proposal and signatures, with the [membership evidence](#light-certificates) inside the selected part, not appended to the ordinary envelope.
Return `null` for a classical height or unavailable block or proof. Do not silently return an ordinary certificate instead.

## Choose the verifier

Derive the scheme from authenticated chain state or a trusted [checkpoint](../tips/tip-1199.md#verify-from-a-checkpoint), not the RPC response. Compute `E = epoch(height)` from the block header.

- Before the switch, including `h_switch`, use BLS (`"bls12381_threshold"`).
- From `pqConsensusEpoch` onward, use [WOTS+C with SLH-DSA fallback](../tips/tip-1199.md#verify-votes-and-certificates) (`"slh_dsa_shake_128s_wots_c"`) with the snapshot for `E`, or the authenticated committee size and both checkpoint digests for a light proof.

Reject a mismatched `scheme`, epoch, view or digest. Check that the finalization authenticates the requested block. Use the signed view even when catching up from a much earlier view. Never retry a failed WOTS+C verification under SLH-DSA or vice versa.

Use the [installed committee](../tips/tip-1199.md#snapshot-the-committee) for both the WOTS+C roots and the fallback roster. Index both by raw SLH-DSA public key. The signer bitmap and quorum refer to this committee, not to `V3.nodeCount()`.
For example, with ten registered nodes and seven committee members, both schemes require a seven-bit signer bitmap with at least five signers.

## Light certificates

Commonware's [`Prover::prove`](https://github.com/commonwarexyz/monorepo/blob/e8a221123b02f97fb8d248595fd8f44fad412b08/consensus/src/simplex/scheme/wots_c/fallback/light.rs#L110-L128) adds evidence **inside** the selected certificate part. The [view, signer and quorum checks](../tips/tip-1199.md#verify-votes-and-certificates) are identical to ordinary verification.

- **WOTS+C:** `0x01 || WotsCert || CertificateProof || 0x00`. For each signer in bitmap order, use the [32-byte identity, 16-byte label and ten 32-byte siblings](https://github.com/commonwarexyz/monorepo/blob/e8a221123b02f97fb8d248595fd8f44fad412b08/cryptography/wots-c/src/consensus.rs#L2100-L2164) to open the subtree root recovered from the eight 16-byte siblings in the vote. Verify the shared [validator multiproof](https://github.com/commonwarexyz/monorepo/blob/e8a221123b02f97fb8d248595fd8f44fad412b08/cryptography/wots-c/src/consensus.rs#L2187-L2202) against `EpochSuperRoot`. Do not include the fallback roster.
- **SLH-DSA:** `0x00 || 0x01 || encode(roster) || FallbackCert`. Require the [entire ordered roster](https://github.com/commonwarexyz/monorepo/blob/e8a221123b02f97fb8d248595fd8f44fad412b08/consensus/src/simplex/scheme/wots_c/fallback/light.rs#L27-L62), not just the signers. Check its size, identity-to-key mapping and digest against the checkpoint before verifying the signatures. There are no Merkle openings.

Read the committee size and both commitments from the [authenticated boundary](../tips/tip-1199.md#boundary-header) or trusted PQ genesis. The fallback roster digest is an input to both signing namespaces, including before the cutoff.

## Serve boundary history

Keep the snapshot for each epoch whose ordinary certificates the node must still verify, including during [peer sync](https://github.com/tempoxyz/tempo/blob/0d02dcf07ffbf51889c0bd59116ab100cc2c965c/crates/consensus/src/lib.rs#L52-L54).
Archive RPC nodes retain every boundary header, proposal and finalization from `h_switch` or the first boundary after PQ genesis.
Keeping just the boundary light certificates and their signed subjects alongside the headers suffices to follow committee transitions, not to serve arbitrary heights.
To serve [light proofs](#consensus-rpc), retain the public committee material for each supported epoch (ordered member keys, derived labels and roots), a reconstructible state archive, or the corresponding precomputed proofs.
**Two live buffers are not an archive.** Neither the checkpoint nor the latest contents of a reused seat suffice to generate an old proof.

Build and cache the [fallback prover](https://github.com/commonwarexyz/monorepo/blob/e8a221123b02f97fb8d248595fd8f44fad412b08/consensus/src/simplex/scheme/wots_c/fallback/light.rs#L91-L128) once per snapshot, keyed by chain, epoch and authenticated boundary hash.
Given an ordinary certificate, `Prover::prove` attaches the WOTS+C openings or the full fallback roster. No validator needs to be online or sign again.
Generating a proof does not verify the certificate. The requesting client must verify it against the authenticated checkpoint. If data is missing, fetch it elsewhere; never skip a boundary.

## Monitoring

During staging, report mismatches between V2 and V3 operators, peer keys, endpoints and fee recipients.
Show which actual BLS voters have published for the target epoch.
Distinguish unpublished, submitted, finalized, invalidated and eligible registrations. An event alone does not establish eligibility after a removal.
Report active local address overrides and recheck connectivity after changes.

Track the projected committee size, quorum and fault bound as publications land. At each V3 boundary, compare the installed IDs, count and both commitments with the expected publishers in finalized state. Record the finalized block hash and flag nodes that missed publication separately from members whose roots are unavailable locally.
Track views until fallback, votes by scheme, signing latency and certificate sizes. Distinguish a scheduled change of key from a signing failure.
Track publication latency, missing archive data and proof failures separately. Never log a tree seed or private key.

## V3 state encoding

This section is part of [TIP-1199's storage layout](../tips/tip-1199.md#storage-layout). Use Solidity storage rules. Pack from the least significant byte at offset 0. Keep the [current committee](../tips/tip-1199.md#committee-storage) in its separate contract.

| Slot | Field | Type or packing |
|---:|---|---|
| 0 | `config` | `address owner`, `bool isPqConsensusActivationScheduled`, `uint64 pqConsensusEpoch` |
| 1 | `operatorAddresses` | `address[]` |
| 2 | `operators` | `mapping(address => OperatorRecord)` |
| 3 | `nodes` | `mapping(bytes32 => NodeRecord)` |
| 4 | `ingressLocks` | `mapping(bytes32 => IngressLock)` by `ingressKey` |
| 5 | `edToNode` | `mapping(bytes32 => bytes32)` from Ed25519 peer key to reserved node ID |
| 6 | `occupied` | `uint64` bitmap of assigned physical seats |
| 7 | `buffers` | `RootRecord[64][2]` indexed by epoch parity, then physical seat |

The operator and committee arrays each hold at most 64 entries.
Remove a wallet from `operatorAddresses` by moving the last entry into its position if needed, updating the moved entry's `listIdx` and shortening the list. Clear the removed operator's record and seat bit.
`listIdx` is one-based, with zero for an unlisted wallet. The physical `seat` is zero-based and never moves with the list index.
A retained member keeps its original seat number even if that seat is reassigned.

Slot offsets are relative to the start of each record.

| Record | Slot offset | Fields |
|---|---:|---|
| `OperatorRecord` | 0 | `bytes32 nodeId` (zero if empty) |
| | 1 | `uint8 listIdx`, `uint8 seat` |
| `NodeRecord` | 0 | `bytes32 slhDsaPublicKey` (SLH-DSA) |
| | 1 | `bytes32 ed25519PublicKey` |
| | 2 | `string ingress` |
| | 3 | `string egress` |
| | 4 | `bytes32 ingressKey` |
| | 5 | `address operator`, `bool ownerRemoved`, `uint64 removedAtHeight`, `uint8 seat`, `bool everInstalled` |
| | 6 | `address feeRecipient` |
| `IngressLock` | 0 | `address owner`, `uint64 count` |
| `RootRecord` | 0 | `uint64 epoch`, `bytes16 label` |
| | 1 | `bytes32 nodeId` (zero if never written) |
| | 2 | `bytes32 rootsRoot` |
| | 3–514 | `bytes32[512] data` |

For target `T` and seat `s`, the record starts at `7 + 515 × (64 × (T % 2) + s)`.
Word `data[i]` holds `roots[2i] || roots[2i + 1]`, first root in the high 16 bytes. Only offsets 3–514 get [special pricing](../tips/tip-1199.md#price-the-bounded-writes).
The 128 buffers occupy 65,920 fixed slots: 512 data words and three metadata words per buffer.

### Ownership and retention

Append new operators to `operatorAddresses`. Allocate the lowest free seat and set its bit in `occupied`. Index `nodes` by `nodeId`. Store the registration's operator, seat, keys, endpoints, ingress key and fee recipient. Initialize `removedAtHeight`, `ownerRemoved` and `everInstalled` to zero. Point the operator's record and `edToNode` at the new ID.

Set `everInstalled` when the node first enters a V3 committee, including at PQ genesis. Keep it set across missed epochs. It records whether the peer key is permanently reserved, not whether the node can currently vote.

Lock the parsed socket, not its spelling. Encode the port in big-endian order.

```text
IPv4: ingressKey = keccak256(ip_octets[4]  || port[2])
IPv6: ingressKey = keccak256(ip_octets[16] || port[2])
```

Each registered or retained node holds one reference to its current ingress.
To acquire a reference, require an unlocked socket or the same operator (`IngressAlreadyExists(ingress)` otherwise).
Set the lock owner and increment the count. On release, decrement it and clear the owner at zero.
This lets an operator reuse a socket during node rotation without letting another operator take it while the old node is retained.

V3 derives two fields of the `Node` view rather than storing them in `NodeRecord`:

- `nodeId` is the mapping key.
- For a known node, `registered` is true exactly when `operators[nodes[nodeId].operator].nodeId == nodeId`. It says nothing about voting rights.

`removedAtHeight` is zero until removal. [Pruning](../tips/tip-1199.md#prune-removed-nodes) leaves only `operator` and `removedAtHeight` in slot 5 of the node record.
Set `ownerRemoved` on retention when the owner removes another operator's node and on seat revocation for any retained member of that operator. Never clear it on re-allowlisting.
When pruning, release the ingress lock. Clear `edToNode` only if `everInstalled` was false before pruning. A former member's peer key stays reserved even if the operator removes it during an epoch it missed. The nonzero operator in the tombstone reserves the node ID in either case.

### Root records

Write the target epoch, derived label, node ID, Commonware commitment to the ordered subtree roots (`rootsRoot`) and all 512 data words together. At PQ genesis use the same format in the epoch 0 records.
For an installed member, use its recorded seat even if the seat now has a different operator. Match both the exact epoch and node ID. Never substitute old roots for a missing publication.
A replacement can overwrite the pending record after removal. Removal, revocation, cancellation, pruning and committee installation do not clear or copy root data. The [one-publication rule](../tips/tip-1199.md#accept-a-root-write) follows the node ID, not the physical seat.
