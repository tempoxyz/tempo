# tempo-pq-consensus

Prototype of a hash-based (post-quantum) signing scheme for Tempo's Simplex
consensus. It runs Simplex end to end in a simulated network test and in a
localhost devnet example, and the node runs on it when built with the
`pq-consensus` feature (see [Running the node](#running-the-node)).

- `src/slh_dsa.rs`: SLH-DSA (FIPS 205) keys and signatures implementing
  Commonware's `Signer`/`PublicKey`/`Signature` traits, generic over the
  parameter set (`Sha2_128f`, `Sha2_128s`). The Commonware namespace is the
  FIPS 205 context string. Signing is deterministic.
- `src/scheme.rs`: `Scheme<P, PS>`, an attributable
  `commonware_cryptography::certificate::Scheme` for Simplex subjects.
  Participants map an identity key `P` to an SLH-DSA key, like Commonware's
  BLS multisig scheme. A certificate is a signer bitmap and exactly a quorum
  of signatures (the lowest-indexed signers), so its size and decoder are
  bounded by `2f + 1` signatures. Verification runs every signature through
  the given `Strategy` in parallel.
- `src/validators.rs`: a static validator set and its commitment,
  `SHA-256(domain ‖ parameter set ‖ n ‖ bmt root)` over
  `SHA-256(identity ‖ SLH-DSA key)` leaves, standing in for the BLS network
  identity.
- Leader election uses Simplex's `RoundRobin` elector: without a threshold
  VRF there is no per-round seed.

## Running

```text
cargo test -p tempo-pq-consensus
cargo bench -p tempo-pq-consensus --bench scheme
cargo run --release -p tempo-pq-consensus --example devnet -- 4 30 128f
```

The devnet runs every validator in one process over Commonware's
authenticated p2p (`lookup` + SAKE/CUPS) on localhost, with each validator's
SLH-DSA key as its p2p identity, so the handshake is signed with SLH-DSA too.
Its key exchange is still X25519.

## Measurements

Release build on a shared 4-CPU host. Votes are SLH-DSA-SHA2-128f.

| | 128f | 128s |
|---|---|---|
| signature | 17,088 B | 7,856 B |
| notarize vote | 17,126 B | 7,894 B |
| certificate, n=4 (3 sigs) | 51,274 B | 23,578 B |
| certificate, n=20 (14 sigs) | 239,244 B | 109,996 B |
| sign one vote | 32 ms | 629 ms |
| verify one vote | 1.8 ms | 0.67 ms |
| verify certificate, n=4, 1 / 4 threads | 5.2 / 3.2 ms | 1.8 / 1.4 ms |
| verify certificate, n=20, 1 / 4 threads | 24.7 / 12.7 ms | 9.1 / 4.0 ms |

Finalization, 128f, 50 ms links (deterministic simulation; CPU time is free):
286 ms per view at n=4, 428 ms at n=7.

Localhost devnet, 128f, all validators sharing 4 CPUs: 218 ms per finalized
view at n=4, 535 ms at n=7, 2.8 s at n=20 (CPU bound: 20 validators' signing
and verification on 4 cores). 128s at n=4 takes about 3 s per view, since a
vote takes longer to sign than the 2 s leader timeout.

## Running the node

`bin/tempo` and `tempo-consensus` have an opt-in `pq-consensus` feature. Without
it the node is unchanged. With it, every validator votes with SLH-DSA-SHA2-128f
and blocks are certified by `Scheme<ed25519::PublicKey, Sha2_128f>`:

- `tempo-consensus` swaps one scheme alias (`alias::Scheme`), so marshal, the
  certificate archive, the p2p message limit (`network::max_message_size`) and
  every epoch's Simplex engine use the SLH-DSA scheme. Leaders are elected
  round robin.
- The DKG manager is replaced by a static epoch driver (`consensus/src/pq.rs`).
  One validator set is read from `--consensus.pq-validators` and its scheme is
  provided for every epoch (`epoch/static_scheme_provider.rs`). The driver
  enters the epoch of the finalized floor and moves to the next epoch whenever
  a boundary block is finalized. The validator file must list exactly the
  genesis DKG players, which the peer manager connects to.
- Boundary blocks keep the DKG outcome format, so the execution layer validates
  them unchanged: the ceremony output is the genesis one, repeated in every
  boundary block. The validator set commitment is logged at startup, not
  written on chain. Regular blocks carry no DKG dealer logs and are rejected
  if they carry extra data.
- Each validator's SLH-DSA key is derived from its Ed25519 consensus signing
  key (`devnet::derive_signing_key`). **This is insecure outside devnets**:
  both keys fall together. P2p identities and the handshake stay Ed25519.

Not available with the feature: follow mode (`--follow` returns an error; it
verifies certificates against the BLS network identity), the finalization
verifier and finalized header stream, and certificate gossip over `tempo/1`
(SLH-DSA certificates exceed its 1 KiB frame limit, so it is not started).
`--consensus.signing-share` and `--consensus.network-identity` are ignored.
Only the library builds with the feature: tests that need BLS fixtures do not.

`tempo-xtask generate-localnet` always writes `pq-validators.txt` next to the
validator directories. A PQ localnet with 3 validators, an epoch of 20 blocks,
and a token transfer:

```text
cargo build --profile profiling --features jemalloc,asm-keccak,pq-consensus --bin tempo
cargo build --profile profiling -p tempo-xtask
crates/pq-consensus/scripts/localnet.sh 3 120 20
```

The script runs `tempo node` with the usual localnet flags, replacing
`--consensus.signing-share` with
`--consensus.pq-validators <localnet>/pq-validators.txt`, and prints finalized
heights, block hashes at two heights on every node, and the transfer's receipt.

The TPS bench enables PQ mode when its feature list contains `pq-consensus`:

```text
nu tempo.nu bench --mode consensus --nodes 3 --features jemalloc,asm-keccak,pq-consensus --force
```

`--force` regenerates the localnet; without it, `tempo.nu localnet` also
regenerates one that lacks `pq-validators.txt`. `tempo.nu` runs
`./target/profiling/tempo`, so build into the repository's `target`.

## What a production integration still needs

1. SLH-DSA keys generated independently of the Ed25519 key and registered
   on chain (for example in `ValidatorConfigV2`), with validator set changes
   at epoch boundaries instead of a static file.
2. The validator set commitment in boundary blocks and the chainspec in place
   of the BLS network identity, so follow mode and light verification can
   check certificates against keys proven by Merkle inclusion.
3. Certificate gossip with a frame limit that fits SLH-DSA certificates (about
   240 KB at n=20).
4. Fully post-quantum p2p: use the SLH-DSA key as the p2p identity (the devnet
   example does). The X25519 key exchange in `commonware-stream` stays: there
   is no practical hash-based key exchange, so p2p confidentiality stays
   classical.
