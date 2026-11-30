# tempo-pq-consensus

Prototype of a hash-based (post-quantum) signing scheme for Tempo's Simplex
consensus. Nothing in the node uses it yet; it runs Simplex end to end in a
simulated network test and in a localhost devnet example.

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

## What node integration still needs

The node's consensus engine is built around the BLS threshold scheme
(`Scheme<ed25519::PublicKey, MinSig>` appears in about 70 places outside the
DKG). Running this scheme in the node needs, behind an opt-in feature:

1. A crate-wide scheme alias in `crates/consensus` replacing the concrete BLS
   type in `alias.rs`, `epoch/scheme_provider.rs`, `epoch/manager`,
   `gossip`, `network.rs` (`max_message_size`), `storage`, `follow`,
   `finalization_verifier`, `finalized_header_stream` and
   `crates/node/src/gossip/wire.rs`, with `Scheme<ed25519::PublicKey, Sha2_128f>`
   in PQ mode so p2p identities stay Ed25519 at first.
2. Replacing the DKG manager with a static epoch driver: register the same
   `ValidatorSet` scheme for every epoch and tell the epoch manager to enter
   the next epoch at each boundary block (`epoch/manager/ingress.rs` takes a
   BLS sharing and share today).
3. The application (`consensus/application/impl.rs`) writes and verifies a DKG
   outcome in every boundary block's `extra_data`; in PQ mode it would carry
   the validator set commitment instead, and `dkg-onchain-artifacts` /
   `register_scheme` in `alias.rs` would read that.
4. The chainspec network identity (`crates/chainspec` `NetworkIdentity`, a
   BLS public key checked by follow mode and finalization verification)
   becomes the commitment; light verification checks a certificate against
   keys proven by Merkle inclusion.
5. The epoch manager swaps `elector::Random` for `RoundRobin`.
6. Message limits: `network::max_message_size` derives from the scheme, so
   it grows by about 240 KB at n=20 automatically once (1) is done.
7. Validator SLH-DSA keys need a key file or a derivation from the existing
   signing key, and a devnet genesis listing the set.
8. Fully post-quantum p2p: use the SLH-DSA key as the p2p identity (the devnet
   does). The X25519 key exchange in `commonware-stream` stays: there is no
   practical hash-based key exchange, so p2p confidentiality stays classical.
