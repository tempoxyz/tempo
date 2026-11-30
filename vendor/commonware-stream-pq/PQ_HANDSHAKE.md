# PQ-SAKE: post-quantum hybrid handshake prototype

This copy of commonware-stream 2026.11.0 adds [`pq`](src/pq/mod.rs), a `Handshake` for the existing
CUPS record layer (ChaCha20-Poly1305, unchanged). Everything else is byte-for-byte upstream, so
`Sake` and every other user (for example zones p2p) behave as before.

## Construction

| Component | Choice | Role |
|---|---|---|
| Classical DH | ephemeral X25519 | as in SAKE |
| Static KEM | HQC-128 (RustCrypto `hqc-kem` 0.1.0-rc.0, MIT/Apache-2.0) | encapsulations to both peers' static keys: implicit mutual authentication, confidentiality against stored-traffic attacks |
| Ephemeral KEM | HQC-128 (same crate) | post-quantum forward secrecy |
| Signatures | ed25519 identity + SLH-DSA-SHA2-128f (rust-pq `slhdsa`) | both sign the transcript; both must verify |
| KDF | commonware BLAKE3 transcript | commits all four shared secrets; CUPS derives traffic keys from it unchanged |

Session keys stay secret while X25519 or HQC holds (any one of the X25519, static HQC in either
direction, or ephemeral HQC secrets suffices). Authentication holds while either ed25519 or
SLH-DSA is unforgeable, and independently while the static HQC keys are uncompromised (a peer that
cannot decapsulate fails key confirmation).

An earlier revision used Classic McEliece (`mceliece460896`) for the static keys. It was replaced
given 2026 key-recovery estimates below the claimed security levels of every Classic McEliece
parameter set; HQC also shrinks published keys from 524,160 to 2,241 bytes.

## Messages

| Message | SLH-DSA-SHA2-128f | SLH-DSA-SHA2-128s |
|---|---|---|
| prelude (dialer identity) | 32 | 32 |
| Syn: t, X25519, ephemeral HQC ek, static HQC ct, ed25519 sig, SLH-DSA sig | 23,866 | 14,634 |
| SynAck: t, X25519, ephemeral HQC ct, static HQC ct, ed25519 sig, SLH-DSA sig, confirmation | 26,090 | 16,858 |
| Ack: confirmation | 32 | 32 |
| total (+4 B of length prefixes) | 50,020 | 31,556 |

SAKE with ed25519 sends 304 bytes in total.

## Timings

Release build, 4 vCPUs, mean of 5 handshakes:

| Step | 128f | 128s |
|---|---|---|
| dialer start (HQC keygen, encapsulate, sign) | 28 ms | 599 ms |
| listener start (verify, decapsulate, encapsulate twice, sign) | 30 ms | 587 ms |
| dialer end (verify, decapsulate twice) | 3 ms | 1.6 ms |
| listener end | ~1 µs | ~1 µs |
| total compute | 61 ms | 1.19 s |

HQC-128 keygen 0.13 ms, encapsulate 0.31 ms, decapsulate 0.58 ms. SLH-DSA-128f signs in ~29 ms and
verifies in ~1.6 ms; 128s signs in ~560 ms. Signing dominates.

## Keys

A peer publishes once: its SLH-DSA public key (32 B) and static HQC-128 encapsulation key
(2,241 B; decapsulation key 2,321 B, derived deterministically from a 32-byte seed). Peers hold
them in a `pq::Directory` keyed by identity. The static key never crosses the wire; transcripts
commit its 32-byte fingerprint.

commonware-p2p needs no changes: it is generic over `Upgrader`, and the extra keys are looked up
inside the handshake from the ed25519 identity p2p already passes.

## Caveats

- `hqc-kem` is a release candidate tracking the FIPS 207 draft.
- With both KEMs being HQC, post-quantum confidentiality rests on one code-based assumption.
- SLH-DSA-128f signing takes ~29 ms with the default (Lean-verified) build, and runs inline on the
  async task, as does decapsulation.
- `pq::devnet` derives every key from the public identity. It is insecure and only for devnets.
