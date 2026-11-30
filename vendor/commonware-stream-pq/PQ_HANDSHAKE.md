# PQ-SAKE: post-quantum hybrid handshake prototype

This copy of commonware-stream 2026.11.0 adds [`pq`](src/pq/mod.rs), a `Handshake` for the existing
CUPS record layer (ChaCha20-Poly1305, unchanged). Everything else is byte-for-byte upstream, so
`Sake` and every other user (for example zones p2p) behave as before.

## Construction

| Component | Choice | Role |
|---|---|---|
| Classical DH | ephemeral X25519 | as in SAKE |
| Static KEM | Classic McEliece `mceliece460896` (`classic-mceliece-rust` 3.1.0, MIT) | encapsulations to both peers' static keys: implicit mutual authentication, confidentiality against stored-traffic attacks |
| Ephemeral KEM | HQC-128 (RustCrypto `hqc-kem` 0.1.0-rc.0, MIT/Apache-2.0) | post-quantum forward secrecy, and a second code-based assumption |
| Signatures | ed25519 identity + SLH-DSA-SHA2-128f (rust-pq `slhdsa`) | both sign the transcript; both must verify |
| KDF | commonware BLAKE3 transcript | commits all four shared secrets; CUPS derives traffic keys from it unchanged |

Session keys stay secret while any one of X25519, McEliece (either direction) or HQC holds.
Authentication holds while either ed25519 or SLH-DSA is unforgeable, and independently while the
McEliece keys are uncompromised (a peer that cannot decapsulate fails key confirmation).

## Messages (SLH-DSA-SHA2-128f)

| Message | Bytes |
|---|---|
| prelude (dialer identity) | 32 |
| Syn: t, X25519, HQC ek, McEliece ct, ed25519 sig, SLH-DSA sig | 19,589 |
| SynAck: t, X25519, HQC ct, McEliece ct, ed25519 sig, SLH-DSA sig, confirmation | 21,813 |
| Ack: confirmation | 32 |
| total | 41,466 (+4 length prefixes) |

With SLH-DSA-SHA2-128s the total is 23,002 bytes, but signing takes ~600 ms instead of ~33 ms.
SAKE with ed25519 sends 304 bytes in total.

## Keys

A peer publishes once: its SLH-DSA public key (32 B) and McEliece public key (524,160 B; secret
key 13,608 B). Peers hold them in a `pq::Directory` keyed by identity. The McEliece key never
crosses the wire; transcripts commit its 32-byte fingerprint, so a registry could store only the
fingerprint on chain and distribute the full key out of band.

commonware-p2p needs no changes: it is generic over `Upgrader`, and the extra keys are looked up
inside the handshake from the ed25519 identity p2p already passes.

## Caveats

- Classic McEliece: Germany's BSI advised in September 2026 against new deployments after 2026
  cryptanalysis lowered key-recovery estimates below the claimed levels (no practical break). The
  hybrid keeps X25519 and HQC, but the static KEM may need replacing.
- `classic-mceliece-rust` decapsulation takes ~30 ms and key generation ~250 ms (portable reference
  code); SLH-DSA-128f signing takes ~33 ms with the default (Lean-verified) build.
- Signing and decapsulation run inline on the async task.
- `pq::devnet` derives every key from the public identity. It is insecure and only for devnets.
