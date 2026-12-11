---
tempo-contracts: minor
tempo-precompiles: minor
---

Added hybrid post-quantum consensus: votes and certificates carry a Falcon-512 signature per signer alongside the BLS threshold signature, peers connect over a hybrid X25519 + ML-KEM-768 handshake, and validators register their Falcon-512 key with `ValidatorConfigV2.setPqPublicKey` from T16. Validators must pass `--consensus.pq-signing-key`.
