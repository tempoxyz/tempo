---
tempo-primitives: patch
---

Memoized exact secp256k1 signer recoveries across repeated calls to `PrimitiveSignature::recover_signer` and `TempoTxEnvelope::recover_signer` using a lazily allocated sharded cache.
