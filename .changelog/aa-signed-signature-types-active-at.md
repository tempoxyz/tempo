---
tempo-primitives: minor
---

Added `AASigned::signature_types_active_at`, a structural check for whether every signature type signing a transaction is active at a hardfork, so callers can reject a transaction signed with SLH-DSA or ML-DSA before T15 without verifying its signatures.
