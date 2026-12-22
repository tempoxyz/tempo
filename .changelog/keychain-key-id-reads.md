---
tempo-primitives: patch
---

`AASigned::populate_key_id` and serialization recover only secp256k1 access keys. Every other keychain signature serializes the `keyId` it names without a verification.
