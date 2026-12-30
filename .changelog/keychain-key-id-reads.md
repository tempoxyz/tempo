---
tempo-primitives: minor
---

Renamed `AASigned::populate_key_id` to `populate_secp256k1_key_id`: it and serialization recover only secp256k1 access keys. Every other keychain signature serializes the `keyId` it names without a verification.
