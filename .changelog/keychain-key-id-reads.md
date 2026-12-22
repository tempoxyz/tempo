---
tempo-primitives: minor
---

`AASigned::populate_key_id` recovers only secp256k1 access keys. Every other keychain signature names its key, so serialization reports that key as `keyId` without verifying the signature. Added `AASigned::needs_key_id_recovery`, which tells whether serialization still has to recover the key.
