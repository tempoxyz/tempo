---
tempo-alloy: patch
tempo-primitives: minor
---

`eth_simulateV1` and `tempo_simulateV1` now simulate a request with its `keyType`, `keyData` and `keyId`, like `eth_call`. Added `KeychainSignature::with_unverified_key_id` to name the access key of a placeholder signature.
