---
tempo-contracts: minor
---

Added `pqPublicKey` and `setPqPublicKey` to the `ValidatorConfigV2` precompile interface for registering a validator's post-quantum (Falcon-512) consensus key from T16, with the `PqPublicKeySet` event and the `InvalidPqPublicKey` and `PqPublicKeyAlreadyExists` errors.
