---
tempo-primitives: minor
---

Added SLH-DSA-SHAKE-128s and ML-DSA-65 to the `mock-crypto` provider ([#9978](https://github.com/tempoxyz/tempo/pull/9978)): `crypto::mock::slh_dsa_128s` and `crypto::mock::ml_dsa_65` build mock signatures bound to the public key and digest, and with mocks installed `verify_slh_dsa_128s` and `verify_ml_dsa_65` also accept them. `crypto::mock::VERSION` is now 2; version 1 mock signatures are unchanged.
