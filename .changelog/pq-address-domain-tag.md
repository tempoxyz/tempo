---
tempo-primitives: patch
---

Changed TIP-1190 SLH-DSA-SHAKE-128s (`0x06`) and TIP-1193 ML-DSA-65 (`0x0a`) address derivation to prefix the public key with the fixed-length 32-byte domain tag `DOMAIN_TAG[T] = SHAKE256(ADDRESS_DOMAIN[T], 256)` instead of the raw domain string: `address = last20(SHAKE256(DOMAIN_TAG[T] || public_key, 256))`. Added `SLH_DSA_128S_ADDRESS_DOMAIN_TAG` and `ML_DSA_65_ADDRESS_DOMAIN_TAG`. Addresses of both types change.
