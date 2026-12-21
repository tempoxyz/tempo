---
tempo-primitives: minor
---

Changed TIP-1190 SLH-DSA-SHAKE-128s (`0x06`) and TIP-1193 ML-DSA-65 (`0x0a`) address derivation to `address = last20(keccak256(T || DOMAIN_TAG[T] || public_key))`, where `T` is the one-byte signature type and `DOMAIN_TAG[T] = keccak256(ADDRESS_DOMAIN[T])` is a fixed-length 32-byte tag, instead of SHAKE256 over the raw domain string. The domain strings are now chain-neutral: `slh-dsa-shake-128s:address:v1` and `ml-dsa-65:address:v1`. Added `SLH_DSA_128S_ADDRESS_DOMAIN_TAG` and `ML_DSA_65_ADDRESS_DOMAIN_TAG`. Addresses of both types change; anything that derived `0x06` or `0x0a` addresses with 1.17.0 must update.
