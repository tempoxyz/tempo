---
tempo-alloy: patch
---

From T15, a `configurableAccountSimulation` or `keyAuthorizationSimulation` approval that omits `keyType` is estimated as SLH-DSA, the most expensive signature type, instead of a maximum-size `WebAuthn` approval, so the estimate also covers ML-DSA-65 and SLH-DSA owners. `eth_simulateV1` still models `WebAuthn`.
