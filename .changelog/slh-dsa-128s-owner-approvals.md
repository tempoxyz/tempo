---
tempo-primitives: minor
tempo-alloy: minor
tempo-precompiles: minor
---

Added TIP-1190 SLH-DSA-SHA2-128s owner approvals for configurable accounts from T15: signature type `0x06` (`PrimitiveSignature::SlhDsa128s`, `0x06 || public_key || signature`, 7,889 bytes), accepted only inside a configurable account signature. The owner is `last20(SHA256("tempo:slh-dsa:sha2-128s:address:v1" || public_key))`. Approvals are HashSLH-DSA with a SHA-256 prehash over TIP-1190's role payloads: `S || account || version` under `tempo:configurable-account:tx:v1` for the account's own transactions, and `hash || account || version` under `tempo:configurable-account:message:v1` for `verifyConfigurableAccount` (`SlhDsaPayload`). Verification costs 200,000 gas plus the calldata of the whole encoding. `configurableAccountSimulation` approvals accept `keyType: "slhDsa128"` (alias `"slhDsa"`) for gas estimation.
