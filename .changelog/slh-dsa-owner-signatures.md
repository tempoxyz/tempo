---
tempo-primitives: minor
tempo-chainspec: minor
tempo-contracts: minor
tempo-alloy: minor
tempo-precompiles: minor
---

Added TIP-1190 SLH-DSA owner approvals for configurable accounts: HashSLH-DSA-SHA2-128s (signature type `0x06`, `PrimitiveSignature::SlhDsa128s`) and HashSLH-DSA-SHAKE-256s (`0x07`, `PrimitiveSignature::SlhDsa256s`), accepted only inside configurable account signatures. Added the `configV1` configuration with 32-byte owner IDs (`AccountConfig`, `ConfigurableAccountConfigV1`) and its `ConfigurableAccountConfigV1Updated` registration event. SLH-DSA approvals sign TIP-1190's role payloads: `S || account || version` under `tempo:configurable-account:tx:v1` for the account's own transactions, and `hash || account || version` under `tempo:configurable-account:message:v1` for `verifyConfigurableAccount` (`SlhDsaPayload`). Added the `deriveAccountV1`, `updateConfigV1` and `upgradeAccountV1` precompile methods and the `AccountV1Upgraded` event. All of these activate with the devnet-only genesis field `slhDsaTime`. `configurableAccountSimulation` approvals take a 32-byte owner ID (or a 20-byte address) and `keyType: "slhDsa128"` (alias `"slhDsa"`) or `"slhDsa256"` for SLH-DSA gas estimation.
