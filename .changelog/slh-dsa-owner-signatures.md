---
tempo-primitives: minor
tempo-chainspec: minor
tempo-contracts: minor
tempo-alloy: minor
---

Added TIP-1190 SLH-DSA owner approvals for configurable accounts: HashSLH-DSA-SHA2-128s (signature type `0x06`, `PrimitiveSignature::SlhDsa128s`) and HashSLH-DSA-SHAKE-256s (`0x07`, `PrimitiveSignature::SlhDsa256s`), accepted only inside configurable account signatures. Added the `configV1` configuration with 32-byte owner IDs (`AccountConfig`, `ConfigurableAccountConfigV1`) and its `ConfigurableAccountConfigV1Updated` registration event. Both activate with the devnet-only genesis field `slhDsaTime`. `configurableAccountSimulation` approvals take `keyType: "slhDsa"` for SLH-DSA-SHA2-128s gas estimation.
