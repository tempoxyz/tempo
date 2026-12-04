---
tempo-primitives: minor
tempo-contracts: minor
tempo-alloy: minor
tempo-precompiles: minor
---

Added TIP-1190 SLH-DSA-SHAKE-256s owner approvals (signature type `0x07`, `PrimitiveSignature::SlhDsa256s`, `0x07 || public_key || signature`, 29,857 bytes) from T15, accepted only as an owner approval in a `configV1` witness: the owner is the 32-byte ID `SHAKE256("tempo:slh-dsa:shake-256s:owner:v1" || public_key, 256)`, approvals are HashSLH-DSA with a 512-bit SHAKE256 prehash over the same role payloads as `0x06`, and verification costs 1,000,000 gas plus the calldata of the whole encoding. Added the `configV1` configuration with 32-byte owner IDs (`AccountConfig`, `ConfigurableAccountConfigV1`) and its `ConfigurableAccountConfigV1Updated` registration event, and the `deriveAccountV1`, `updateConfigV1` and `upgradeAccountV1` precompile methods with the `AccountV1Upgraded` event, all from T15. `configurableAccountSimulation` takes a `configV0` or `configV1` config, approvals take a 32-byte owner ID (or a 20-byte address), and `keyType: "slhDsa256"` models a `0x07` approval.
