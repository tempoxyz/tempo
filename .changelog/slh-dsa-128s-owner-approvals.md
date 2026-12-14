---
tempo-primitives: minor
tempo-alloy: minor
---

Added TIP-1190 SLH-DSA-SHAKE-128s owner approvals for configurable accounts from T15: signature type `0x06` (`PrimitiveSignature::SlhDsa128s`, `0x06 || public_key || signature`, 7,889 bytes), accepted as a configurable account owner approval and as a standalone transaction signature, but not inside a keychain signature, a 7702 authorization or a payment-channel voucher. The owner is `last20(SHAKE256(DOMAIN_TAG || public_key, 256))` with `DOMAIN_TAG = SHAKE256("tempo:slh-dsa:shake-128s:address:v1", 256)` (`SLH_DSA_128S_ADDRESS_DOMAIN_TAG`). SLH-DSA signatures are pure-mode FIPS 205 with an empty context over the same 32-byte digest a classical signature signs in that role: the TIP-1107 owner-approval digest for configurable account approvals, the transaction signing hash for a standalone sender, and `hash` for `ISignatureVerifier.recover`/`verify`. Verification costs 128,000 gas plus the calldata of the whole encoding. `configurableAccountSimulation` approvals accept `keyType: "slhDsa128"` (alias `"slhDsa"`) for gas estimation. A top-level `keyType` of SLH-DSA estimates a standalone SLH-DSA sender.
