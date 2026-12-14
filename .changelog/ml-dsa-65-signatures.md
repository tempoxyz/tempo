---
tempo-primitives: minor
tempo-alloy: minor
tempo-contracts: minor
---

Added TIP-1193 ML-DSA-65 signatures from T15: signature type `0x0a` (`PrimitiveSignature::MlDsa65`, `0x0a || public_key || signature`, 5,262 bytes) and keychain `SignatureType::MlDsa65` (5). ML-DSA-65 is accepted wherever SLH-DSA is (standalone sender, configurable account owner approval, Keychain V2 access key, key authorization root, `ISignatureVerifier`, payment-channel vouchers), and like SLH-DSA never in a V1 keychain signature. From T15 both SLH-DSA and ML-DSA keys also sign 7702 authorizations (`tempo_authorization_list`), whose SLH-DSA entries count toward the builder's per-block SLH-DSA cap. The owner is `last20(SHAKE256("tempo:ml-dsa-65:address:v1" || public_key, 256))`; signatures are pure-mode FIPS 204 with an empty context over the same 32-byte digest a classical signature signs in that role. Verification costs 40,000 gas plus the calldata of the whole encoding. `SignatureType::is_active_at` now decides whether a signature type is valid at a hardfork; `ConfigurableAccountError::SlhDsaInactive` is renamed `InactiveSignatureType`; `ConfigurableAccountSignatureError::OwnerSignatureTooLarge` and `InvalidSlhDsaSignatureLength` are removed, as primitive signature decoding already bounds every owner approval. `configurableAccountSimulation` approvals accept `keyType: "mlDsa65"`.
