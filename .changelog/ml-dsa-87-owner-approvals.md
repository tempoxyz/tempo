---
tempo-primitives: minor
tempo-alloy: minor
---

Added TIP-1193 ML-DSA-87 (FIPS 204) signatures from T16: signature type `0x0a` (`PrimitiveSignature::MlDsa87`, `0x0a || public_key || signature`, 7,220 bytes), accepted wherever TIP-1190's SLH-DSA `0x06` is: a configurable account owner approval, a standalone transaction signature and an `ISignatureVerifier.recover`/`verify` signature. The address is `last20(SHAKE256("tempo:ml-dsa-87:address:v1" || public_key, 256))`. Signatures are pure-mode ML-DSA over `SHA-512(X)` of TIP-1190's role payload `X` under that role's context (`SlhDsaPayload::ml_dsa_message`); hedged and deterministic signatures both verify. Verification costs 150,000 gas plus the calldata of the whole encoding. `SignatureType::MlDsa87 = 5` (not yet an access key type), `keyType: "mlDsa87"` for gas estimation, and `tempo_alloy::accounts::TempoMlDsa87Signer` signs transactions, messages and owner approvals. `has_slh_dsa_approval`, `TempoSignature::is_slh_dsa` and `InvalidSlhDsaSignatureLength` are renamed `has_post_quantum_approval`, `TempoSignature::is_post_quantum` and `InvalidPostQuantumSignatureLength`.
