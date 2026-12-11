---
tempo-primitives: minor
tempo-alloy: minor
---

Added TIP-1190 SLH-DSA-SHAKE-128s access keys from T15. A key of type `SlhDsa128` (keychain `SignatureType` 4) is granted inline or with `authorizeKey`, and signs the same digest a classical key signs: Keychain V2 transactions over `keccak256(0x04 || S || user_address)` and `verifyKeychain` messages over `keccak256(0x04 || hash || account)`; its key id is the SLH-DSA address. A V1 keychain signature still rejects SLH-DSA. Configurable delegates' SLH-DSA owner approvals sign the configurable account digest of the same keychain hash, and key authorizations accept a standalone SLH-DSA root signature, or SLH-DSA owner approvals of a configurable grant, over the authorization's signature hash. Before T15 every SLH-DSA access-key form is rejected with `InactiveSignatureType`. Gas estimation models an SLH-DSA access key under a Keychain V2 signature.
