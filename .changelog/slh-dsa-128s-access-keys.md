---
tempo-primitives: minor
tempo-alloy: minor
---

Added TIP-1190 SLH-DSA-SHAKE-128s access keys from T15. A key of type `SlhDsa128` (keychain `SignatureType` 4) is granted inline or with `authorizeKey`, and signs Keychain V2 transactions over `0x04 || S || user_address` under `tempo:keychain:tx:v1` and `verifyKeychain` messages over `0x04 || hash || account` under `tempo:keychain:message:v1`; its key id is the SLH-DSA address. A V1 keychain signature still rejects SLH-DSA. Configurable delegates' SLH-DSA owner approvals sign `tempo:configurable-account:keychain:v1` and `tempo:configurable-account:keychain-message:v1` payloads that also bind the delegate account and version. Key authorizations accept a standalone SLH-DSA root signature over the authorization's unsigned RLP under `tempo:key-auth:v1`, and SLH-DSA owner approvals of a configurable grant under `tempo:configurable-account:key-auth:v1`. Before T15 every SLH-DSA access-key form is rejected with `SlhDsaInactive`. Gas estimation models an SLH-DSA access key under a Keychain V2 signature.
