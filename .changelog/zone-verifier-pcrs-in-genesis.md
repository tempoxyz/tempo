---
tempo-chainspec: minor
---

Adds `zone_verifier::PcrPolicy`, which a custom chain sets in its `zoneVerifier` genesis config field and `TempoChainSpec::zone_verifier_pcrs` exposes, defaulting to the compiled-in `APPROVED_PCRS`, and `TempoChainSpec::try_from_genesis`, which fails on an invalid field.
