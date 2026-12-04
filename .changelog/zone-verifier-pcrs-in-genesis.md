---
tempo-chainspec: minor
tempo-alloy: minor
---

Adds `zone_verifier::PcrPolicy` (with `Serialize`/`Deserialize` and `validate_for_chain`), which a custom chain sets in its `zoneVerifier` genesis config field and `TempoChainSpec::zone_verifier_pcrs` exposes (defaulting to the compiled-in `APPROVED_PCRS`), `TempoChainSpec::try_from_genesis`, which fails on an invalid field, and `TempoProviderExt::get_zone_verifier_pcrs` for `tempo_zoneVerifierPcrs`.
