---
tempo-chainspec: major
---

Resolved the zone verifier PCRs in `TempoChainSpec`, which now always holds an `Arc<PcrPolicy>` and defaults to `APPROVED_PCRS`. Remote prover authentication matches whole PCR0-2 triples, policies skip trailing entries for unknown hardforks, and an invalid `zoneVerifier` genesis field is an error instead of a panic.
