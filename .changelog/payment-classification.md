---
tempo-primitives: minor
tempo-hardfork: minor
tempo-chainspec: minor
---

Added a borrowed `is_payment_v3` classifier so mutable execution environments use the same payment rules as signed envelopes without caching eligibility.

Added T16 and T17 fork definitions and TIP-1174 cold storage and account read prices at T17 on `TempoHardfork`.
