---
tempo-primitives: minor
---

Added `AASigned::has_slh_dsa_signature`, a structural check for whether an SLH-DSA signature signs a transaction (a standalone SLH-DSA sender or an SLH-DSA owner approval), so callers can reject it before T15 without verifying it.
