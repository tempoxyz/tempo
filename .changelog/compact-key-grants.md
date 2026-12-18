---
tempo-primitives: patch
---

Transaction envelopes reserve only a pointer for an optional signed key authorization. The in-memory size estimate includes the grant allocation when present; transaction encodings are unchanged.
