---
tempo-primitives: patch
---

Enabled the `ml-dsa` `alloc` feature so the no_std ML-DSA-65 verifier keeps its key state on the heap, cutting its stack use from about 190 KiB to about 80 KiB.
