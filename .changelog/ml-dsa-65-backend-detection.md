---
tempo-primitives: patch
---

Added `MlDsa65Backend` (std only), which reports the aws-lc ML-DSA-65 code path selected on the current CPU (`X86_64Avx2`, `Aarch64Neon` or `PortableC`) and whether that path is supported.
