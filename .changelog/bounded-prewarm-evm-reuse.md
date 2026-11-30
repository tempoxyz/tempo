---
tempo-evm: patch
tempo-payload-builder: patch
---

Bounded parallel payload prewarming workers to at most 12 long-lived scoped tasks with in-place `TempoEvm` reuse across blocks, eliminating multi-core `madvise` allocator contention, and automatically enabled prewarming when `--builder.parallel` is set.
