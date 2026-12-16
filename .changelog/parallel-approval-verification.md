---
tempo-primitives: minor
tempo-alloy: patch
tempo-chainspec: patch
---

Added the `rayon` feature and `with_parallel_slh_dsa_verification`, which recovers a configurable account signature's owner approvals in parallel on the current rayon pool. Block import uses it; the pool and RPC keep verifying serially. Updated the reth dependencies to a revision whose engine converts small blocks in parallel when their reported signature recovery cost is high.
