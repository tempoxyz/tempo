---
tempo-contracts: patch
tempo-chainspec: patch
---

The T15 `ZonePortal` bounces a plain withdrawal whose recipient the token's transfer policy or receive policy blocks instead of queuing it, and returns a queued one at the head without waiting for capacity. The T15 runtime and the dev genesis that embeds it are regenerated.
