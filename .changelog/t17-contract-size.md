---
tempo-hardfork: minor
---

Raise the maximum contract code size to 256 KiB and the maximum initcode size to 512 KiB starting at T17.

Transaction-pool admission remains subject to `--txpool.max-tx-input-bytes` (128 KiB by default, including the transaction envelope), which is lower than the T17 consensus initcode limit.
