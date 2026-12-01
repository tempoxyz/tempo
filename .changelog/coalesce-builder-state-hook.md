---
tempo-evm: patch
---

Coalesce per-transaction state updates in batches before forwarding to the background sparse-trie state-root task on both payload builder and validator block execution.
