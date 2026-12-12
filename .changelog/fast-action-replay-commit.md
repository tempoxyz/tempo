---
tempo-precompiles: patch
tempo-evm: patch
---

Cached `NonceManager::expiring_nonce_ring` storage slots and deduplicated `expiring_nonce_seen` slot hashing, and optimized `StorageActionReplay` commit with fast empty-extension `AccountRead` checks, a per-transaction `StorageCacheCursor`, `AccountInfo` cloning without bytecode `Arc` churn, and single `validate_tx` commits.
