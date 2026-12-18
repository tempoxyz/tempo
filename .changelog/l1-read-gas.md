---
tempo-hardfork: minor
---

Renamed `constants::gas::L1_COMMITMENT_READ_GAS` to `L1_READ_GAS`. The 10,000 gas zone surcharge for cold L1 reads now also covers metered L1 storage reads in zone precompiles from T16, in addition to account configuration commitment reads from T14 (TIP-1154).
