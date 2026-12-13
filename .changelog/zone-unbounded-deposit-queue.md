---
tempo-contracts: minor
---

Updated the T15 `ZonePortal` runtime and bindings for the TIP-1171 unbounded deposit queue. Replaced `MAX_UNPROCESSED_DEPOSITS` with `DEPOSITS_PER_BUCKET`, added the checkpoint getters, the `DEPOSIT_GAS_FLOOR` getter and the `DepositGasFloorNotMet` error: from T15 each deposit consumes at least 900,000 gas, burning the shortfall in a self-`staticcall` to the new `burnForwardedGas` function, which halts and consumes the gas it is forwarded.
