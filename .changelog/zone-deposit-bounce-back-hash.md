---
tempo-contracts: minor
tempo-chainspec: patch
---

Added the TIP-1201 T16 zone bindings and the T16 `ZonePortal` runtime (`T16_ZONE_PORTAL_RUNTIME`, `t16_zone_factory_state`). The `DepositBounceBack` and `DepositBounceBackPending` portal events gain an indexed `depositHash` and are bound as `_0` (existing) and `_1` (T16). In the zone inbox, `DepositFailed` now binds the T16 event with `to` and a `DepositFailureReason`, and `WithdrawalBounceBackPending` the T16 event with `fallbackNonce`; the earlier events are `LegacyDepositFailed` and `LegacyWithdrawalBounceBackPending`, and `Deposit::failed_event` and `withdrawal_bounce_back_pending_event` return the T16 events. The outbox gains the `DepositBounceBackRequested` event and an `enqueueDepositBounceBack` overload with `depositHash`, so its calls are now `enqueueDepositBounceBack_0Call` and `enqueueDepositBounceBack_1Call`. The dev genesis embeds the T16 portal runtime. The portal's `DepositMade` and `VirtualDepositMade` bindings name their first field `depositHash` instead of `newCurrentDepositQueueHash`; topic0 and log encoding are unchanged.
