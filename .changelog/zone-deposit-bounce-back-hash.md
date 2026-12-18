---
tempo-contracts: minor
tempo-chainspec: patch
---

Breaking binding changes in `tempo-contracts`:

- `ZonePortal::DepositBounceBack` and `DepositBounceBackPending` are bound as `_0` (existing events) and `_1` (T16 events with an indexed `depositHash`).
- `IZoneInbox::DepositFailed` binds the T16 event with `to` and a `DepositFailureReason`, and `IZoneInbox::WithdrawalBounceBackPending` the T16 event with an indexed `fallbackNonce`. The earlier events are `LegacyDepositFailed` and `LegacyWithdrawalBounceBackPending`.
- `Deposit::failed_event` takes the recipient and a `DepositFailureReason` and returns `DepositFailed`, and `WithdrawalBounceBackDeposit::withdrawal_bounce_back_pending_event` returns `WithdrawalBounceBackPending`, instead of `ZoneInboxEvent`. `legacy_failed_event` and `legacy_withdrawal_bounce_back_pending_event` return the earlier events.

Added the TIP-1201 T16 `ZonePortal` runtime (`T16_ZONE_PORTAL_RUNTIME`, `t16_zone_factory_state`) the portal's `CallbackReturn` event, and the outbox's `DepositBounceBackRequested` event. The dev genesis embeds the T16 portal runtime.
