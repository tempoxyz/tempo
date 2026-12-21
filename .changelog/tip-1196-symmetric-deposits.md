---
tempo-contracts: minor
tempo-chainspec: patch
---

Added the TIP-1196 symmetric encrypted deposit bindings: `ZonePortal.depositSymmetric`, the `SymmetricDepositMade` event, the `SymmetricDeposit` queue entry, and the T15 `advanceTempo` overload that carries sequencer `SymmetricOpening`s. The legacy overload's bindings are renamed from `IZoneInbox::advanceTempoCall` to `IZoneInbox::advanceTempo_0Call` (and the `IZoneInboxCalls::advanceTempo` variant to `advanceTempo_0`). The dev genesis that embeds the T15 `ZonePortal` runtime is regenerated.
