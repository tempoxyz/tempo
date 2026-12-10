---
tempo-contracts: minor
---

Added the TIP-1196 symmetric encrypted deposit bindings: `ZonePortal.depositSymmetric`, the `SymmetricDepositMade` event, the `SymmetricDeposit` queue entry, and the T16 `advanceTempo` overload that carries sequencer `SymmetricOpening`s. The pre-T16 overload's bindings are renamed from `IZoneInbox::advanceTempoCall` to `IZoneInbox::advanceTempo_0Call` (and the `IZoneInboxCalls::advanceTempo` variant to `advanceTempo_0`).
