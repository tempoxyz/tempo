---
tempo-contracts: minor
---

Removed `transfersEnabled`, `setTransfersEnabled` and the `TransfersEnabledUpdated` event from the `ZonePortal` bindings and updated the T15 `ZonePortal` runtime to match. Zone TIP-20 transfers are admitted only while the portal enforces ZoneIdentity, and org edges decide which go through.
