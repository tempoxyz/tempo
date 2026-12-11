---
tempo-contracts: patch
tempo-chainspec: patch
---

`ZonePortal.retireAddressVersionsBelow` now reverts once the `AccessPolicy` abdication takes effect, as TIP-1094 specifies. The T15 runtime and the dev genesis that embeds it are regenerated.
