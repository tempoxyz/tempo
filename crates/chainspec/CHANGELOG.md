# Changelog

## `tempo-chainspec@2.0.0`

### Major Changes

- Scheduled T15 activation on Moderato for 7 January 2027 at 15:00 UTC and mainnet for 12 January 2027 at 15:00 UTC. Updated public hardfork timestamp lookups to return the scheduled times. (by Jennifer, [#10081](https://github.com/tempoxyz/tempo/pull/10081))

### Patch Changes

- Added the T15 zone prover image to `zone_verifier::APPROVED_PCRS`. (by Tanishk Goyal, [#10091](https://github.com/tempoxyz/tempo/pull/10091))
- The T15 ZonePortal returns plain withdrawals to `ReceivePolicyGuard` to the zone without waiting for withdrawal capacity. (by @Rjected, [#9948](https://github.com/tempoxyz/tempo/pull/9948))

## `tempo-chainspec@1.18.0`

### Patch Changes

- Raised the minimum `alloy-primitives`, `alloy-sol-types` and `alloy-json-abi` to 1.8.1 ([#9972](https://github.com/tempoxyz/tempo/pull/9972)). (by @0xrusowsky, [#10054](https://github.com/tempoxyz/tempo/pull/10054))
- Added the TIP-1196 symmetric encrypted deposit bindings: `ZonePortal.depositSymmetric`, the `SymmetricDepositMade` event, the `SymmetricDeposit` queue entry, and the T15 `advanceTempo` overload that carries sequencer `SymmetricOpening`s. The legacy overload's bindings are renamed from `IZoneInbox::advanceTempoCall` to `IZoneInbox::advanceTempo_0Call` (and the `IZoneInboxCalls::advanceTempo` variant to `advanceTempo_0`). The dev genesis that embeds the T15 `ZonePortal` runtime is regenerated. (by @Rjected, [#9861](https://github.com/tempoxyz/tempo/pull/9861))

## `tempo-chainspec@1.17.0`

### Minor Changes

- Added `tempo_chainspec::is_valid_native_account`. (by @joshieDo, [#8741](https://github.com/tempoxyz/tempo/pull/8741))
- Moved EVM execution from revm and alloy-evm to evm2 and removed the `tempo-revm` crate. `tempo-hardfork`, `tempo-primitives` and `tempo-chainspec` expose evm2 types behind their `evm` features in place of their revm and alloy-evm equivalents. `tempo-alloy` drops its `revm` feature and `TempoTransactionRequest::try_into_tempo_tx_env`; its `reth` feature now converts requests into evm2 transaction environments. (by Arsenii Kulikov, [#7871](https://github.com/tempoxyz/tempo/pull/7871))
- Scheduled T13 activation on Moderato for 29 October 2026 at 15:00 UTC and mainnet for 3 November 2026 at 15:00 UTC. Updated public hardfork timestamp lookups to return the scheduled times. (by @decofe, [#8480](https://github.com/tempoxyz/tempo/pull/8480))
- Scheduled T14 activation on Moderato for 24 November 2026 at 15:00 UTC and mainnet for 8 December 2026 at 15:00 UTC. Updated public hardfork timestamp lookups to return the scheduled times. (by Jennifer, [#9413](https://github.com/tempoxyz/tempo/pull/9413))
- Adds `zone_verifier::PcrPolicy`, which a custom chain sets in its `zoneVerifier` genesis config field and `TempoChainSpec::zone_verifier_pcrs` exposes, defaulting to the compiled-in `APPROVED_PCRS`, and `TempoChainSpec::try_from_genesis`, which fails on an invalid field. (by @0xrusowsky, [#9750](https://github.com/tempoxyz/tempo/pull/9750))

### Patch Changes

- The T15 `ZonePortal` runtime's `calculateDepositFee()` returns the operational fee alone inside a withdrawal callback whose premium-exempt deposit is still unused, matching what that deposit is charged. The T15 runtime and the dev genesis that embeds it are regenerated. (by @0xrusowsky, [#9514](https://github.com/tempoxyz/tempo/pull/9514))
- Added portal transfer opt-in controls, contract bindings, and the T15 portal runtime. Updated development genesis bytecode and hardened zone transfer admission checks. The opt-in controls (`transfersEnabled`, `setTransfersEnabled`, `TransfersEnabledUpdated`) were removed again before this release ([#9752](https://github.com/tempoxyz/tempo/pull/9752)). (by @adityapk00, [#8549](https://github.com/tempoxyz/tempo/pull/8549))
- Moved function-local `use`s to module scope. No public API or behavior changes. (by @joshieDo, [#8920](https://github.com/tempoxyz/tempo/pull/8920))
- Added the `T15` hardfork with no public-network activation; dev and test genesis activate it at genesis. (by Alexey Shekhirin, [#8706](https://github.com/tempoxyz/tempo/pull/8706))
- Added the `T16` hardfork with no public-network activation; dev and test genesis activate it at genesis. (by Alexey Shekhirin, [#8706](https://github.com/tempoxyz/tempo/pull/8706))
- Added `IZoneIdentity` bindings and `ZONE_IDENTITY_ADDRESS` for the T15 ZoneIdentity predeploy, and `setIdentityConfig` and `IdentityConfigUpdated` to `IZonePortal`. The T15 `ZonePortal` runtime, and the dev genesis that embeds it, store the ZoneIdentity registrar and enforcement flag. (by Arsenii Kulikov, [#9432](https://github.com/tempoxyz/tempo/pull/9432))
- Added `isIdentityEnforced()` to the T15 `ZonePortal`. The T15 runtime and the dev genesis that embeds it are regenerated. (by Arsenii Kulikov, [#9855](https://github.com/tempoxyz/tempo/pull/9855))
- The T15 `ZonePortal` bounces a plain withdrawal whose recipient the token's transfer policy or receive policy blocks instead of queuing it, and returns a queued one at the head without waiting for capacity. The T15 runtime and the dev genesis that embeds it are regenerated. (by @Rjected, [#9864](https://github.com/tempoxyz/tempo/pull/9864))
- `ZonePortal.retireAddressVersionsBelow` now reverts once the `AccessPolicy` abdication takes effect, as TIP-1094 specifies. The T15 runtime and the dev genesis that embeds it are regenerated. (by @Rjected, [#9865](https://github.com/tempoxyz/tempo/pull/9865))

## `tempo-chainspec@1.16.0`

_Tagged but not published to crates.io; these changes first shipped in `1.17.0`._

### Minor Changes

- Add `TempoHardfork::genesis_key`, derive `TempoGenesisInfo` fork fields from the hardfork list, and add reusable `--hardfork`/`--<fork>-time` genesis generator arguments (`tempo_chainspec::cli::TempoHardforkArgs`). (by @rakita, [#7902](https://github.com/tempoxyz/tempo/pull/7902))
- Add T14 hardfork support with a configurable `t14Time` genesis activation timestamp. T14 remains unscheduled on mainnet and Moderato. (by @rakita, [#7902](https://github.com/tempoxyz/tempo/pull/7902))

## `tempo-chainspec@1.11.0`

### Minor Changes

- Added the T10 hardfork and moved TIP-1091 activation (ZoneFactory precompile and shared Zone runtime installation) from T9 to T10, so the ZonePortal runtime can still change after the audit without reopening T9. (by @HamdiAllam, [#7244](https://github.com/tempoxyz/tempo/pull/7244))
- Implemented TIP-1091 with a native permissioned ZoneFactory, deterministic ZonePortal proxy accounts, and owner-managed runtimes copied from verified source deployments. Activates at T10. (by @HamdiAllam, [#7244](https://github.com/tempoxyz/tempo/pull/7244))

### Patch Changes

- Added the canonical EIP-2935 history storage account to the built-in development genesis. (by @HamdiAllam, [#7244](https://github.com/tempoxyz/tempo/pull/7244))

## `tempo-chainspec@1.10.1`

_Tagged but not published to crates.io; these changes first shipped in `1.11.0`._

## `tempo-chainspec@1.10.0`

_Tagged but not published to crates.io; these changes first shipped in `1.11.0`._

### Minor Changes

- Bump the Tempo SDK crate set to the `1.10` minor release. (by @DerekCofausper, [#6610](https://github.com/tempoxyz/tempo/pull/6610))

## `tempo-chainspec@1.9.1`

_Tagged but not published to crates.io; these changes first shipped in `1.11.0`._

## `tempo-chainspec@1.9.0`

_Tagged but not published to crates.io; these changes first shipped in `1.11.0`._

### Minor Changes

- Extracts Tempo hardfork definitions and activation schedules into a new `tempo-hardfork` crate for SDK reuse without chainspec dependencies.
- Updates `tempo-alloy` to depend on and re-export `tempo-hardfork` instead of `tempo-chainspec`. (by @DerekCofausper, [#6480](https://github.com/tempoxyz/tempo/pull/6480))

## `tempo-chainspec@1.8.2`

### Patch Changes

- Release tempo-chainspec with the SDK crate set. (by @DerekCofausper, [#5640](https://github.com/tempoxyz/tempo/pull/5640))

