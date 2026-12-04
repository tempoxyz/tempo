---
name: tempo-rust-style
description: Irreducible Rust and protocol judgment calls enforced in review on tempo, zones, and reth. Use when writing, refactoring, or reviewing Rust before opening or updating a PR.
---

# Tempo Rust Style

Mechanically enforceable rules live in `Cargo.toml`, `clippy.toml`, `deny.toml`, `.github/workflows/lint.yml`, and `scripts/check_rust_style_diff.py`. Follow these judgment calls that automated checks cannot catch.

## Scope & minimalism

- Change only what the task needs: no drive-by fixes, renames, or unrelated churn. Before pushing, read the full diff and revert every hunk the PR description doesn't explain.
- Refactors keep behavior identical (ordering, gas, errors, file semantics); call out intentional behavior changes in the PR description.
- No helper, wrapper, trait, enum, or type alias with a single call site (except a type alias replacing `clippy::type_complexity`). Inline it. Don't add `foo_with_x` forwarding to `foo`—generalize `foo`.
- Add code only with a caller in the same PR (no speculative `pub` items, flags, config knobs, generics, or test-only indirection).
- No caches, interior mutability, or format versioning without a measured need; bump version constants when persisted/serialized shapes change.
- Don't re-check invariants already enforced upstream; state where they are enforced in a one-line comment.
- When removing something, delete everything it leaves behind (always-`None` fields, dead variants, unused deps, stale docs).

## Reuse, types & errors

- Search the workspace and alloy/reth/revm/commonware before writing helpers. Prefer upstream APIs (`B256::from(U256)`, `Address::into_word()`, `Log::topic0()`, `Signature::as_bytes()`, `alloy_rlp::decode_exact`, `abi_decode_validate`, `sol!`, `reth_codecs::Compact`, `RetryBackoffLayer`).
- Import constants (addresses, slots, chain IDs, fork params) from the owning crate; derive storage slots from `sol!` or `#[contract]` bindings.
- Make invalid states unrepresentable: put variant-specific data in enum variants rather than correlated `bool`/`Option` fields, avoid sentinel `0` values, use `NonZero*` on config fields, and reject trailing bytes/unknown fields on decode.
- Match the crate's existing error conventions (use `thiserror` where already a crate dependency, or `core::error::Error` on lightweight `no_std` crates without adding new dependencies). Preserve source errors via `#[from]`/`#[source]`; never stringify errors early.
- With `eyre`, add `.wrap_err("...")` at boundaries. Never swallow fallible results with `.ok()` or `let _ =`; don't log an error you also return or continue after an unrecoverable fault.
- For gas and index math, use `checked_*` and return an error, never `saturating_*`. Use `try_from` unless truncation is impossible.

## Tests, async & observability

- Every new branch, guard, error path, and access check gets a test asserting the exact error or revert selector, and asserting the property under test (not just convergence).
- Table-drive independent cases (<= ~4 inputs) with `test-case` (`#[test_case(..)]`, `#[test_matrix(..)]`) when already a crate dev-dependency; keep loops for shared-state steps or expensive node setup.
- Bound every wait, sleep, network await, queue, and retained map; race waits against the shutdown token and spawn tasks on the node's task executor.
- Put `#[instrument(skip_all, err)]` on fallible async functions; log `error!` for local faults, `warn!` for peer/external faults, and never `info!` in poll loops. Add metrics to new slow/network paths.

## Tempo hardforks, precompiles & Zones

- **Hardforks**: Gate any state-transition change (precompile output, errors, gas, syscalls, bytecode) behind the next unreleased hardfork—never change active fork behavior. Put fork-dependent values on `TempoHardfork` methods, check activation via chainspec (`is_tN_active_at`), and keep pre-fork tests intact while adding new-fork tests.
- **Precompiles**: Access state through `StorageCtx` (`.read()`, `mapping_slot`) and emit events via `self.emit_event()`. Use `TempoPrecompileError::Fatal` only for invariant violations; user-triggerable failures revert. Keep TIPs as prose requirements without implementation code.
- **Zones**: Zones launched after T6 and have no hardforks of their own—never gate zone code or tests on a fork or pass `spec` through helpers. Reuse tempo-exported constants, ABIs, and helpers.
