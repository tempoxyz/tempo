# Publishing Crates

Publishes `tempo-hardfork`, `tempo-contracts`, `tempo-primitives`, `tempo-chainspec`, and `tempo-alloy` to crates.io with all reth-specific code and dependencies removed.

## Usage

```bash
./scripts/publish-crates.sh                # dry-run (default)
./scripts/publish-crates.sh --publish      # actually publish
./scripts/publish-crates.sh --semver-check # dry-run + check for breaking changes
./scripts/publish-crates.sh --prepare DIR  # leave the verified, sanitized workspace in DIR (new or empty, outside git)
```

## Architecture

All Reth-specific code in `tempo-primitives` lives in `crates/primitives/src/reth_compat/`, gated behind `#[cfg(feature = "reth")]`. This creates a clean deletion boundary — the publish script deletes that directory, strips remaining `cfg_attr` annotations from struct definitions, sanitizes `Cargo.toml` files, and publishes.

In `tempo-alloy`, reth-specific code lives in `rpc/reth_compat.rs`, gated behind `#[cfg(feature = "reth")]`. The publish script deletes `reth_compat.rs`, removes the cfg-gated `mod reth_compat;` declaration from `rpc/mod.rs`, strips reth/internal dependencies from `Cargo.toml`, and publishes.

## Pipeline

1. copy to tmpdir
2. delete reth_compat modules (primitives dir + alloy file)
3. sanitize_source.py ── strip reth/tempo cfg attrs from .rs files
4. sanitize_toml.py ──── strip reth deps/features from Cargo.toml
5. cargo check + cargo check --all-features
6. pre-resolve validation ── grep for forbidden leftovers while workspace/path markers are still visible
7. sanitize_toml.py resolve_deps ── replace workspace refs with versions
8. post-resolve validation ── no workspace/path/git refs remain
9. final cargo check + cargo check --all-features (on resolved manifests)
10. cargo publish --dry-run (preflight all published crates)
11. cargo-semver-checks against last published version (`--semver-check` only)
12. cargo publish (hardfork → contracts → primitives → chainspec → alloy, with retry; `--publish` only)

NOTE: the working tree is never modified — all mutations happen on temp copies.

## Scripts

### `publish-crates.sh`

Orchestrator. Copies the published crates to a temp directory, runs the sanitization pipeline, verifies compilation, validates invariants, and publishes in dependency order.

**Pre-resolve validation** (while workspace/path markers still visible):
- No `reth-*` dependencies in any published manifest
- No internal path-only workspace crates (dynamically discovered from workspace root)
- No forbidden feature definitions (`reth`, `reth-codec`, `serde-bincode-compat`, `rpc`)
- No reth-gated `cfg` attrs in `tempo-primitives` source
- No reth-gated `cfg` attrs in `tempo-alloy` source

**Post-resolve validation** (after concrete versions replace workspace refs):
- No `workspace = true`, `path =`, or `git =` in any published `Cargo.toml`

**Publish behavior:**
- Preflight: runs `cargo publish --dry-run` for all published crates before any real publish
- Publishes in dependency order (hardfork → contracts → primitives → chainspec → alloy)
- Skips already-published crates (detects "already exists" from crates.io)
- Retry: 10 attempts × 15s backoff to handle crates.io indexing delays

### `sanitize_source.py`

Strips reth/node-specific code from `.rs` files using two strategies:

- **Directory-wide scan** for `cfg_attr` patterns — walks all `.rs` files under `src/` and strips matching attributes wherever they appear. No hardcoded file lists; adding a new struct with reth derives requires no script update. Pre-scans to count expected matches, then asserts exact deletion counts post-mutation.
- **Simple line deletion** for alloy — removes the cfg-gated `mod reth_compat;` declaration from `rpc/mod.rs` (the file itself is already deleted by the shell script).

**`tempo-primitives` edits:**
- Removes `#[cfg(feature = "reth")] mod reth_compat;` and `pub use reth_compat::TempoReceipt;` from `lib.rs`
- Removes `#[cfg(not(feature = "reth"))]` gate from the `TempoReceipt` type alias in `lib.rs`
- Removes `#[cfg_attr(feature = "reth-codec", derive(reth_codecs::Compact))]` from any file
- Removes `#[cfg_attr(test, reth_codecs::add_arbitrary_tests(...))]` from any file (single- and multi-line)
- Removes `#[cfg(feature = "rpc")]` impl blocks from `envelope.rs`

**`tempo-alloy` edits:**
- Deletes the cfg-gated `mod reth_compat;` declaration from `rpc/mod.rs` (file already deleted by shell script)

### `sanitize_toml.py`

Transforms `Cargo.toml` files. Uses depth-aware brace/bracket tracking for robust multi-line dependency and feature block handling. String-aware comment stripping to avoid corrupting lines with `#` in quoted values. Seven actions:

**`sanitize_base <toml> <version> [ws_toml]`** — Resolves inherited workspace package metadata to concrete values read from the workspace root `Cargo.toml`. Removes `[lints]` section and `publish.workspace = true`.

**`sanitize_primitives <toml>`** — Removes reth-specific content from `tempo-primitives` manifest:
- Feature blocks: `reth`, `reth-codec`, `serde-bincode-compat`, `rpc`
- Dependencies: `reth-*`, `modular-bitfield`, `alloy-rpc-types-eth`, `alloy-network` (including dot-notation like `reth-codecs.workspace = true`)
- Auto-strips orphaned feature entries (`"dep?/feature"`, `"dep/feature"`, `"dep:dep"`) referencing any removed dependency — no manual regex needed when adding new reth-gated deps

**`sanitize_alloy <toml> <ws_toml>`** — Removes reth/internal content from `tempo-alloy` manifest:
- Dependencies: `reth-*`, all internal path-only workspace crates (dynamically discovered from workspace root, except published SDK crates)
- Strips `"rpc"` from `tempo-primitives` features (the `rpc` feature is stripped from primitives during publish)

**`resolve_deps <toml> <ws_toml>`** — Replaces `workspace = true` references with concrete versions parsed from the workspace root. Preserves `default-features = false` (from both workspace and local specs), `features`, `optional`, and `package` flags. Uses depth-aware multi-line collection. Fails immediately if a dep has no version (git-only or missing).

**`gen_workspace <ws_toml> <out_toml> [crate1,crate2,...]`** — Generates a temporary workspace `Cargo.toml` for the compilation check step. Dynamically discovers internal path-only crates from the workspace root (no hardcoded list) and filters them out along with `reth-*` deps. Re-adds the specified publish crates as local path overrides and preserves workspace package metadata for inherited package fields.

**`link_local <toml> name=path[,name=path...]`** — Adds `path = "<dir>"` to the listed sibling dependencies (`--prepare` only), on key lines in dependency tables only, so `cargo-publish` orders the crates by their dependencies. `cargo publish` strips the paths when packaging.

**`get_version <ws_toml>`** — Prints the workspace package version to stdout. Used by `publish-crates.sh` to avoid duplicating version extraction logic.

## CI Workflows

### `publish-check.yml`

Runs the dry-run pipeline (`publish-crates.sh`) on every PR touching the published crates or scripts. Catches sanitization regressions before merge.

### `semver-check.yml`

Runs `publish-crates.sh --semver-check` on PRs touching published crates. Sanitizes the crates, then runs `cargo-semver-checks` against the last published version on crates.io. Fails the PR if breaking changes are detected without an appropriate version bump. Skips crates that haven't been published yet.

### `changelog.yml`

Uses `wevm/changelogs/check` to comment on PRs with changelog status. If no changelog entry exists, generates one using AI (Amp) and pre-fills the "Add changelog" link. Changelog entries are staged in `.changelog/`.

### `release-pr.yml`

Triggered on push to `main`. Uses `wevm/changelogs` to create/update a "Version Packages" RC PR with version bumps and changelog updates when pending changelogs exist.

### `publish.yml`

Triggered when the RC PR (from `changelog-release/*` branch) is merged. The `verify` job runs `publish-crates.sh --prepare` and a `cargo-publish` dry run on the sanitized workspace, then uploads it as an artifact. The `publish` job, in the `crates-io` environment, uploads that workspace with `tempoxyz/gh-actions/actions/cargo-publish` (`verify: false`) using crates.io trusted publishing, building nothing. `wevm/changelogs` handles versioning only.

The dry run leaves out crates whose version is already on crates.io (the publish job skips them too), so the crates that depend on them are built against the crates.io versions. The `verify` job finds them with `cargo-publish`'s own plan step, the same registry check the `publish` job runs, so the two jobs agree on which crates are skipped. The artifact is kept for 7 days: approve or re-run the `publish` job within that time, or re-run the whole workflow afterwards. The `publish` job waits 30 seconds between crates so each upload reaches the index before the next crate needs it; if a crate still fails, re-run the job, which skips the crates already published.
