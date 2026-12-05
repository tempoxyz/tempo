# Tempo

Tempo is a blockchain node built on [Reth SDK](https://github.com/paradigmxyz/reth).

## Rust style

Before writing, changing, or reviewing Rust, load the `tempo-rust-style` skill ([`.agents/skills/tempo-rust-style/SKILL.md`](.agents/skills/tempo-rust-style/SKILL.md)).

## GitHub access

Do not use a personal `gh` login or a static token. Run every `gh` command and every authenticated `git` command
with a short-lived token from [`sts`](https://github.com/tempoxyz/sts):

```sh
sts gh -r tempoxyz/tempo -p dev-boxes exec sh -c 'GH_TOKEN=$STS_TOKEN git -c credential.helper= -c credential.helper="!gh auth git-credential" push https://github.com/tempoxyz/tempo.git HEAD'
sts gh -r tempoxyz/tempo -p dev-boxes exec sh -c 'GH_TOKEN=$STS_TOKEN gh pr create --fill --head "$(git branch --show-current)"'
```

`git` does not read `GH_TOKEN` by itself: always push to the HTTPS URL with the credential helper as above, which
clears every other configured helper so a personal credential is never used. Never push through an SSH remote.

`sts` uses the Tailscale identity of the dev box. The policy `.github/sts/dev-boxes.sts.yaml` lists the boxes that
can get a token. The token can push branches and write pull requests. When the command exits, `sts` revokes the
token. To run other `gh pr` or `git` commands, replace the command inside `sh -c`. If `sts` refuses the request, run
`sts whoami` and give the output to the user.

Pull requests opened this way are authored and pushed by `tempo-github-sts[bot]`, so Voight-Kampff requires one
approval more than usual: at least one from someone other than the person whose agent opened it.

## Pull Requests

- Format Rust code with `cargo +nightly fmt`.
- Never write `.changelog/` entries for crates that are not published on crates.io. Only the crates with `publish = true` are published: `tempo-alloy`, `tempo-primitives`, `tempo-chainspec`, `tempo-contracts` and `tempo-hardfork`. Skip test-only, docs-only and internal changes too.
- New crates are unpublished by default (`publish.workspace = true`). Add each new crate to `ignore` in `.changelog/config.toml`.

## TIPs (Tempo Improvement Proposals)

When creating a new TIP:

- Run `./scripts/setup-hooks.sh` once per clone so Git runs the TIP naming hook.
- Branch: `tip/XXXX` where `XXXX` is the next available TIP number (check `tips/` directory and existing branches).
- File: `tips/tip-XXXX.md` matching the branch number.
- Follow the template in `tips/tip_template.md`.
- Follow the process and quality gates in `tips/tip-0000.md`.

### Titles

Use [Conventional Commits](https://www.conventionalcommits.org/) with an optional scope:

```
<type>(<scope>): <short description>
```

**Types**: `feat`, `fix`, `perf`, `refactor`, `docs`, `test`, `chore`

**Scope** (optional): crate or area, e.g. `evm`, `consensus`, `rpc`, `tip-1017`

Examples:
- `fix(rpc): correct gas estimation for TIP-20 transfers`
- `perf: batch trie updates to reduce cursor overhead`
- `feat(consensus): add checkpoint guard for batched state ops`

### Descriptions

Keep it short. Say what changed and why — nothing more.

**Do:**
- Write 1–3 sentences summarizing the change
- Explain _why_ if the diff doesn't make it obvious
- Link related issues or TIPs
- Include benchmark numbers for perf changes

**Don't:**
- List every file changed — that's what the diff is for
- Repeat the title in the body
- Add "Files changed" or "Changes" sections
- Write walls of text that go stale when the diff is updated
- Use filler like "This PR introduces...", "comprehensive", "robust", "enhance", "leverage"

**Template:**

```
Closes #<issue>

<what changed, 1-3 sentences>

<why, if not obvious from the diff>
```

**Good example:**

```
Closes #2901

Adds `valid_before` upper bound for all AA transactions. Transactions past
their expiry are rejected at validation time and cleaned up from the pool
via a periodic sweep.
```

**Bad example:**

```
## Summary
This PR introduces comprehensive validation checks for the valid_before field.

## Changes
- Modified `crates/pool/src/validate.rs` to add validation
- Modified `crates/pool/src/pool.rs` to add cleanup
- Added tests in `crates/pool/src/tests/valid_before.rs`

## Files Changed
- crates/pool/src/validate.rs
- crates/pool/src/pool.rs
- crates/pool/src/tests/valid_before.rs
```
