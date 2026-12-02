# Tempo

## Rust style

Before writing, changing, or reviewing Rust, load the `tempo-rust-style` skill ([`.agents/skills/tempo-rust-style/SKILL.md`](.agents/skills/tempo-rust-style/SKILL.md)).

## Pull Requests

- Format Rust code with `cargo +nightly fmt`.
- Write `.changelog/` entries only for crates published on crates.io (`publish = true`). Skip test-only, docs-only and internal changes.
- New crates are unpublished by default (`publish.workspace = true`). Add each new crate to `ignore` in `.changelog/config.toml`.
- Title: Conventional Commits, `<type>(<scope>): <short description>`. Types: `feat`, `fix`, `perf`, `refactor`, `docs`, `test`, `chore`. Scope is optional: a crate or area such as `evm`, `rpc` or `tip-1017`.
- Description: `Closes #<issue>` if there is one, then 1–3 sentences on what changed, and why if the diff doesn't show it. Link related issues or TIPs, and include benchmark numbers for perf changes. No file lists, "Summary", "Changes" or "Files changed" sections, no restated title, and no filler such as "This PR introduces", "comprehensive", "robust", "enhance" or "leverage".

## TIPs

When creating a new TIP:

- Run `./scripts/setup-hooks.sh` once per clone so Git runs the TIP naming hook.
- Branch: `tip/XXXX` where `XXXX` is the next available TIP number (check `tips/` directory and existing branches).
- File: `tips/tip-XXXX.md` matching the branch number.
- Follow the template in `tips/tip_template.md`.
- Follow the process and quality gates in `tips/tip-0000.md`.

### Writing TIPs

These rules apply to every TIP edit.

**What a spec contains.** Only how the change works and the constructive reasoning for it (why this design, why these parameters). Never add text to show something was considered:

- Don't confirm existing behavior is unchanged; unchanged is the default.
- Don't reassure that an attack fails or a rule can't be bypassed ("X still cannot do Y", "this is not a way around the limit").
- Don't restate behavior another spec defines; link it.
- Don't spell out consequences that follow from the rules, except as invariants.
- Don't add status notes, benchmarks, approval tasks, or examples, tables or diagrams that only fill the template.

A real attack path and its enforcing check go in Threat Model. An invariant is a property of every reachable state, written so a test can falsify it.

**Precision.** Use one term per concept, and name exactly what each check or effect does.

**Edit by subtraction.** Keep a section, paragraph or sentence only if removing it changes what an implementer builds or leaves a design choice unexplained. Cut whole units; never trim a clause out of a passage that stays, since the rest depends on it. If a passage can't be cut whole, rewrite it whole or leave it. State each rule once, in the section that owns it. After cutting, reread from the top so every reference and term still resolves.

**Rewriting an existing TIP.** Preserve every requirement: authority, check order, state reads and writes, encodings, gas, limits, activation, errors and normative strength. Compare the result with the original requirement by requirement. Flag contradictions and design issues separately instead of fixing them in an editorial change.
