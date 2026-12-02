# Tempo

Tempo is a blockchain node built on [Reth SDK](https://github.com/paradigmxyz/reth).

## Rust style

Before writing, changing, or reviewing Rust, load the `tempo-rust-style` skill ([`.agents/skills/tempo-rust-style/SKILL.md`](.agents/skills/tempo-rust-style/SKILL.md)).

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

### Writing TIPs

These rules apply to every TIP edit.

**What a spec contains.** Only how the change works and the constructive reasoning for it (why this design, why these parameters). Never add text to show something was considered:

- Don't confirm existing behavior is unchanged; unchanged is the default.
- Don't reassure that an attack fails or a rule can't be bypassed ("X still cannot do Y", "this is not a way around the limit").
- Don't restate behavior another spec defines; link it.
- Don't spell out consequences that follow from the rules.

A real attack path and its enforcing check go in Threat Model.

**Structure.** Before writing, state the change in one sentence and walk one operation from inputs and state reads through checks, effects and verification. Take Mechanics headings from that flow, not from a list of subsystems: each subsection answers one question in the flow, and the headings with each subsection's first sentence should read as the progression. Keep the source's check order; don't invent a sequence the protocol doesn't have.

**Style.** Use concrete subjects and verbs and one term per concept. Name what checks or changes, not "uses it for execution". Assume standard Tempo and EVM knowledge; define a proposal-specific concept where it is first needed. Don't add examples, tables or diagrams to fill the template, and don't put status notes, benchmarks, approval tasks or narration about the document in spec prose.

**Invariants.** A property that holds in every reachable state, given an initial state that satisfies it. Start from states that must never be reachable, write the property so a test can falsify it, and check it against a plausible bug and a legitimate transition.

**Edit by subtraction.** Keep a section, paragraph or sentence only if removing it changes what an implementer builds or leaves a design choice unexplained. Cut whole units; never trim a clause out of a passage that stays, since the rest depends on it. If a passage can't be cut whole, rewrite it whole or leave it. State each rule once, in the section that owns it. After cutting, reread from the top so every reference and term still resolves.

**Rewriting an existing TIP.** A rewrite should come out shorter; each net addition needs a specific gap it fills. Preserve every requirement: authority, check order, state reads and writes, encodings, gas, limits, activation, errors and normative strength. Compare the result with the original requirement by requirement. Flag existing contradictions and design issues separately instead of fixing them in an editorial change.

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
