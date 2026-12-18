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

- Don't confirm existing behavior is unchanged; unchanged is the default. The exception is one line naming existing interfaces or encodings a reviewer would expect to change but that don't.
- Don't reassure that an attack fails or a rule can't be bypassed ("X still cannot do Y", "this is not a way around the limit").
- Don't restate behavior another spec defines; link it.
- Don't spell out consequences that follow from the rules, except as invariants.
- Don't add status notes, approval tasks, or examples, tables or diagrams that only fill the template. A measurement belongs only as the basis for a parameter.

**Sections.** Keep the template's sections and order; each owns one job.

- Abstract: what changes and its main limitation, at most 150 words. No general Tempo or EVM background.
- Assumptions: optional; omit it by default. Include it only for a condition the design relies on but does not enforce, as an `Assumption | Consequence if violated` table. Never restate the threat model, compatibility or general Tempo behavior here.
- Overview: the change, its authority boundary and the operation flow. Name what each check or behavior does, not "uses it for execution". No roadmap of the sections below.
- Mechanics: the stages of the flow in the Overview's order; for each, normal behavior first, then exceptions and failure outcomes.
- Interfaces: exact declarations and encodings only; algorithm steps stay in Mechanics.
- Compatibility: how the change activates (fork, admin switch, one-way or not) and why no previously valid block or state becomes invalid, then effects on existing integrations. RPC, session and wallet behavior goes here when it is a consequence for integrators rather than a stage of the transaction path.
- Observability: for a multi-step flow, a `Stage | How to observe it` table someone can follow from request to final effect, including how to tell a silent failure from a pending one.
- Threat Model: the template's table, one row per real attack path, most consequential first. Every enforcing check names an actual check in Mechanics; an attack with no check is a residual risk, not a defense.

**Headings.** Number the operation's stages in the Overview and reuse those names as the Mechanics headings, in the same order. Derive them from the operation flow, not from a list of subsystems. Each subsection answers one distinct question in that flow and holds the rules needed there: not one oversized "Transaction execution" section, and not a heading per restriction. Read the headings and each subsection's first sentence alone; together they must explain the progression. No fragment headings ("No writes on zones") or paired headings for symmetry.

**Checks and results.** Number checks in the order they run and say whether the first failure decides the result. For each, name its error and, when more than one state could apply, which state it reads. Label a check that valid state can't fail as defensive, with the reason. Give every outcome a row in one results table: its cause, what it does to each piece of affected state, and whether it reverts, aborts for retry or is final.

**Parameters.** Give each constant its value, unit and reason. For a bound, give the measurement it rests on, its margin to the limit and the test that keeps it there.

**Invariants.** An invariant is a predicate that, if it holds in the initial state, holds in every reachable state. Write it from a forbidden state, as a property a test can falsify. Check it against a plausible bug (it must fail) and a legitimate transition (it must hold). When rewriting, flag weak invariants instead of replacing them.

**Precision.** Use one term per concept, and name exactly what each check or effect does.

**Edit by subtraction.** Keep a section, paragraph or sentence only if removing it changes what an implementer builds or leaves a design choice unexplained. Cut whole units; never trim a clause out of a passage that stays, since the rest depends on it. If a passage can't be cut whole, rewrite it whole or leave it. State each rule once, in the section that owns it. After cutting, reread from the top so every reference and term still resolves.

**Rewriting an existing TIP.** Preserve every requirement: authority, check order, state reads and writes, encodings, gas, limits, activation, errors and normative strength. Compare the result with the original requirement by requirement. Flag contradictions and design issues separately instead of fixing them in an editorial change.
