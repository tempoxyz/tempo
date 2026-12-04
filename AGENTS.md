# Tempo

Before writing, changing, or reviewing Rust, load [tempo-rust-style](.agents/skills/tempo-rust-style/SKILL.md).

## Pull Requests

- Use [Conventional Commits](https://www.conventionalcommits.org/) titles: `<type>(<scope>): <short description>` (e.g. `fix(rpc): correct gas estimation for TIP-20 transfers`).
- Keep descriptions to 1–3 sentences stating what changed and why. Do not list changed files, repeat the title, or use filler prose; include benchmark numbers for perf changes and call out on-disk/datadir breaks.
- New TIPs follow `tips/tip_template.md` and `tips/tip-0000.md`.
