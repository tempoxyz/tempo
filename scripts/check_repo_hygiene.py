#!/usr/bin/env python3
"""Enforce repository hygiene invariants that previously lived only in prose docs.

Checks:
1. .changelog/config.toml ignore list matches unpublished workspace members,
   and no .changelog/*.md entry targets an unpublished/ignored crate.
2. All tips/tip-*.md files follow the tip-XXXX.md naming pattern.
3. Every skill directory under .agents/skills/* and .codex/skills/* contains a
   SKILL.md with YAML frontmatter (name and description), and CLAUDE.md
   stays a symlink to AGENTS.md when present.
4. Repo-relative file paths referenced in agent-facing docs (AGENTS.md,
   .agents/skills/**, .codex/skills/**, .oss-scanner/threat_model.md,
   .amp/README.md) exist on disk.
5. Service ports documented in .amp/README.md match .amp/services.yaml.
"""

from __future__ import annotations

import argparse
import re
import sys
import tomllib
from pathlib import Path

IGNORED_DOC_PATH_TOKENS = (
    "XXXX",
    "<",
    ">",
    "*",
    "...",
    "crates/pool/",  # fictional example in AGENTS.md
    "crates/zones/contracts/out",  # generated build artifact
    "docs/orbs/",  # external ampcode.com URL path suffix
    "zones/pull/",  # external GitHub PR URL path suffix
    "zones/vX.Y.Z",  # tag format example
    "scripts/zones_prover/",  # external benchmark repo script path
)

PATH_PREFIXES = (
    "crates",
    "bin",
    "xtask",
    "zones",
    "scripts",
    "docs",
    "tips",
    ".agents",
    ".codex",
    ".amp",
    ".github",
    ".changelog",
    ".oss-scanner",
)

REPO_PATH_RE = re.compile(
    r"(?<![:/\w.-])(" + "|".join(re.escape(p) for p in PATH_PREFIXES) + r")/[A-Za-z0-9_./-]+"
)


def check_changelog_parity(root: Path) -> list[str]:
    errors: list[str] = []
    cargo_path = root / "Cargo.toml"
    changelog_cfg_path = root / ".changelog" / "config.toml"
    if not cargo_path.exists() or not changelog_cfg_path.exists():
        return errors

    ws = tomllib.loads(cargo_path.read_text(encoding="utf-8"))
    cl = tomllib.loads(changelog_cfg_path.read_text(encoding="utf-8"))

    ignored = set(cl.get("ignore", []))
    published: set[str] = set()
    unpublished: set[str] = set()
    all_pkgs: set[str] = set()

    for member in ws.get("workspace", {}).get("members", []):
        member_toml = root / member / "Cargo.toml"
        if not member_toml.exists():
            errors.append(f"changelog: workspace member missing Cargo.toml: {member}")
            continue
        pkg = tomllib.loads(member_toml.read_text(encoding="utf-8")).get("package", {})
        name = pkg.get("name")
        if not name:
            continue
        all_pkgs.add(name)
        if pkg.get("publish") is True:
            published.add(name)
        else:
            unpublished.add(name)

    missing_ignore = sorted(unpublished - ignored)
    if missing_ignore:
        errors.append(
            "changelog: unpublished workspace crates missing from .changelog/config.toml ignore: "
            + ", ".join(missing_ignore)
        )

    wrongly_ignored = sorted(published & ignored)
    if wrongly_ignored:
        errors.append(
            "changelog: published crates listed in .changelog/config.toml ignore: "
            + ", ".join(wrongly_ignored)
        )

    stale_ignore = sorted(ignored - all_pkgs)
    if stale_ignore:
        errors.append(
            "changelog: stale crates in .changelog/config.toml ignore not in workspace: "
            + ", ".join(stale_ignore)
        )

    changelog_dir = root / ".changelog"
    for entry in sorted(changelog_dir.glob("*.md")):
        text = entry.read_text(encoding="utf-8")
        m = re.match(r"^---\n(.*?)\n---", text, re.DOTALL)
        if not m:
            errors.append(f"changelog: {entry.relative_to(root)} missing YAML frontmatter")
            continue
        for line in m.group(1).splitlines():
            stripped = line.strip()
            if not stripped or stripped.startswith("#") or ":" not in stripped:
                continue
            crate = stripped.split(":", 1)[0].strip().strip("\"'")
            if crate and crate not in published:
                errors.append(
                    f"changelog: {entry.relative_to(root)} targets non-published crate '{crate}' "
                    f"(published: {', '.join(sorted(published))})"
                )

    return errors


def check_tip_filenames(root: Path) -> list[str]:
    errors: list[str] = []
    tips_dir = root / "tips"
    if not tips_dir.is_dir():
        return errors
    allowed_special = {"tip_template.md"}
    for entry in sorted(tips_dir.iterdir()):
        if entry.is_dir():
            continue
        if entry.name in allowed_special:
            continue
        if entry.suffix == ".md" and not re.match(r"^tip-\d{4}\.md$", entry.name):
            errors.append(
                f"tips: {entry.relative_to(root)} must match tip-XXXX.md (four digits)"
            )
    return errors


def check_skills_and_agent_docs(root: Path) -> list[str]:
    errors: list[str] = []

    claude_md = root / "CLAUDE.md"
    agents_md = root / "AGENTS.md"
    if claude_md.exists() or claude_md.is_symlink():
        if not claude_md.is_symlink() or str(claude_md.readlink()) != "AGENTS.md":
            errors.append("agent-docs: CLAUDE.md must be a symlink to AGENTS.md")
        elif not agents_md.exists():
            errors.append("agent-docs: CLAUDE.md points to missing AGENTS.md")

    skill_roots = [root / ".agents" / "skills", root / ".codex" / "skills"]
    for skill_root in skill_roots:
        if not skill_root.is_dir():
            continue
        for skill_dir in sorted(skill_root.iterdir()):
            if not skill_dir.is_dir():
                continue
            skill_md = skill_dir / "SKILL.md"
            if not skill_md.is_file():
                errors.append(
                    f"skills: {skill_dir.relative_to(root)} is missing SKILL.md (orphaned skill directory)"
                )
                continue
            text = skill_md.read_text(encoding="utf-8")
            m = re.match(r"^---\n(.*?)\n---", text, re.DOTALL)
            if not m:
                errors.append(f"skills: {skill_md.relative_to(root)} missing YAML frontmatter")
                continue
            fm = m.group(1)
            for key in ("name:", "description:"):
                if not re.search(rf"(?m)^{re.escape(key)}\s*\S+", fm):
                    errors.append(
                        f"skills: {skill_md.relative_to(root)} frontmatter missing '{key[:-1]}'"
                    )

    doc_files: list[Path] = []
    for rel in ("AGENTS.md", ".oss-scanner/threat_model.md", ".amp/README.md"):
        p = root / rel
        if p.is_file():
            doc_files.append(p)
    for skill_root in skill_roots:
        if skill_root.is_dir():
            doc_files.extend(sorted(skill_root.rglob("*.md")))

    for doc in doc_files:
        rel_doc = doc.relative_to(root)
        text = doc.read_text(encoding="utf-8")
        stripped = re.sub(r"https?://\S+", "", text)
        seen: set[str] = set()
        for match in REPO_PATH_RE.finditer(stripped):
            raw = match.group(0).rstrip(".,;:)'\"" + chr(96))
            if raw in seen or raw.endswith("/"):
                continue
            if any(tok in raw for tok in IGNORED_DOC_PATH_TOKENS):
                continue
            seen.add(raw)
            if not (root / raw).exists():
                errors.append(f"agent-docs: {rel_doc} references missing path '{raw}'")

    return errors


def check_amp_port_parity(root: Path) -> list[str]:
    errors: list[str] = []
    services_yaml = root / ".amp" / "services.yaml"
    amp_readme = root / ".amp" / "README.md"
    if not services_yaml.is_file() or not amp_readme.is_file():
        return errors

    yaml_text = services_yaml.read_text(encoding="utf-8")
    readme_text = amp_readme.read_text(encoding="utf-8")
    ports = re.findall(r"(?m)^\s+port:\s*(\d+)\s*$", yaml_text)
    for port in ports:
        if not re.search(rf"\b{re.escape(port)}\b", readme_text):
            errors.append(
                f"amp-docs: port {port} declared in .amp/services.yaml is not documented in .amp/README.md"
            )
    return errors


def run_all_checks(root: Path) -> list[str]:
    errors: list[str] = []
    errors.extend(check_changelog_parity(root))
    errors.extend(check_tip_filenames(root))
    errors.extend(check_skills_and_agent_docs(root))
    errors.extend(check_amp_port_parity(root))
    return errors


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parent.parent)
    args = parser.parse_args()

    errors = run_all_checks(args.root)
    if errors:
        for err in errors:
            print(f"ERROR: {err}", file=sys.stderr)
        print(f"\nFound {len(errors)} repo hygiene error(s).", file=sys.stderr)
        return 1
    print("All repo hygiene checks passed.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
