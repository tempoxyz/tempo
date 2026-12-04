#!/usr/bin/env python3
"""Unit tests for scripts/check_repo_hygiene.py."""

import tempfile
import unittest
from pathlib import Path

from check_repo_hygiene import (
    check_amp_port_parity,
    check_changelog_parity,
    check_skills_and_agent_docs,
    check_tip_filenames,
)


class RepoHygieneTests(unittest.TestCase):
    def _make_workspace(self, tmp: Path) -> None:
        (tmp / "crates" / "pub-a").mkdir(parents=True)
        (tmp / "crates" / "priv-b").mkdir(parents=True)
        (tmp / ".changelog").mkdir(parents=True)
        (tmp / "Cargo.toml").write_text(
            '[workspace]\nmembers = ["crates/pub-a", "crates/priv-b"]\n',
            encoding="utf-8",
        )
        (tmp / "crates" / "pub-a" / "Cargo.toml").write_text(
            '[package]\nname = "pub-a"\npublish = true\n',
            encoding="utf-8",
        )
        (tmp / "crates" / "priv-b" / "Cargo.toml").write_text(
            '[package]\nname = "priv-b"\npublish = false\n',
            encoding="utf-8",
        )
        (tmp / ".changelog" / "config.toml").write_text(
            'ignore = ["priv-b"]\n',
            encoding="utf-8",
        )

    def test_changelog_parity_passes_and_catches_missing_ignore(self) -> None:
        with tempfile.TemporaryDirectory() as d:
            tmp = Path(d)
            self._make_workspace(tmp)
            self.assertEqual(check_changelog_parity(tmp), [])

            (tmp / ".changelog" / "config.toml").write_text("ignore = []\n", encoding="utf-8")
            errs = check_changelog_parity(tmp)
            self.assertTrue(any("priv-b" in e for e in errs), errs)

    def test_changelog_entry_for_unpublished_crate_fails(self) -> None:
        with tempfile.TemporaryDirectory() as d:
            tmp = Path(d)
            self._make_workspace(tmp)
            (tmp / ".changelog" / "bad.md").write_text(
                "---\npriv-b: patch\n---\nOops\n", encoding="utf-8"
            )
            errs = check_changelog_parity(tmp)
            self.assertTrue(any("non-published crate 'priv-b'" in e for e in errs), errs)

    def test_tip_filenames(self) -> None:
        with tempfile.TemporaryDirectory() as d:
            tmp = Path(d)
            (tmp / "tips").mkdir()
            (tmp / "tips" / "tip-1042.md").write_text("# TIP\n", encoding="utf-8")
            (tmp / "tips" / "tip_template.md").write_text("# Template\n", encoding="utf-8")
            self.assertEqual(check_tip_filenames(tmp), [])

            (tmp / "tips" / "bad-tip.md").write_text("# Bad\n", encoding="utf-8")
            errs = check_tip_filenames(tmp)
            self.assertEqual(len(errs), 1)

    def test_orphaned_skill_and_broken_doc_path(self) -> None:
        with tempfile.TemporaryDirectory() as d:
            tmp = Path(d)
            (tmp / "AGENTS.md").write_text("See crates/missing/lib.rs\n", encoding="utf-8")
            (tmp / "CLAUDE.md").symlink_to("AGENTS.md")
            (tmp / ".codex" / "skills" / "orphan").mkdir(parents=True)
            errs = check_skills_and_agent_docs(tmp)
            self.assertTrue(any("missing SKILL.md" in e for e in errs), errs)
            self.assertTrue(any("crates/missing/lib.rs" in e for e in errs), errs)

    def test_amp_port_parity(self) -> None:
        with tempfile.TemporaryDirectory() as d:
            tmp = Path(d)
            (tmp / ".amp").mkdir()
            (tmp / ".amp" / "services.yaml").write_text("services:\n  l1:\n    port: 8545\n", encoding="utf-8")
            (tmp / ".amp" / "README.md").write_text("L1 runs on 8545.\n", encoding="utf-8")
            self.assertEqual(check_amp_port_parity(tmp), [])

            (tmp / ".amp" / "README.md").write_text("L1 runs on 9999.\n", encoding="utf-8")
            errs = check_amp_port_parity(tmp)
            self.assertTrue(any("8545" in e for e in errs), errs)


if __name__ == "__main__":
    unittest.main()
