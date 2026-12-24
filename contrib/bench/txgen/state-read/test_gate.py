import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


class GateTests(unittest.TestCase):
    def gate(self, blocks, durations, *args):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "run"
            root.mkdir()
            (root / "summary.md").write_text(
                "| feature-1 | 2026-12-01T10:00:00Z | 1 | 2026-12-01T10:01:00Z | 2 | 2026-12-01T10:02:00Z |\n"
            )
            for i, duration in enumerate(durations):
                folder = root / "cloud-artifacts" / "region" / f"validator-{i}"
                folder.mkdir(parents=True)
                (folder / "tempo-node.log").write_text("".join(
                    f"2026-12-01T10:00:{n:02}Z INFO Block added to canonical chain "
                    f"number={n} hash=0x{n:064x} peers=3 txs=4 gas_used=10Mgas elapsed={duration}ms\n"
                    for n in range(blocks)
                ))
            return subprocess.run(
                [sys.executable, "-I", str(Path(__file__).with_name("gate.py")), str(root), *args],
                capture_output=True, text=True, env={k: v for k, v in os.environ.items() if k != "GITHUB_STEP_SUMMARY"},
            )

    def test_validators_do_not_multiply_blocks(self):
        result = self.gate(10, [100, 110, 120], "--enforce")
        self.assertEqual(result.returncode, 1)
        self.assertIn("| run | 10 |", result.stdout)
        self.assertIn("inconclusive", result.stdout)

    def test_report_only(self):
        result = self.gate(29, [100, 200])
        self.assertEqual(result.returncode, 0)
        self.assertIn("inconclusive", result.stdout)

    def test_exact_minimum(self):
        result = self.gate(30, [500], "--enforce")
        self.assertEqual(result.returncode, 0)
        self.assertIn("| pass |", result.stdout)

    def test_slow_validator_still_counts(self):
        result = self.gate(30, [100, 600], "--enforce")
        self.assertEqual(result.returncode, 1)
        self.assertIn("| run | 30 |", result.stdout)
        self.assertIn("over threshold", result.stdout)

    def test_excluded_proposer(self):
        result = self.gate(30, [1], "--enforce")
        self.assertEqual(result.returncode, 1)
        self.assertIn("no loaded blocks", result.stdout)
