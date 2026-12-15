import json
import pathlib
import subprocess
import sys
import tempfile
import unittest


class LatencySummaryTest(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = pathlib.Path(temp.name)
        (self.root / "metadata.json").write_text("{}")
        self.attempts = self.root / "sweep-attempts.jsonl"
        self.attempts.touch()

    def attempt(self, level, status):
        record = {"preset": "zone-transfer", "in_flight": level, "status": status}
        with self.attempts.open("a") as manifest:
            print(json.dumps(record), file=manifest)

    def report(self, level, rate=1, p50=500, preset="zone-transfer"):
        path = self.root / "throughput" / preset / f"in-flight-{level}" / "report.json"
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps({
            "started": 32, "completed": 32, "failed": 0, "timed_out": 0,
            "completed_scenarios_per_second": rate,
            "client_observed_e2e_latency": {"p50_ms": p50, "p95_ms": p50 + 100},
        }))

    def throughput(self):
        script = pathlib.Path(__file__).with_name("latency-summary.py")
        return json.loads(subprocess.check_output([sys.executable, "-I", script, self.root]))["throughput"]

    def test_unattempted_reports_are_ignored(self):
        self.report(1)
        self.assertEqual(self.throughput(), {})

    def test_failed_baseline_has_no_sustained_rate(self):
        self.attempt(1, "runner_failed")
        sweep = self.throughput()["zone-transfer"]
        self.assertIsNone(sweep["max_sustained_per_second"])
        self.assertEqual(sweep["stop_reason"], "runner_failed")
        self.assertEqual(sweep["levels"][0]["log"], "throughput/zone-transfer/in-flight-1/run.log")

    def test_higher_level_failure_keeps_baseline_even_with_partial_report(self):
        self.attempt(1, "completed")
        self.report(1, rate=12)
        self.attempt(4, "runner_failed")
        self.report(4, rate=80)
        sweep = self.throughput()["zone-transfer"]
        self.assertEqual(sweep["max_sustained_per_second"], 12)
        self.assertEqual(sweep["stop_reason"], "runner_failed")
        self.assertNotIn("per_second", sweep["levels"][-1])

    def test_threshold_uses_unrounded_p50(self):
        self.attempt(1, "completed")
        self.report(1, rate=12)
        self.attempt(4, "completed")
        self.report(4, rate=18, p50=1500)
        self.attempt(16, "completed")
        self.report(16, rate=80, p50=1500.04)
        sweep = self.throughput()["zone-transfer"]
        self.assertEqual(sweep["max_sustained_per_second"], 18)
        self.assertEqual(sweep["stop_reason"], "latency_degraded")
        self.assertEqual(sweep["levels"][-1]["p50_ms"], 1500)


if __name__ == "__main__":
    unittest.main()
