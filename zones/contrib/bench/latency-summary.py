#!/usr/bin/env python3
"""Summarize a zones-latency-bench.sh results directory as JSON.

Each latency row is one paired txgen dependency edge between client
observations (the same edges the nightly prover benchmark reports), so it
includes observation delay. Percentiles are per run; the summary reports the
median of the per-run p50 and p95 and never adds percentiles together.
"""

import json
import pathlib
import statistics
import sys

# (group, stage, (source step, destination step) or None for the instance's own latency)
STAGES = {
    "full-journey": (
        ("withdrawal", "submit_to_zone_included", ("offramp", "offramp_result")),
        ("withdrawal", "zone_to_l1_settled", ("offramp_result", "offramp_settled")),
        ("withdrawal", "settled_to_paid_out", ("offramp_settled", "offramp_processed")),
        ("withdrawal", "end_to_end", ("offramp", "offramp_processed")),
        ("deposit", "submit_to_l1_enqueued", ("onramp.submission", "onramp.enqueued")),
        ("deposit", "enqueued_to_zone_credited", ("onramp.enqueued", "onramp.zone_deposit.processed")),
        ("deposit", "end_to_end", ("onramp.zone_before", "onramp.zone_deposit.processed")),
        ("journey", "end_to_end", None),
    ),
    "zone-withdrawal": (
        ("zone_withdrawal", "submit_to_zone_included", ("offramp", "offramp_result")),
        ("zone_withdrawal", "zone_to_l1_settled", ("offramp_result", "offramp_settled")),
        ("zone_withdrawal", "settled_to_paid_out", ("offramp_settled", "offramp_processed")),
        ("zone_withdrawal", "end_to_end", ("offramp", "offramp_processed")),
    ),
    "zone-transfer": (
        ("p2p_transfer", "submit_to_included", None),
    ),
}


def stages(report: dict, preset: str) -> dict:
    result = {}
    for group, stage, pair in STAGES.get(preset, ()):
        if pair is None:
            latency = report.get("client_observed_e2e_latency")
        else:
            edges = [edge for edge in report.get("causal_edges", [])
                     if edge.get("relation") == "dependency"
                     and (edge["source_step_id"], edge["destination_step_id"]) == pair]
            if len(edges) != 1:
                raise SystemExit(f"{preset}: missing or ambiguous {group}.{stage} edge {pair}")
            latency = edges[0]["observed_latency"]
        if not latency or latency.get("samples") != report["completed"]:
            raise SystemExit(f"{preset}: {group}.{stage} does not cover every completed instance")
        result.setdefault(group, {})[stage] = {
            "p50_ms": round(latency["p50_ms"], 1),
            "p95_ms": round(latency["p95_ms"], 1),
            "samples": latency["samples"],
        }
    return result


def check(report: dict, path: pathlib.Path) -> None:
    if report.get("failed") or report.get("timed_out") or report["completed"] != report["started"]:
        raise SystemExit(f"{path}: failed={report.get('failed')} timed_out={report.get('timed_out')}")


def main(root: pathlib.Path) -> None:
    metadata = json.loads((root / "metadata.json").read_text())
    runs, failed_runs = [], []
    for report_path in sorted(root.glob("latency/*/run-*/report.json")):
        preset, run = report_path.parent.parent.name, report_path.parent.name
        report = json.loads(report_path.read_text())
        check(report, report_path)
        runs.append({"preset": preset, "run": run, "completed": report["completed"], "stages": stages(report, preset)})
    for run_dir in sorted(root.glob("latency/*/run-*")):
        if not (run_dir / "report.json").exists():
            failed_runs.append(f"{run_dir.parent.name}/{run_dir.name}")

    latency = {}
    for run in runs:
        for group, group_stages in run["stages"].items():
            for stage, value in group_stages.items():
                entry = latency.setdefault(group, {}).setdefault(stage, {"p50_ms_runs": [], "p95_ms_runs": []})
                entry["p50_ms_runs"].append(value["p50_ms"])
                entry["p95_ms_runs"].append(value["p95_ms"])
    for group_stages in latency.values():
        for entry in group_stages.values():
            entry["p50_ms"] = round(statistics.median(entry["p50_ms_runs"]), 1)
            entry["p95_ms"] = round(statistics.median(entry["p95_ms_runs"]), 1)

    throughput = {}
    for preset_dir in sorted(root.glob("throughput/*")):
        levels = []
        for report_path in preset_dir.glob("in-flight-*/report.json"):
            report = json.loads(report_path.read_text())
            level = int(report_path.parent.name.removeprefix("in-flight-"))
            ok = not report.get("failed") and not report.get("timed_out")
            e2e = report.get("client_observed_e2e_latency") or {}
            levels.append({
                "in_flight": level,
                "completed": report["completed"],
                "ok": ok,
                "per_second": round(report["completed_scenarios_per_second"], 2),
                "p50_ms": round(e2e.get("p50_ms", float("nan")), 1),
                "p95_ms": round(e2e.get("p95_ms", float("nan")), 1),
            })
        levels.sort(key=lambda level: level["in_flight"])
        if not levels:
            continue
        base = levels[0]["p50_ms"]
        sustained = [level for level in levels if level["ok"] and level["p50_ms"] <= base + 1000]
        throughput[preset_dir.name] = {
            "levels": levels,
            "max_sustained_per_second": max((level["per_second"] for level in sustained), default=None),
            "rule": "highest rate whose p50 stays within 1000 ms (two L1 blocks) of the lowest in-flight level's",
        }

    json.dump({"metadata": metadata, "latency": latency, "throughput": throughput,
               "runs": runs, "failed_runs": failed_runs}, sys.stdout, indent=2)
    print()


if __name__ == "__main__":
    main(pathlib.Path(sys.argv[1]))
