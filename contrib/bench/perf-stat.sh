#!/usr/bin/env bash
# Experiment: per-thread hardware counters for both local e2e nodes during a measured phase.
# Usage: perf-stat.sh <results_dir> <phase> <seconds>. Never fails the benchmark.
results_dir="$1"; phase="$2"; secs="$3"
events="task-clock,cycles,instructions,ref-cycles,cache-references,cache-misses,LLC-load-misses,L1-dcache-load-misses,stalled-cycles-backend,stalled-cycles-frontend,context-switches,cpu-migrations"
sudo sysctl -q kernel.perf_event_paranoid=-1 || true
if ! command -v perf >/dev/null; then
  sudo apt-get install -y -qq linux-tools-common "linux-tools-$(uname -r)" >/dev/null 2>&1 || true
fi
if ! command -v perf >/dev/null; then
  echo "perf not available" > "$results_dir/perf-stat-$phase-missing.txt"
  exit 0
fi
for node in a b; do
  pid=""; best=0
  for p in $(pgrep -f "reth-bench-$node/"); do
    [ "$(cat /proc/$p/comm 2>/dev/null)" = tempo ] || continue
    n=$(ls /proc/$p/task 2>/dev/null | wc -l)
    if [ "$n" -gt "$best" ]; then best=$n; pid=$p; fi
  done
  [ -n "$pid" ] || continue
  echo "$phase $node $pid $best" >> "$results_dir/perf-stat-pids.txt"
  sudo perf stat --per-thread -x, -e "$events" -p "$pid" -o "$results_dir/perf-stat-$phase-$node.csv" -- sleep "$secs" >/dev/null 2>&1 &
done
sudo perf stat -a -x, -e cycles,ref-cycles,instructions -o "$results_dir/perf-stat-$phase-system.csv" -- sleep "$secs" >/dev/null 2>&1 &
exit 0
