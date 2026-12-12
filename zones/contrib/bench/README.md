# Zones benchmarks

- [PROVER_BENCHMARK.md](PROVER_BENCHMARK.md): the nightly and PR Nitro benchmark on AWS
  (baseline vs feature, prover on or off).
- `zones-latency-bench.sh`: a single-host latency and throughput benchmark for one ref,
  described below.

## Latency benchmark on one host

`zones-latency-bench.sh` builds any Tempo ref and runs the same production-shaped
topology as the nightly (two Tempo validators plus one Zone sequencer, local
NVMe, loopback RPC) on the machine it runs on, with the prover **off**: batches
settle with NoProof and no enclave runs, so the numbers exclude the Nitro round
trip (about 60 ms in the nightly). It needs Rust, Foundry, `jq`, `bc`, `curl`,
`taskset` and Python 3, and at least 32 CPUs for the default CPU pinning of
the three nodes. L1 runs `--hardfork t15` by default: the snapshot installs the
current (T15) ZonePortal runtime, and on an earlier fork the sequencer encodes
withdrawal batches for the older portal, so every batch reverts.

```sh
zones/contrib/bench/zones-latency-bench.sh --ref origin/main --runs 3
```

With the defaults one ref takes about 25 minutes once built (about 12 for the
nine latency runs, 12 for the sweep); building a new ref first adds 10 to 15
minutes on a 96-core host.

Each latency preset runs `--runs` times, each on a fresh topology restored from
one virgin L1 snapshot per ref, fork and harness:

- `full-journey`: the nightly's private journey (encrypted deposit, Earn deposit
  and redemption by withdrawal callback, withdrawal to L1). Reports withdrawal
  submit -> Zone included -> L1 settled (`BatchSubmitted`) -> paid out
  (`WithdrawalProcessed`), deposit submit -> L1 enqueued -> Zone credited, and the
  whole journey.
- `zone-transfer`: one sponsored TIP-20 transfer between benchmark accounts on the
  Zone, submit -> receipt. Zone transfers need T15 and ZoneIdentity enforcement, so
  this preset makes the sequencer the portal's ZoneIdentity registrar and puts
  every benchmark account in one org that may move DLUSD.
- `zone-withdrawal`: a plain withdrawal with no callback, split like the journey's.

Then the throughput sweep runs `zone-transfer` and `zone-withdrawal` on one
topology each, at in-flight levels 1, 4, 16, 64, 128, 256, 512 and 1024
(`--sweep`) with an open start rate. It stops at the first level that fails or
whose p50 exceeds the lowest level's by more than two L1 blocks (1000 ms);
`max_sustained_per_second` is the best rate within that bound. The summary
records the stop reason even when a level failed before writing a report. If
the first level fails, the sweep has no sustained rate and the command fails.

Every latency is one txgen dependency edge between client observations, as in
the nightly, so it includes the client's observation delay (50 ms polling or a
websocket head). The summary gives each run's p50/p95 and the median across
runs; it never adds percentiles. Results land in
`$ZONES_LATENCY_BENCH_HOME/results/<sha>-<time>/` (`summary.json` plus raw txgen
reports and node logs), or in a new directory specified by `--out`. The work
directory defaults to `~/zones-latency-bench` and caches builds, txgen and
snapshots. Fixture artifacts are keyed by both the Tempo and Earn commit SHAs.

The harness scripts in this directory come from the checkout that runs the
script and are copied to a separate worktree, so older refs run the same
scenarios; `--ref-scripts` uses the ref's own scripts in a clean worktree. The
summary records the harness mode, script-tree digest and resolved Earn SHA.
Binaries, local contracts and the Zone xtask always come from the ref. Earn
fixtures and txgen are pinned in the script
(`ZONES_LATENCY_BENCH_EARN_REF`, `ZONES_LATENCY_BENCH_TXGEN_REF` override them).
