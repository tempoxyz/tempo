#!/usr/bin/env bash

# Single-host Zones latency benchmark for any Tempo git ref.
#
# Builds the ref, starts the benchmark topology (two Tempo validators, one Zone
# sequencer) on this machine with the prover off (NoProof settlement), runs the
# latency presets several times on fresh topologies, sweeps in-flight load for
# throughput, and prints one JSON summary. See README.md in this directory.
#
#   zones/contrib/bench/zones-latency-bench.sh --ref origin/main --runs 3
#
# The harness scripts (this directory) come from the checkout running this
# script and are copied to a separate worktree, so refs that predate them still
# run; pass --ref-scripts to use the ref's own copy instead. Binaries, contracts
# and the Zone xtask always come from the ref.

set -Eeuo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
HARNESS_ROOT="$(cd -- "$SCRIPT_DIR/../../.." && pwd -P)"
readonly SCRIPT_DIR HARNESS_ROOT

# Fixture and load-generator revisions are pinned so runs on different days compare:
# tempoxyz/contracts and tempoxyz/txgen main on 2026-12-04.
EARN_REF="${ZONES_LATENCY_BENCH_EARN_REF:-8b5df97eeaae83f300fb33481b42d04fae384b01}"
TXGEN_REF="${ZONES_LATENCY_BENCH_TXGEN_REF:-740478f84a598638e709473af0b4afeff48aea4f}"

ref=HEAD
runs=3
presets=full-journey,zone-transfer,zone-withdrawal
sweep_presets=zone-transfer,zone-withdrawal
sweep_levels=1,4,16,64,128,256,512,1024
count=40
tps=4
max_concurrent=4
accounts=40
hardfork=t15
batch_interval_blocks=20
out=""
ref_scripts=0
home="${ZONES_LATENCY_BENCH_HOME:-$HOME/zones-latency-bench}"

usage() {
    cat <<EOF
Usage: $0 [options]

  --ref REF              Tempo git ref or SHA to benchmark (default HEAD)
  --runs N               fresh-topology runs per latency preset (default $runs)
  --presets LIST         latency presets (default $presets)
  --count N              journeys per latency run (default $count)
  --tps N                journey start rate per latency run (default $tps)
  --max-concurrent N     journeys in flight per latency run (default $max_concurrent)
  --sweep-presets LIST   throughput presets, empty to skip (default $sweep_presets)
  --sweep LIST           in-flight levels for the throughput sweep (default $sweep_levels)
  --hardfork NAME        Tempo L1 hardfork (default $hardfork)
  --out DIR              new results directory (default \$ZONES_LATENCY_BENCH_HOME/results/<sha>-<time>)
  --ref-scripts          use the ref's own zones/contrib/bench instead of this checkout's

Environment: ZONES_LATENCY_BENCH_HOME (work dir, default ~/zones-latency-bench),
ZONES_LATENCY_BENCH_EARN_REF, ZONES_LATENCY_BENCH_TXGEN_REF.
EOF
}

die() { echo "error: $*" >&2; exit 1; }
log() { printf '[%(%H:%M:%S)T] %s\n' -1 "$*" >&2; }

while (( $# )); do
    case "$1" in
        --ref) ref="$2"; shift 2 ;;
        --runs) runs="$2"; shift 2 ;;
        --presets) presets="$2"; shift 2 ;;
        --count) count="$2"; shift 2 ;;
        --tps) tps="$2"; shift 2 ;;
        --max-concurrent) max_concurrent="$2"; shift 2 ;;
        --sweep-presets) sweep_presets="$2"; shift 2 ;;
        --sweep) sweep_levels="$2"; shift 2 ;;
        --hardfork) hardfork="$2"; shift 2 ;;
        --out) out="$2"; shift 2 ;;
        --ref-scripts) ref_scripts=1; shift ;;
        -h|--help) usage; exit 0 ;;
        *) usage >&2; exit 2 ;;
    esac
done

for command in git cargo forge cast jq python3 curl bc taskset; do
    command -v "$command" >/dev/null || die "required command not found: $command"
done
IFS=, read -r -a sweep_level_list <<<"$sweep_levels"
max_level=1
previous=0
for level in "${sweep_level_list[@]}"; do
    if [[ ! "$level" =~ ^[1-9][0-9]*$ ]] || (( level <= previous )); then
        die "sweep levels must be positive integers in increasing order"
    fi
    previous="$level"
    max_level="$level"
done
[[ -z "$sweep_presets" || ${#sweep_level_list[@]} -gt 0 ]] || die "no levels specified for the sweep"
(( accounts >= max_concurrent )) || accounts="$max_concurrent"
sweep_accounts=$(( max_level > accounts ? max_level : accounts ))

ulimit -Sn "$(ulimit -Hn)"
export FOUNDRY_DISABLE_NIGHTLY_WARNING=1
mkdir -p -- "$home"
home="$(cd -- "$home" && pwd -P)"
mkdir -p "$home"/{src,bin,txgen,state,tmp,fixtures}

# --- source -------------------------------------------------------------------
# A local ref or SHA, a branch on origin, or anything origin can fetch by name.
git -C "$HARNESS_ROOT" fetch --quiet origin 2>/dev/null || true
sha="$(git -C "$HARNESS_ROOT" rev-parse --verify --quiet "$ref^{commit}" ||
    git -C "$HARNESS_ROOT" rev-parse --verify --quiet "origin/$ref^{commit}" ||
    { git -C "$HARNESS_ROOT" fetch --quiet origin "$ref" &&
        git -C "$HARNESS_ROOT" rev-parse --verify "FETCH_HEAD^{commit}"; })" || die "unknown ref $ref"
out="${out:-$home/results/${sha:0:12}-$(date -u +%Y%m%dT%H%M%SZ)}"
mkdir -p -- "$(dirname -- "$out")"
mkdir -- "$out" || die "--out must name a new results directory: $out"
out="$(cd -- "$out" && pwd -P)"
log "benchmarking $ref ($sha) into $out"

# Never reuse a tree from the old cache, where an overlay could have replaced
# tracked files. Keep the ref's scripts untouched in their own worktree.
harness_mode=overlay
if (( ref_scripts )); then harness_mode=ref; fi
src="$home/src/$sha-$harness_mode"
if [[ ! -e "$src/.git" ]]; then
    git -C "$HARNESS_ROOT" worktree add --quiet --detach "$src" "$sha"
fi
git -C "$src" submodule update --quiet --init --recursive
bench_dir="$src/zones/contrib/bench"
if (( ! ref_scripts )) && [[ "$SCRIPT_DIR" != "$bench_dir" ]]; then
    rm -rf -- "$bench_dir"
    mkdir -p -- "$bench_dir"
    cp -a -- "$SCRIPT_DIR/." "$bench_dir/"
fi
harness_digest="$(tar -C "$bench_dir" --sort=name --mtime=@0 --owner=0 --group=0 \
    --exclude=__pycache__ -cf - . | sha256sum)"
harness_digest="${harness_digest%% *}"

# --- binaries -------------------------------------------------------------------
bin="$home/bin/$sha"
if [[ ! -x "$bin/tempo-zone-xtask" ]]; then
    log "building tempo, tempo-xtask, tempo-zone and tempo-zone-xtask (profiling)"
    target="$home/target"
    CARGO_TARGET_DIR="$target" cargo build --manifest-path "$src/Cargo.toml" --locked --profile profiling \
        -p tempo --no-default-features --features jemalloc,asm-keccak,keccak-cache-global,otlp
    CARGO_TARGET_DIR="$target" cargo build --manifest-path "$src/Cargo.toml" --locked --profile profiling \
        -p tempo-xtask --bin tempo-xtask
    CARGO_TARGET_DIR="$target" cargo build --manifest-path "$src/Cargo.toml" --locked --profile profiling \
        --bin tempo-zone --bin tempo-zone-xtask
    rm -rf "$bin.tmp"; mkdir -p "$bin.tmp"
    for binary in tempo tempo-xtask tempo-zone tempo-zone-xtask; do
        cp "$target/profiling/$binary" "$bin.tmp/$binary"
    done
    rm -rf "$bin"; mv "$bin.tmp" "$bin"
fi

txgen_dir="$home/txgen/$TXGEN_REF"
if [[ ! -x "$txgen_dir/bin/bench" ]]; then
    log "building txgen $TXGEN_REF"
    [[ -d "$home/txgen/src/.git" ]] || git clone --quiet https://github.com/tempoxyz/txgen.git "$home/txgen/src"
    git -C "$home/txgen/src" fetch --quiet origin
    git -C "$home/txgen/src" checkout --quiet --detach "$TXGEN_REF"
    cargo build --manifest-path "$home/txgen/src/Cargo.toml" --locked --release -p txgen-tempo -p bench-cli
    mkdir -p "$txgen_dir/bin"
    cp "$home/txgen/src/target/release/txgen-tempo" "$home/txgen/src/target/release/bench" "$txgen_dir/bin/"
fi

# --- contracts ------------------------------------------------------------------
earn_checkout="$home/contracts"
[[ -d "$earn_checkout/.git" ]] || git clone --quiet https://github.com/tempoxyz/contracts.git "$earn_checkout"
if [[ "$EARN_REF" =~ ^[a-fA-F0-9]{40}$ ]] &&
    earn_sha="$(git -C "$earn_checkout" rev-parse --verify --quiet "$EARN_REF^{commit}")"; then
    : # The pinned commit is already present.
else
    git -C "$earn_checkout" fetch --quiet origin
    earn_sha="$(git -C "$earn_checkout" rev-parse --verify --quiet "refs/remotes/origin/$EARN_REF^{commit}" ||
        git -C "$earn_checkout" rev-parse --verify --quiet "$EARN_REF^{commit}")" || die "unknown Earn ref $EARN_REF"
fi
# prepare-earn-checkout.sh installs foundry.lock's dependencies in a loop that reads
# its list from stdin; on hosts where git reads stdin that loop stops after the first
# entry, so install them here first with git's stdin closed.
install_earn_deps() {
    local root="$1" path rev name url
    [[ -f "$root/foundry.lock" && -f "$root/scripts/solidity-deps.sh" ]] || return 0
    while read -r path rev; do
        [[ "$(git -C "$root/$path" rev-parse HEAD 2>/dev/null </dev/null)" == "$rev" ]] && continue
        name="$(basename "$path")"
        url="$(sed -n "s/^ *$name) echo \(https:[^ ;]*\) ;;.*/\1/p" "$root/scripts/solidity-deps.sh")"
        [[ -n "$url" ]] || die "no source URL for Earn dependency $name"
        rm -rf "${root:?}/${path:?}"
        git init -q "$root/$path" </dev/null
        git -C "$root/$path" fetch -q --depth 1 "$url" "$rev" </dev/null
        git -C "$root/$path" checkout -q FETCH_HEAD </dev/null
    done < <(python3 -c 'import json, sys; [print(p, e.get("tag", e)["rev"]) for p, e in json.load(open(sys.argv[1])).items()]' \
        "$root/foundry.lock")
}
contracts="$src/crates/zones/contracts"
fixtures="$home/fixtures/$sha-$earn_sha"
if [[ ! -s "$contracts/out/ZonePortal.sol/ZonePortal.json" || ! -d "$fixtures" ]]; then
    forge build --root "$contracts" --no-lint >&2
fi
if [[ ! -d "$fixtures" ]]; then
    log "building fixture contracts (Earn $earn_sha)"
    git -C "$earn_checkout" checkout --quiet --detach "$earn_sha"
    install_earn_deps "$earn_checkout"
    earn_root="$(bash "$src/.github/scripts/prepare-earn-checkout.sh" "$earn_checkout")"
    rm -rf -- "$fixtures.tmp"
    mkdir -- "$fixtures.tmp"
    cp -a -- "$contracts/out/." "$fixtures.tmp/"
    earn_env=() earn_paths=()
    [[ -x "$earn_root/solar-solc" ]] && earn_env=(FOUNDRY_SOLC="$earn_root/solar-solc")
    [[ -d "$earn_root/src/earn" ]] && earn_paths=("$earn_root/src/earn" "$earn_root/src/demo")
    env ${earn_env[@]+"${earn_env[@]}"} forge build --root "$earn_root" --skip test --skip script --no-lint \
        --out "$fixtures.tmp" ${earn_paths[@]+"${earn_paths[@]}"} >&2
    test -s "$fixtures.tmp/SingleZoneEarnRouter.sol/SingleZoneEarnRouter.json"
    mv -T -- "$fixtures.tmp" "$fixtures"
fi
# Preserve the default artifact path used by both current and pinned harnesses.
ln -sfnT -- "$fixtures" "$contracts/benchmark-out"

# --- shared environment ---------------------------------------------------------
mnemonic="$home/mnemonic"
if [[ ! -s "$mnemonic" ]]; then
    (umask 077; cast wallet new-mnemonic --words 24 --accounts 0 --json |
        jq -er '.data.mnemonic // .mnemonic' >"$mnemonic")
fi
chmod 600 "$mnemonic"

export TEMPO_ROOT="$src" ZONES_ROOT="$src"
export TEMPO_BIN="$bin/tempo" TEMPO_XTASK_BIN="$bin/tempo-xtask"
export ZONE_BIN="$bin/tempo-zone" ZONES_XTASK_BIN="$bin/tempo-zone-xtask"
export TXGEN_TEMPO_BIN="$txgen_dir/bin/txgen-tempo" TXGEN_BENCH_BIN="$txgen_dir/bin/bench"
export ZONES_BENCH_TEMPO_REF="$sha" ZONES_BENCH_ZONES_REF="$sha" ZONES_BENCH_GIT_REF="$ref"
export ZONES_BENCH_TEMPO_HARDFORK="$hardfork"
export ZONES_BENCH_EARN_REVISION="$earn_sha"
export ZONES_BENCH_MNEMONIC_FILE="$mnemonic"
export ZONES_BENCH_ACCOUNT_START=16 ZONES_BENCH_ACCOUNT_CAPACITY=10000
export ZONES_BENCH_SEED=42 ZONES_BENCH_BLOAT_MIB=0
export ZONES_BENCH_ZONE_BATCH_INTERVAL_BLOCKS="$batch_interval_blocks"
export ZONES_BENCH_RECIPIENT_MODE=existing
export ZONES_BENCH_SETUP_SETTLEMENT_TIMEOUT_SECS=600 ZONES_BENCH_DRAIN_TIMEOUT=300
export ZONES_BENCH_PROVER_ADDRESS=""
export ZONES_BENCH_PROVER=off ZONES_BENCH_RUN_TYPE=manual ZONES_BENCH_PHASE=feature
export RUNNER_TEMP="$home/tmp"
state="$home/state/$sha-$hardfork-$harness_digest"
state_a="$home/run/a/zones-l1-0mb"
state_b="$home/run/b/zones-l1-0mb"

# --- L1 snapshot (once per ref and hardfork) ------------------------------------
if [[ ! -f "$state/virgin/a/manifest.json" ]]; then
    log "preparing the virgin L1 snapshot"
    rm -rf "$state"
    mkdir -p "$state/prep/a" "$state/prep/b"
    (
        cd "$src" || exit
        for action in prepare-l1 verify-l1; do
            ZONES_BENCH_STATE_A_ROOT="$state/prep/a/zones-l1-0mb" \
                ZONES_BENCH_STATE_B_ROOT="$state/prep/b/zones-l1-0mb" \
                zones/contrib/bench/provision-topology.sh "$action" || exit
        done
    ) >"$out/prepare-l1.log" 2>&1 || { tail -40 "$out/prepare-l1.log" >&2; die "L1 snapshot failed"; }
    mkdir -p "$state/virgin"
    mv "$state/prep/a/zones-l1-0mb" "$state/virgin/a"
    mv "$state/prep/b/zones-l1-0mb" "$state/virgin/b"
    rm -rf "$state/prep"
fi

# --- topology -------------------------------------------------------------------
topology_up() {
    local dir="$1"
    topology_down || return
    rm -rf "$home/run" || return
    mkdir -p "$home/run/a" "$home/run/b" "$dir" || return
    cp -a "$state/virgin/a" "$state_a" || return
    cp -a "$state/virgin/b" "$state_b" || return
    export ZONES_BENCH_STATE_A_ROOT="$state_a" ZONES_BENCH_STATE_B_ROOT="$state_b"
    export ZONES_BENCH_ZONE_STATE_ROOT="$home/run/zone"
    export ZONES_BENCH_TOPOLOGY_DIR="$dir/topology"
    export ZONES_BENCH_ENV_FILE="$dir/topology.env"
    export ZONES_BENCH_PID_FILE="$dir/topology/topology.pids"
    (cd "$src" && zones/contrib/bench/provision-topology.sh up) >"$dir/provision.log" 2>&1 || {
        tail -40 "$dir/provision.log" >&2; return 1; }
}

topology_down() {
    [[ -n "${ZONES_BENCH_PID_FILE:-}" && -f "$ZONES_BENCH_PID_FILE" ]] || return 0
    (cd "$src" && zones/contrib/bench/provision-topology.sh cleanup "$ZONES_BENCH_PID_FILE") >/dev/null
}
trap topology_down EXIT

# One measured flow on the running topology. Arguments: dir preset count tps in-flight accounts.
run_flow() {
    local dir="$1" preset="$2" flow_count="$3" flow_tps="$4" flow_concurrent="$5" flow_accounts="$6"
    mkdir -p "$dir" || return
    (
        cd "$src" || exit
        set -a
        # shellcheck source=/dev/null
        source "$ZONES_BENCH_ENV_FILE" || exit
        set +a
        # Seed and approve every account at full width, whatever the measured level.
        ZONES_BENCH_NEOBANK_PRESET="$preset" ZONES_BENCH_COUNT="$flow_count" \
            ZONES_BENCH_SAMPLE_INSTANCES="$flow_count" ZONES_BENCH_TPS="$flow_tps" \
            ZONES_BENCH_MAX_CONCURRENT="$flow_concurrent" ZONES_BENCH_ACCOUNTS="$flow_accounts" \
            ZONES_BENCH_SETUP_MAX_CONCURRENT="$(( flow_accounts > flow_concurrent ? flow_accounts : flow_concurrent ))" \
            ZONES_BENCH_OUTPUT="$dir/txgen" ZONES_BENCH_REPORT="$dir/report.json" \
            ZONES_BENCH_SPF_RANGE="$dir/spf-range.env" ZONES_BENCH_RUN_ID="${out##*/}" \
            zones/contrib/bench/run-neobank-private-flow.sh
    ) >"$dir/run.log" 2>&1 || { tail -30 "$dir/run.log" >&2; return 1; }
}

started_at=$SECONDS
failures=0
IFS=, read -r -a preset_list <<<"$presets"
for preset in "${preset_list[@]}"; do
    [[ -n "$preset" ]] || continue
    for run in $(seq 1 "$runs"); do
        dir="$out/latency/$preset/run-$run"
        run_started=$SECONDS
        log "latency $preset run $run/$runs"
        export ZONES_BENCH_ACCOUNTS="$accounts" ZONES_BENCH_NEOBANK_PRESET="$preset"
        export ZONES_BENCH_COUNT="$count" ZONES_BENCH_TPS="$tps" ZONES_BENCH_MAX_CONCURRENT="$max_concurrent"
        if topology_up "$dir" && run_flow "$dir" "$preset" "$count" "$tps" "$max_concurrent" "$accounts"; then
            log "latency $preset run $run passed in $((SECONDS - run_started))s"
        else
            log "latency $preset run $run FAILED; see $dir"
            failures=$((failures + 1))
        fi
        topology_down
    done
done

# Throughput: one topology per preset, then increasing in-flight levels with an
# open start rate, so the in-flight cap sets the load. A level that fails, or
# whose p50 exceeds the first level's by more than two L1 blocks (1000 ms), ends
# the sweep.
sweep_attempts="$out/sweep-attempts.jsonl"
: >"$sweep_attempts"
record_sweep_attempt() {
    jq -nc --arg preset "$1" --argjson in_flight "$2" --arg status "$3" \
        '{preset:$preset,in_flight:$in_flight,status:$status}' >>"$sweep_attempts"
}

sweep_p50() {
    jq -er '
        def metric: type == "number" and isfinite and . >= 0;
        select(.failed == 0 and .timed_out == 0 and .started == .completed and .completed > 0)
        | select(.completed_scenarios_per_second | metric)
        | .client_observed_e2e_latency
        | select((.p95_ms | metric) and (.p50_ms | metric))
        | .p50_ms
    ' "$1"
}

IFS=, read -r -a sweep_preset_list <<<"$sweep_presets"
for preset in "${sweep_preset_list[@]}"; do
    [[ -n "$preset" ]] || continue
    dir="$out/throughput/$preset"
    log "throughput $preset: starting topology"
    export ZONES_BENCH_ACCOUNTS="$sweep_accounts" ZONES_BENCH_NEOBANK_PRESET="$preset"
    export ZONES_BENCH_COUNT=$((max_level * 4)) ZONES_BENCH_TPS=1000 ZONES_BENCH_MAX_CONCURRENT="$max_level"
    if ! topology_up "$dir"; then
        record_sweep_attempt "$preset" "${sweep_level_list[0]}" topology_failed
        failures=$((failures + 1))
        topology_down
        continue
    fi
    first_p50=""
    for level in "${sweep_level_list[@]}"; do
        level_count=$(( level * 4 > 32 ? level * 4 : 32 ))
        level_dir="$dir/in-flight-$level"
        report="$level_dir/report.json"
        status=completed
        if ! run_flow "$level_dir" "$preset" "$level_count" 1000 "$level" "$sweep_accounts"; then
            status=runner_failed
        elif ! p50="$(sweep_p50 "$report")"; then
            status=invalid_report
        fi
        record_sweep_attempt "$preset" "$level" "$status"
        if [[ "$status" != completed ]]; then
            log "throughput $preset in-flight=$level: $status; see $level_dir"
            [[ -n "$first_p50" ]] || failures=$((failures + 1))
            break
        fi
        log "throughput $preset in-flight=$level: $(jq -r '.completed_scenarios_per_second' "$report")/s p50=${p50}ms"
        [[ -n "$first_p50" ]] || first_p50="$p50"
        if jq -ne --argjson p "$p50" --argjson f "$first_p50" '$p > $f + 1000' >/dev/null; then
            log "throughput $preset: latency degraded at in-flight=$level"
            break
        fi
    done
    topology_down
done

jq -n --arg ref "$ref" --arg sha "$sha" --arg hardfork "$hardfork" --arg earn "$earn_sha" \
    --arg harness_mode "$harness_mode" --arg harness_digest "$harness_digest" \
    --arg txgen "$TXGEN_REF" --arg host "$(hostname)" --argjson cpus "$(nproc)" \
    --argjson runs "$runs" --argjson count "$count" --argjson tps "$tps" \
    --argjson max_concurrent "$max_concurrent" --argjson accounts "$accounts" \
    --argjson batch_interval_blocks "$batch_interval_blocks" \
    --argjson elapsed_secs "$((SECONDS - started_at))" --argjson failures "$failures" \
    '{ref:$ref,sha:$sha,prover:"off (NoProof settlement, no enclave)",hardfork:$hardfork,
      earn:$earn,harness:{mode:$harness_mode,sha256:$harness_digest},
      txgen:$txgen,host:$host,cpus:$cpus,runs:$runs,count:$count,tps:$tps,
      max_concurrent:$max_concurrent,accounts:$accounts,batch_interval_blocks:$batch_interval_blocks,
      elapsed_secs:$elapsed_secs,failures:$failures}' >"$out/metadata.json"
python3 "$SCRIPT_DIR/latency-summary.py" "$out" | tee "$out/summary.json"
(( failures == 0 )) || die "$failures benchmark runs failed; see $out"
