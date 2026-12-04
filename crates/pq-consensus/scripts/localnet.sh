#!/usr/bin/env bash
# Runs a localnet of validators built with SLH-DSA consensus, checks that they
# finalize the same blocks across epoch boundaries, and sends a transaction.
#
# Build first (from the repository root):
#   cargo build --profile profiling --features jemalloc,asm-keccak,pq-consensus --bin tempo
#   cargo build --profile profiling -p tempo-xtask
#
# Usage: crates/pq-consensus/scripts/localnet.sh [validators=3] [seconds=120] [epoch length=20]
# Environment: TEMPO_BIN, XTASK_BIN (default target/profiling/{tempo,tempo-xtask}),
# LOCALNET_DIR (default ./localnet-pq), NODE_ARGS (extra `tempo node` flags, such as
# "--engine.storage-worker-count 2 --engine.account-worker-count 2" on hosts with a
# low thread limit), CPUS_PER_NODE (pin each node to that many CPUs with taskset,
# which also shrinks its thread pools).
set -u
N=${1:-3}
DURATION=${2:-120}
EPOCH_LENGTH=${3:-20}
TARGET=${CARGO_TARGET_DIR:-target}
BIN=${TEMPO_BIN:-$TARGET/profiling/tempo}
XTASK=${XTASK_BIN:-$TARGET/profiling/tempo-xtask}
D=${LOCALNET_DIR:-$PWD/localnet-pq}
# First account of the default "test … junk" mnemonic, funded in genesis.
SENDER_KEY=0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80
TOKEN=0x20c0000000000000000000000000000000000000

VALS=""
for i in $(seq 0 $((N - 1))); do
  VALS="$VALS 127.0.0.$((i + 1)):$((8000 + i * 100))"
done

rm -rf "$D"
mkdir -p "$D"
"$XTASK" generate-localnet -o "$D" --accounts 10 --epoch-length "$EPOCH_LENGTH" \
  --validators "$(echo $VALS | tr ' ' ',')" --seed 1 --force > "$D.generate.log" 2>&1 \
  || { echo "generate-localnet failed"; tail -20 "$D.generate.log"; exit 1; }

PEERS=""
for addr in $VALS; do
  ip=${addr%:*}; port=${addr#*:}
  id=$(tr -d '[:space:]' < "$D/$addr/enode.identity")
  PEERS="${PEERS:+$PEERS,}enode://$id@$ip:$((port + 1))"
done

PIDS=""
i=0
for addr in $VALS; do
  ip=${addr%:*}; port=${addr#*:}; dir="$D/$addr"
  printf 'tempo-localnet-signing-key-secret\n' > "$dir/secret"; chmod 600 "$dir/secret"
  PIN=()
  if [ -n "${CPUS_PER_NODE:-}" ]; then
    first=$(( i * CPUS_PER_NODE % $(nproc) ))
    cpus=$(for c in $(seq 0 $((CPUS_PER_NODE - 1))); do echo $(( (first + c) % $(nproc) )); done | paste -sd,)
    PIN=(taskset -c "$cpus")
  fi
  "${PIN[@]}" "$BIN" node --chain "$D/genesis.json" --datadir "$dir" \
    --http --http.addr 127.0.0.1 --http.port $((8545 + i)) --http.api all \
    --ipcpath "$dir/reth.ipc" --metrics 127.0.0.1:$((9001 + i)) \
    --consensus.signing-key "$dir/signing.key" --consensus.secret "$dir/secret" \
    --consensus.pq-validators "$D/pq-validators.txt" \
    --consensus.listen-address "$ip:$port" --consensus.metrics-address "127.0.0.1:$((port + 2))" \
    --trusted-peers "$PEERS" --port $((port + 1)) --discovery.port $((port + 1)) \
    --discovery.v5.port $((port + 4)) --p2p-secret-key "$dir/enode.key" --authrpc.port $((port + 3)) \
    --consensus.use-local-defaults --consensus.bypass-ip-check ${NODE_ARGS:-} \
    > "$D/node$i.log" 2>&1 &
  PIDS="$PIDS $!"
  i=$((i + 1))
done
trap 'kill $PIDS 2>/dev/null; wait' EXIT

rpc() { # port method params
  curl -s -X POST -H 'content-type: application/json' \
    --data "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"$2\",\"params\":$3}" "http://127.0.0.1:$1"
}
finalized() { rpc "$1" eth_getBlockByNumber '["finalized",false]' | jq -r '.result.number // "0x0"'; }
hash_at() { rpc "$1" eth_getBlockByNumber "[\"$(printf '0x%x' "$2")\",false]" | jq -r '.result.hash // "none"'; }

sleep 20
SENT=0
for t in $(seq 20 20 "$DURATION"); do
  line="t=${t}s finalized:"
  for j in $(seq 0 $((N - 1))); do line="$line node$j=$(( $(finalized $((8545 + j))) ))"; done
  echo "$line"
  if [ "$SENT" = 0 ]; then
    RECIPIENT=$(cast wallet new --json | jq -r '(.data // .)[0].address')
    if TX=$(cast send --rpc-url http://127.0.0.1:8545 --private-key "$SENDER_KEY" --json \
      "$TOKEN" "transfer(address,uint256)" "$RECIPIENT" 1000 2>"$D/tx.err"); then
      echo "tx $(echo "$TX" | jq -r .transactionHash) status $(echo "$TX" | jq -r .status) in block $(( $(echo "$TX" | jq -r .blockNumber) ))"
      echo "recipient balance on node$((N - 1)): $(cast call --rpc-url http://127.0.0.1:$((8545 + N - 1)) "$TOKEN" 'balanceOf(address)(uint256)' "$RECIPIENT")"
      SENT=1
    else
      echo "tx failed: $(tail -1 "$D/tx.err")"
    fi
  fi
  if [ "$t" -lt "$DURATION" ]; then sleep 20; fi
done

min=$(( $(finalized 8545) ))
for j in $(seq 1 $((N - 1))); do f=$(( $(finalized $((8545 + j))) )); if [ "$f" -lt "$min" ]; then min=$f; fi; done
for h in $((min / 2)) $min; do
  line="height $h:"
  for j in $(seq 0 $((N - 1))); do line="$line $(hash_at $((8545 + j)) "$h")"; done
  echo "$line"
done
echo "epoch transitions on node0: $(grep -c 'boundary block finalized; entering the next epoch' "$D/node0.log")"
echo "ERROR lines on node0: $(grep -c ' ERROR ' "$D/node0.log")"
