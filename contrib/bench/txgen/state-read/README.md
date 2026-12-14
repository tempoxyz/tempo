# State reader fixture

`StateReader` backs the `state-read-*` presets. The gas-saturating presets spend their gas on
TIP20 `balanceOf` reads of state-bloat accounts, so blocks filled with them measure
how fast validators execute cold storage reads. It is a local execution fixture:
chain 1337 only, no real funds.

| Preset | Reads | Notes |
|---|---|---|
| `state-read-cold` | random accounts across the bloat | |
| `state-read-hot` | random accounts among 100K | stays in page cache |
| `state-read-dependent` | each account from the previous balance, chained across transactions | nothing can be prefetched |
| `*-lowmem` / `*-disk` | as above | tempo-node capped at 45 GB / 16 GB |

The separate `state-read-hash` preset uses `ReadAndHash` to compare independent
execution rather than saturating a block with a few transactions. It reads four
TIP20 balances from the same bloat, hashes 512 times and writes one fresh slot.
The stored value depends on the transaction salt, block number, timestamp, base
fee, randomness, beneficiary and previous block hash. A stale speculative result
therefore changes the state root. Run on a disposable chain with state bloat.
For a matched comparison enable `--builder.quitter` on all T16 validators and
set `--engine.disable-bal-parallel-execution --engine.disable-bal-parallel-state-root`
on one receiver. With `--engine.slow-block-threshold 0`, compare the same block
hash on distinct receivers, not the builder or the persistence event.

## Running

Use `bloat=100`, `gas-limit=general-gas-limit=500000000` and a send rate the chain
can include, or the pre-measurement pool reset times out:

| Preset | `tps` | `max-concurrent-requests` |
|---|---|---|
| `state-read-cold`, `-hot`, `-lowmem` | 20 | 20 |
| `state-read-dependent` | 1 | 4 |
| `state-read-cold-disk` | 40 | 40 |

`bench-state-read-gate` (manual dispatch) runs `state-read-cold` and `state-read-dependent`
on the chosen ref after a gas pricing change, then `gate.py` reports the p99
worst-case block execution time for the feature phase against a 500 ms threshold (about
one block time). Validators run blocks of up to 4 transactions serially, so smaller blocks
are projected to 4 serial transactions; runs with fewer than 30 loaded blocks are inconclusive.

## Rebuild

Both artifacts use solc 0.8.30, optimizer 200 runs, Cancun EVM. For the hash fixture, substitute `ReadAndHash` for `StateReader` in the extraction command:

```sh
forge build --root contrib/bench/txgen/state-read --contracts . \
  --out "$PWD/.bench-tmp/state-read-out" --cache-path "$PWD/.bench-tmp/state-read-cache" \
  --use 0.8.30 --evm-version cancun --optimize --optimizer-runs 200
jq '{abi, bytecode: {object: .bytecode.object}}' \
  .bench-tmp/state-read-out/StateReader.sol/StateReader.json \
  > contrib/bench/txgen/state-read/StateReader.json
```
