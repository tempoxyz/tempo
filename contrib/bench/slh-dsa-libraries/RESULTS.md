# SLH-DSA owner approvals: benchmark results

Measured Dec 3, 2026 on one AMD EPYC 4585PX (16 cores / 32 threads, SHA-NI, AVX-512), 62 GiB.

![results](slh-dsa-bench.png)

## 1. Library comparison (`cargo bench` here, one pinned core, criterion medians)

32-byte message. rust-pq uses `slh_verify_internal` over the HashSLH-DSA M'; the others use pure SLH-DSA
with an empty context.

| Library | 128s verify | 256s verify | 128s sign | 256s sign |
| --- | ---: | ---: | ---: | ---: |
| rust-pq `platform-sha2` (this branch) | 28.9 µs | 147.9 µs | 18.8 ms | 77.9 ms |
| RustCrypto slh-dsa 0.2.0-rc.5 | 110.4 µs | 2,115 µs | 107.9 ms | 1,528 ms |
| PQClean SPHINCS+ r3 (pqcrypto-sphincsplus 0.7.2) | 157.8 µs | 537.5 µs | 100.3 ms | 320.0 ms |
| fips205 0.5.0 | 172.9 µs | 2,075 µs | 171.3 ms | 1,538 ms |
| rust-pq portable (the base branch) | 338.5 µs | 1,342 µs | 321.3 ms | 1,016 ms |

For reference: secp256k1 recover 21.6 µs and P256 verify 27.7 µs (`owner_approvals` bench).
2-of-2 quorum verify: ECDSA+ECDSA 43.2 µs, ECDSA+128s 50.2 µs (portable 346 µs), ECDSA+256s 177.3 µs
(portable 1.37 ms).

## 2. Node benchmark (`nu tempo.nu bench`, 3 consensus validators, txgen + bench send)

Presets `configurable-account` / `configurable-account-baseline`: TIP-20 transfers, 2,000 senders,
protocol nonces, the workload signed before the measured window (`TXGEN_PREGENERATE=1`), bloat 0,
gas limits 1T. txgen branch `tip-1190-configurable-accounts`.

| Sender | Tx size | Gas / transfer | Ceiling at mainnet params | Measured | Cores at 500 TPS (platform / portable) |
| --- | ---: | ---: | ---: | ---: | ---: |
| EOA secp256k1 | 213 B | 31,216 | 32,000 TPS (gas) | 19,771 TPS at 20k offered | 1.03 / n.a. |
| CA 2-of-2 ECDSA+ECDSA | 393 B | 35,996 | 27,800 TPS (gas) | 19,197 TPS at 20k offered | 1.19 / 1.21 |
| CA 2-of-2 ECDSA+SLH-DSA-128s | 8,221 B | 358,851 | 2,040 TPS (8 MiB block) | 1,800 TPS; 10k offered fills the pool | 1.44 / 2.26 |
| CA 2-of-2 ECDSA+SLH-DSA-256s | 30,215 B | 1,511,905 | 555 TPS (8 MiB block) | 510 TPS | 2.52 / 8.29 (falls to 485 TPS) |

Ceilings: 500M gas and the 8 MiB `MAX_RLP_BLOCK_SIZE` per 500 ms block. SLH-DSA blocks filled at
exactly 1,019 (128s) and 277 (256s) transactions. Cores are the summed CPU time of the three nodes
over the send window.

At the cap (1,800 TPS 128s, 520 TPS 256s), node cores: 128s 3.53 platform / 6.58 portable; 256s 2.53 / 8.36.
Block time p50 / p95 at 500 TPS: EOA 501 / 503 ms, 128s 506 / 510 ms, 256s 542 / 548 ms (portable 556 / 601 ms).

Reproduce:

```bash
export TEMPO_GENESIS_SLH_DSA_TIME=0 TXGEN_TEMPO_BIN=... TXGEN_BENCH_BIN=...   # txgen branch tip-1190-configurable-accounts
nu tempo.nu bench --mode consensus --preset configurable-account --tps 500 --duration 60 --accounts 2000 \
  --bloat 0 --no-infra --gas-limit 1000000000000 --general-gas-limit 1000000000000 \
  --bench-args=--signing-workers=30 \
  --bench-env "TXGEN_CONFIGURABLE_SECOND_OWNER=slh_dsa_128s TXGEN_CONFIGURABLE_GAS_LIMIT=1500000 TXGEN_PREGENERATE=1"
```
