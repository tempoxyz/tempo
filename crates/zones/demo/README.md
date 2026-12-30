# TIP-1126 demo

One stock (ACME) and one deposit token (dUSD) are held in two places: directly on Tempo and in a private zone. The
story has ten steps: issue both tokens, pay in private, rename the stock, split it, pay a dividend, pay interest,
seize shares, block a holder, buy everybody out, and check that everything adds up. The steps send real transactions
to nodes on this machine, read the results back and compare them with exact numbers.

T17, the hardfork that this needs, exists only on local nodes. The keys are public test keys. Don't send anything real
to them.

## Start it

From the root of the repository, or with `just demo-tip1126` in the folder `zones`:

```sh
cargo build --bin tempo --bin tempo-zone --bin tempo-zone-demo
target/debug/tempo-zone-demo
```

Then open <http://127.0.0.1:8126>. The first step runs by itself and takes about ten seconds. "Next step" runs one
step, "Run all" the rest, and "Start over" begins again with new chains. If a step fails, the page says why, and the
same button tries it again from where it stopped. Ctrl-C ends the demo with everything it started. `kill -9` does so
too, but leaves the data behind: in the folder of `--run-dir`, or else in `tempo-zone-demo-<process id>` in the system's
folder for temporary files.

`--run-all` runs every step without a page, prints every check, and fails if one of them does:

```sh
target/debug/tempo-zone-demo --run-all
```

| Flag | |
|---|---|
| `--port <port>` | Port of the page, 8126 by default. Only this machine can reach it |
| `--run-dir <folder>` | Where data and logs go. Every run gets a numbered folder in it |
| `--keep` | Leaves data and logs behind. `--run-all` also does when it fails |
| `--tempo`, `--tempo-zone` | The two node programs, if they are not next to the demo |

## The code

`Demo` in `src/demo.rs` holds only addresses and keys, so the same steps run on the nodes this program starts
(`src/nodes.rs`) and on the ones of a test. `src/steps.rs` tells the story, `src/board.rs` keeps what the page shows,
and `src/collect.rs` reads the chains in the background. A debug build reads `page/index.html` from disk, so a change
only needs a reload.

```sh
cargo nextest run -p zone-demo
cargo nextest run -p zone-node --test it -E 'test(tip1126_demo_e2e)'   # the whole story
```
