#!/usr/bin/env bash

set -eo pipefail

# List of crates to check for no_std compatibility.
# These crates are expected to build without std on bare-metal targets.
no_std_crates=(
    tempo-chainspec
    tempo-contracts
    tempo-hardfork
    tempo-primitives
    zone-primitives
)

for crate in "${no_std_crates[@]}"; do
    echo "Checking $crate..."
    cargo +stable build -p "$crate" --target riscv32imac-unknown-none-elf --no-default-features
done

# Also verify no_std + serde feature matrix on crates with serde-gated alloc/RLP modules.
for crate in tempo-hardfork zone-primitives; do
    echo "Checking $crate (no_std + serde)..."
    cargo +stable build -p "$crate" --target riscv32imac-unknown-none-elf --no-default-features --features serde
done

echo "All no_std checks passed!"
