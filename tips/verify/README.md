# Tempo Specs

This directory contains Solidity spec verification tests and fuzz harnesses for Tempo's native precompile contracts.

`TempoTest.t.sol` assumes the Tempo precompiles already exist in the EVM and fails fast if they are missing.

## Profiles

The checked-in `foundry.toml` uses two profiles, which default to the Tempo T6 hardfork and run against a Tempo-native EVM with enabled Rust precompiles:

- `default`: config for standard Foundry build/fmt/ABI tasks. Lighter optimizer and fuzz settings, for quicker output.
- `next`: runs the suite against the next Tempo hardfork.

## Running Tests

Tests require a Tempo-capable `forge` binary.

Run the full suite:

```bash
cd tips/verify
forge test
```

Run with verbose output:

```bash
forge test -vvv
```

Run a specific test:

```bash
forge test --match-test test_mint
```

Run against the next hardfork, as CI does:

```bash
cd tips/verify
FOUNDRY_PROFILE=next forge test -vvv
```
