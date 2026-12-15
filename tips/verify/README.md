# TIP Reference Contracts

Solidity reference implementations for TIPs, with Forge tests that run on stock Foundry:

- [TIP-1034](../tip-1034.md): `TIP20ChannelReserve`.
- [TIP-1091](../tip-1091.md): `ZoneFactory` and its `IZone` interfaces.

`lib/tempo-std` also provides the Solidity interfaces that `cargo xtask check-abi` compares against the Rust precompile ABIs.

## Running Tests

```bash
cd tips/verify
forge test
```
