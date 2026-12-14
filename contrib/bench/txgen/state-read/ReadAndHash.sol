// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

interface IBalance {
    function balanceOf(address) external view returns (uint256);
}

/// Benchmark-only independent EVM work, with four cold reads and no common writable slot.
/// An importer must agree with the speculative builder on every block-dependent input.
contract ReadAndHash {
    mapping(bytes32 => bytes32) public results;

    function run(address token, bytes32 seed, uint256 start, uint256 end, bytes32 salt, uint256 rounds) external {
        bytes32 x = keccak256(
            abi.encode(
                salt,
                block.number,
                block.timestamp,
                block.basefee,
                block.prevrandao,
                block.coinbase,
                blockhash(block.number - 1)
            )
        );
        for (uint256 i; i < 4; ++i) {
            uint256 index = start + uint256(keccak256(abi.encode(salt, i))) % (end - start);
            // Same low 160 bits and big-endian uint64 index as the bloat generator.
            // forge-lint: disable-next-line(unsafe-typecast)
            address account = address(uint160(uint256(keccak256(abi.encodePacked(seed, uint64(index))))));
            x = keccak256(abi.encode(x, IBalance(token).balanceOf(account)));
        }
        assembly ("memory-safe") {
            for { let j := 0 } lt(j, rounds) { j := add(j, 1) } {
                mstore(0, x)
                x := keccak256(0, 32)
            }
        }
        results[salt] = x;
    }
}
