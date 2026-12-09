// SPDX-License-Identifier: MIT
pragma solidity ^0.8.13;

/// @notice Stands in for the TIP-1189 GasBurn precompile, which forge's EVM does not provide.
/// @dev Burns by forwarding `amount` gas to a frame that hits INVALID, which consumes all of it.
///      Fails, consuming all forwarded gas, when less than `amount` is left. Unlike the
///      precompile, it also spends a few hundred gas of call overhead.
contract MockGasBurn {

    fallback() external {
        assembly ("memory-safe") {
            // The inner frame consumes everything forwarded to it.
            if iszero(calldatasize()) { invalid() }
            let amount := calldataload(4)
            // EIP-150 forwards at most 63/64 of the gas left.
            if lt(gas(), add(add(amount, div(amount, 63)), 1000)) { invalid() }
            pop(staticcall(amount, address(), 0, 0, 0, 0))
        }
    }

}
