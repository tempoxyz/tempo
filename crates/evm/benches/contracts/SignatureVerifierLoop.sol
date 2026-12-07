// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity 0.8.30;

interface ISignatureVerifier {
    function verify(address signer, bytes32 hash, bytes calldata signature) external view returns (bool);
}

/// Calls `ISignatureVerifier.verify(signer, hash, signature)` on the signature verifier precompile
/// in a loop until at most `reserve` gas remains, for the `signature_verifier_execution` bench.
///
/// The calldata is ABI-encoded into memory once and reused by every `STATICCALL`, so each
/// iteration only pays the call and the precompile, not memory expansion. Reverts unless every
/// call's outcome is `expected`: `true` for a successful call returning `true`, `false` for a
/// reverting one.
///
/// `SignatureVerifierLoop.bin-runtime` is its runtime bytecode, built with
/// `solc --optimize --optimize-runs 200 --evm-version cancun --bin-runtime` (solc 0.8.30).
contract SignatureVerifierLoop {
    address constant SIGNATURE_VERIFIER = 0x5165300000000000000000000000000000000000;

    function run(address signer, bytes32 hash, bytes calldata signature, bool expected, uint256 reserve)
        external
        view
        returns (uint256 calls)
    {
        bytes memory input = abi.encodeCall(ISignatureVerifier.verify, (signer, hash, signature));
        assembly ("memory-safe") {
            let ptr := add(input, 0x20)
            let len := mload(input)
            for {} gt(gas(), reserve) {} {
                mstore(0x00, 0)
                // Yul evaluates arguments right to left: read the output only after the call.
                let success := staticcall(gas(), SIGNATURE_VERIFIER, ptr, len, 0x00, 0x20)
                let ok := and(success, eq(mload(0x00), 1))
                if iszero(eq(ok, expected)) { revert(0, 0) }
                calls := add(calls, 1)
            }
        }
    }
}
