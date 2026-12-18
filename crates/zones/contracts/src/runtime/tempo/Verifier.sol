// SPDX-License-Identifier: MIT
pragma solidity ^0.8.13;

import {
    BlockTransition,
    DepositQueueTransition,
    IVerifier,
    TokenEnablementTransition
} from "../interfaces/IZone.sol";

/// @title Verifier
/// @notice Enshrined verifier system contract for zone proof/attestation verification.
///         Deployed by ZoneFactory — all zones share the same verifier instance.
///         Stub implementation that always returns true for prototyping.
contract Verifier is IVerifier {

    /// @inheritdoc IVerifier
    function verify(
        uint32,
        uint64,
        uint64,
        bytes32,
        uint64,
        uint256,
        BlockTransition calldata,
        DepositQueueTransition calldata,
        TokenEnablementTransition calldata,
        bytes32,
        bytes calldata,
        bytes calldata
    )
        external
        pure
        override
        returns (bool)
    {
        return true;
    }

    /// @inheritdoc IVerifier
    function verifyGenesis(
        uint32,
        uint64,
        bytes32,
        bytes calldata
    )
        external
        pure
        override
        returns (bool)
    {
        return true;
    }

}
