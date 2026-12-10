crate::sol! {
    /// TIP-1189 GasBurn: consumes the gas its caller requests.
    #[derive(Debug, PartialEq, Eq)]
    #[sol(abi)]
    interface IGasBurn {
        /// @notice Consumes `amount` gas.
        /// @dev Fails, consuming all forwarded gas, if less than `amount` is available.
        function burnGas(uint256 amount) external view;
    }
}
