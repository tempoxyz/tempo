pub use ITIP20Factory::{
    ITIP20FactoryErrors as TIP20FactoryError, ITIP20FactoryEvents as TIP20FactoryEvent,
    createToken_0Call as createTokenCall, createToken_1Call as createTokenWithLogoCall,
    createToken_2Call as createTokenWithDecimalsCall,
};

crate::sol! {
  #[derive(Debug, PartialEq, Eq)]
    #[sol(abi)]
    #[allow(clippy::too_many_arguments)]
    interface ITIP20Factory {
        error AddressReserved();
        error AddressNotReserved();
        error InvalidQuoteToken();
        error TokenAlreadyExists(address token);
        /// @notice Decimals are neither 6 nor 18 (T17+).
        error InvalidDecimals();

        event TokenCreated(address indexed token, string name, string symbol, string currency, address quoteToken, address admin, bytes32 salt);
        /// @notice Emitted after the other creation events when a token is created with decimals (T17+).
        event TokenCreatedWithDecimals(address indexed token, uint8 decimals, uint64 transferPolicyId);

        function createToken(
            string memory name,
            string memory symbol,
            string memory currency,
            address quoteToken,
            address admin,
            bytes32 salt
        ) external returns (address);

        /// @notice Creates a token and sets its logoURI atomically (TIP-1026).
        /// @dev Solidity overload of `createToken` with an additional `logoURI` argument.
        ///      Reverts with `LogoURITooLong` if `bytes(logoURI).length > 256`, or
        ///      with `InvalidLogoURI` if `logoURI` is non-empty and either has no
        ///      parseable scheme or its scheme is not in the allow-list.
        function createToken(
            string memory name,
            string memory symbol,
            string memory currency,
            address quoteToken,
            address admin,
            bytes32 salt,
            string memory logoURI
        ) external returns (address);

        /// @notice Creates a token with the given decimals and transfer policy (TIP-1126, T17+).
        /// @dev Solidity overload of `createToken` with `logoURI`, `decimals` and `transferPolicyId`.
        ///      Reverts with `InvalidDecimals` unless `decimals` is 6 or 18, and with
        ///      `InvalidCurrency` if it is 18 and `currency` is `USD`.
        function createToken(
            string memory name,
            string memory symbol,
            string memory currency,
            address quoteToken,
            address admin,
            bytes32 salt,
            string memory logoURI,
            uint8 decimals,
            uint64 transferPolicyId
        ) external returns (address);

        function isTIP20(address token) public view returns (bool);

        function getTokenAddress(address sender, bytes32 salt) public pure returns (address);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy_primitives::{b256, hex};
    use alloy_sol_types::{SolCall, SolError, SolEvent};

    /// `sol!` numbers the `createToken` overloads in declaration order, so a new one goes last.
    #[test]
    fn create_token_aliases_keep_their_overloads() {
        assert_eq!(createTokenCall::SELECTOR, hex!("68130445"));
        assert_eq!(createTokenWithLogoCall::SELECTOR, hex!("5323d222"));
        assert_eq!(createTokenWithDecimalsCall::SELECTOR, hex!("b163d676"));
    }

    #[test]
    fn decimals_error_and_event_ids() {
        assert_eq!(ITIP20Factory::InvalidDecimals::SELECTOR, hex!("d25598a0"));
        assert_eq!(
            ITIP20Factory::TokenCreatedWithDecimals::SIGNATURE_HASH,
            b256!("0xb73d6afd0c2b2efed94549754b5d4e169acb4bbf9c3d71e1c624e38aae982942")
        );
    }
}
