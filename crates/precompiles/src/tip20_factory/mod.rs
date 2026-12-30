//! [TIP-20] token factory precompile — deploys new [TIP-20] tokens at deterministic addresses.
//!
//! [TIP-20]: <https://docs.tempo.xyz/protocol/tip20>

pub mod dispatch;

pub use tempo_contracts::precompiles::{
    ITIP20Factory, TIP20FactoryError, TIP20FactoryEvent, createTokenCall,
    createTokenWithDecimalsCall, createTokenWithLogoCall,
};
use tempo_precompiles_macros::contract;

use crate::{
    PATH_USD_ADDRESS, TIP20_FACTORY_ADDRESS,
    error::{Result, TempoPrecompileError},
    storage::Handler,
    tip20::{TIP20Error, TIP20Token, USD_CURRENCY},
    tip403_registry::{ITIP403Registry, TIP403Registry},
};
use alloy::{
    primitives::{Address, B256, keccak256},
    sol_types::SolValue,
};
use tempo_contracts::precompiles::DECIMALS;
use tempo_primitives::TempoAddressExt;
use tracing::trace;

/// Number of reserved addresses (0 to RESERVED_SIZE-1) that cannot be deployed via factory
const RESERVED_SIZE: u64 = 1024;

/// The only decimals besides [`DECIMALS`] that a token can be created with.
const ASSET_TOKEN_DECIMALS: u8 = 18;

/// Factory contract for deploying new TIP-20 tokens at deterministic addresses.
///
/// Tokens are deployed at `TIP20_PREFIX || keccak256(sender, salt)[..8]`.
/// The first 1024 addresses are reserved for protocol-deployed tokens.
///
/// The struct fields define the on-chain storage layout; the `#[contract]` macro generates the
/// storage handlers which provide an ergonomic way to interact with the EVM state.
#[contract(addr = TIP20_FACTORY_ADDRESS)]
pub struct TIP20Factory {}

/// Computes the deterministic TIP20 address from sender and salt.
/// Returns the address and the lower bytes used for derivation.
pub fn compute_tip20_address(sender: Address, salt: B256) -> (Address, u64) {
    let hash = keccak256((sender, salt).abi_encode());
    let id = u64::from_be_bytes(hash[..8].try_into().expect("8 bytes"));
    (Address::new_tip20(id), id)
}

// Precompile functions
impl TIP20Factory {
    /// Initializes the TIP-20 factory precompile.
    pub fn initialize(&mut self) -> Result<()> {
        self.__initialize()
    }

    /// Creates and initializes the precompile, for tests that don't exercise initialization.
    #[cfg(any(test, feature = "test-utils"))]
    pub fn initialized() -> Result<Self> {
        let mut this = Self::new();
        this.initialize()?;
        Ok(this)
    }

    /// Computes the deterministic address for a token given `sender` and `salt`. Reverts if the
    /// derived address falls within the reserved range (lower 8 bytes < `RESERVED_SIZE`).
    ///
    /// # Errors
    /// - `AddressReserved` — the derived address is in the reserved range
    pub fn get_token_address(&self, call: ITIP20Factory::getTokenAddressCall) -> Result<Address> {
        let (address, lower_bytes) = compute_tip20_address(call.sender, call.salt);

        // Check if address would be in reserved range
        if lower_bytes < RESERVED_SIZE {
            return Err(TempoPrecompileError::TIP20Factory(
                TIP20FactoryError::address_reserved(),
            ));
        }

        Ok(address)
    }

    /// Returns `true` if `token` has the correct TIP-20 prefix and has code deployed.
    pub fn is_tip20(&self, token: Address) -> Result<bool> {
        if !token.is_tip20() {
            return Ok(false);
        }
        // Check if the token has code deployed (non-empty code hash)
        self.storage
            .with_account_info(token, |info| Ok(!info.is_empty_code_hash()))
    }

    /// Deploys a new TIP-20 token at a deterministic address derived from `sender` and `salt`.
    ///
    /// Validates that the token does not already exist, the quote token is a deployed TIP-20 of
    /// a compatible currency, and the derived address is outside the reserved range. Initializes
    /// the token via [`TIP20Token::initialize`].
    ///
    /// # Errors
    /// - `TokenAlreadyExists` — a TIP-20 is already deployed at the derived address
    /// - `InvalidQuoteToken` — quote token is not a deployed TIP-20 or has incompatible currency
    /// - `AddressReserved` — the derived address is in the reserved range
    pub fn create_token(&mut self, sender: Address, call: createTokenCall) -> Result<Address> {
        trace!(%sender, ?call, "Create token");

        // Compute the deterministic address from sender and salt
        let (token_address, lower_bytes) = compute_tip20_address(sender, call.salt);

        if self.is_tip20(token_address)? {
            return Err(TempoPrecompileError::TIP20Factory(
                TIP20FactoryError::token_already_exists(token_address),
            ));
        }

        // Ensure that the quote token is a valid TIP20 that is currently deployed.
        if !self.is_tip20(call.quoteToken)? {
            return Err(TIP20Error::invalid_quote_token().into());
        }

        // If token is USD, its quote token must also be USD
        if call.currency == USD_CURRENCY
            && TIP20Token::from_address(call.quoteToken)?.currency()? != USD_CURRENCY
        {
            return Err(TIP20Error::invalid_quote_token().into());
        }

        // Check if address is in reserved range
        if lower_bytes < RESERVED_SIZE {
            return Err(TempoPrecompileError::TIP20Factory(
                TIP20FactoryError::address_reserved(),
            ));
        }

        TIP20Token::from_address(token_address)?.initialize(
            sender,
            &call.name,
            &call.symbol,
            &call.currency,
            call.quoteToken,
            call.admin,
        )?;

        self.emit_event(TIP20FactoryEvent::token_created(
            token_address,
            call.name,
            call.symbol,
            call.currency,
            call.quoteToken,
            call.admin,
            call.salt,
        ))?;

        Ok(token_address)
    }

    /// Creates a token and atomically sets its `logoURI` (TIP-1026).
    ///
    /// Behaves identically to [`Self::create_token`] plus, when `logoURI` is
    /// non-empty, writes the URI to the new token's storage and emits
    /// `LogoURIUpdated` from the new token's address with `updater = sender`.
    ///
    /// # Errors
    /// - All errors from [`Self::create_token`]
    /// - `LogoURITooLong` — `bytes(logoURI).length > 256`
    /// - `InvalidLogoURI` — `logoURI` is non-empty and fails validation
    pub fn create_token_with_logo(
        &mut self,
        sender: Address,
        call: createTokenWithLogoCall,
    ) -> Result<Address> {
        // Validate the logo URI up-front so a bad URI does not leave a partially-created token.
        if !call.logoURI.is_empty() {
            crate::tip20::TIP20Token::validate_logo_uri(&call.logoURI)?;
        }

        let token_address = self.create_token(
            sender,
            createTokenCall {
                name: call.name,
                symbol: call.symbol,
                currency: call.currency,
                quoteToken: call.quoteToken,
                admin: call.admin,
                salt: call.salt,
            },
        )?;

        if !call.logoURI.is_empty() {
            TIP20Token::from_address(token_address)?.write_logo_uri(sender, call.logoURI)?;
        }

        Ok(token_address)
    }

    /// Creates a token with the given decimals and transfer policy (TIP-1126).
    ///
    /// Behaves like [`Self::create_token_with_logo`] otherwise, and emits `TokenCreatedWithDecimals`
    /// last. The policy applies from the start: the token is never open to everybody first.
    ///
    /// # Errors
    /// - `InvalidDecimals` — `decimals` is neither 6 nor 18
    /// - `InvalidCurrency` — a `USD` token with 18 decimals. Fees and the stablecoin DEX compute
    ///   with 6 decimals
    /// - `InvalidTransferPolicyId` — the transfer policy does not exist
    /// - `InvalidName`, `InvalidSymbol` — the name or symbol does not have 1 to 31 bytes
    /// - All errors from [`Self::create_token_with_logo`]
    pub fn create_token_with_decimals(
        &mut self,
        sender: Address,
        call: createTokenWithDecimalsCall,
    ) -> Result<Address> {
        if ![DECIMALS, ASSET_TOKEN_DECIMALS].contains(&call.decimals) {
            return Err(TIP20FactoryError::invalid_decimals().into());
        }
        if call.decimals == ASSET_TOKEN_DECIMALS && call.currency == USD_CURRENCY {
            return Err(TIP20Error::invalid_currency().into());
        }
        let mut registry = TIP403Registry::new();
        if !registry.policy_exists(ITIP403Registry::policyExistsCall {
            policyId: call.transferPolicyId,
        })? {
            return Err(TIP20Error::invalid_transfer_policy_id().into());
        }
        TIP20Token::validate_name(&call.name)?;
        TIP20Token::validate_symbol(&call.symbol)?;

        let token_address = self.create_token_with_logo(
            sender,
            createTokenWithLogoCall {
                name: call.name,
                symbol: call.symbol,
                currency: call.currency,
                quoteToken: call.quoteToken,
                admin: call.admin,
                salt: call.salt,
                logoURI: call.logoURI,
            },
        )?;

        // A stored 0 reads as `DECIMALS`.
        if call.decimals != DECIMALS {
            TIP20Token::from_address(token_address)?
                .decimals
                .write(call.decimals)?;
        }
        registry.set_token_transfer_policy(token_address, call.transferPolicyId)?;

        self.emit_event(TIP20FactoryEvent::token_created_with_decimals(
            token_address,
            call.decimals,
            call.transferPolicyId,
        ))?;

        Ok(token_address)
    }

    /// Deploys a TIP-20 token at a reserved address (lower 8 bytes < `RESERVED_SIZE`). Used
    /// during genesis or hardforks to bootstrap protocol tokens like pathUSD.
    ///
    /// # Errors
    /// - `InvalidToken` — `address` does not have the TIP-20 prefix
    /// - `TokenAlreadyExists` — a TIP-20 is already deployed at `address`
    /// - `InvalidQuoteToken` — quote token is invalid, not deployed, or has incompatible
    ///   currency; pathUSD must use `Address::ZERO` as quote token
    /// - `AddressNotReserved` — the address is outside the reserved range
    pub fn create_token_reserved_address(
        &mut self,
        address: Address,
        name: &str,
        symbol: &str,
        currency: &str,
        quote_token: Address,
        admin: Address,
    ) -> Result<Address> {
        // Validate that the address has a TIP20 prefix
        if !address.is_tip20() {
            return Err(TIP20Error::invalid_token().into());
        }

        // Validate that the address is not already deployed
        if self.is_tip20(address)? {
            return Err(TempoPrecompileError::TIP20Factory(
                TIP20FactoryError::token_already_exists(address),
            ));
        }

        // quote_token must be address(0) or a valid TIP20
        if !quote_token.is_zero() {
            // pathUSD must set address(0) as the quote token
            // or the tip20 must be a valid deployed token
            if address == PATH_USD_ADDRESS || !self.is_tip20(quote_token)? {
                return Err(TIP20Error::invalid_quote_token().into());
            }
            // If token is USD, its quote token must also be USD
            if currency == USD_CURRENCY
                && TIP20Token::from_address(quote_token)?.currency()? != USD_CURRENCY
            {
                return Err(TIP20Error::invalid_quote_token().into());
            }
        }

        // Validate that the address is within the reserved range (TIP-20 ID < RESERVED_SIZE)
        if address.tip20_id().is_none_or(|id| id >= RESERVED_SIZE) {
            return Err(TempoPrecompileError::TIP20Factory(
                TIP20FactoryError::address_not_reserved(),
            ));
        }

        let mut token = TIP20Token::from_address(address)?;
        token.initialize(admin, name, symbol, currency, quote_token, admin)?;

        self.emit_event(TIP20FactoryEvent::token_created(
            address,
            name.into(),
            symbol.into(),
            currency.into(),
            quote_token,
            admin,
            B256::ZERO,
        ))?;

        Ok(address)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        PATH_USD_ADDRESS,
        error::TempoPrecompileError,
        storage::{ContractStorage, StorageCtx, hashmap::HashMapStorageProvider},
        test_util::{TIP20Setup, TIP403Setup, with_storage},
        tip20,
        tip403_registry::{ALLOW_ALL_POLICY_ID, REJECT_ALL_POLICY_ID},
    };
    use alloy::{
        primitives::{Address, IntoLogData, U256, address},
        sol_types::{SolCall, SolEvent},
    };
    use std::collections::HashSet;
    use tempo_chainspec::hardfork::TempoHardfork;
    use tempo_contracts::precompiles::ITIP20;
    use tempo_primitives::test_utils::actors;
    use test_case::test_case;

    #[test]
    fn test_is_initialized() -> eyre::Result<()> {
        let mut storage = HashMapStorageProvider::new(1);

        StorageCtx::enter(&mut storage, || {
            let mut factory = TIP20Factory::new();

            // Factory should not be initialized before initialize() call
            assert!(!factory.is_initialized()?);

            // After initialize(), factory should be initialized
            factory.initialize()?;
            assert!(factory.is_initialized()?);

            // Creating a new handle should still see initialized state
            let factory2 = TIP20Factory::new();
            assert!(factory2.is_initialized()?);

            Ok(())
        })
    }

    #[test]
    fn test_is_tip20() -> eyre::Result<()> {
        let mut storage = HashMapStorageProvider::new(1);
        let sender = Address::random();

        StorageCtx::enter(&mut storage, || {
            // Initialize pathUSD
            let _path_usd = TIP20Setup::path_usd(sender).apply()?;

            let factory = TIP20Factory::new();

            // PATH_USD should be valid (has code deployed)
            assert!(factory.is_tip20(PATH_USD_ADDRESS)?);

            // Address with TIP20 prefix but no code should be invalid
            let no_code_tip20 = address!("20C0000000000000000000000000000000000002");
            assert!(!factory.is_tip20(no_code_tip20)?);

            // Random address (wrong prefix) should be invalid
            assert!(!factory.is_tip20(Address::random())?);

            // Create a token via factory and verify it's valid
            let token = TIP20Setup::create("Test", "TST", sender).apply()?;
            assert!(factory.is_tip20(token.address())?);

            Ok(())
        })
    }

    #[test]
    fn test_get_token_address() -> eyre::Result<()> {
        let mut storage = HashMapStorageProvider::new(1);

        StorageCtx::enter(&mut storage, || {
            let factory = TIP20Factory::new();
            let sender = Address::random();
            let salt = B256::random();

            // get_token_address should return same address as compute_tip20_address
            let call = ITIP20Factory::getTokenAddressCall { sender, salt };
            let address = factory.get_token_address(call)?;
            let (expected, _) = compute_tip20_address(sender, salt);
            assert_eq!(address, expected);

            // Calling with same params should be deterministic
            let call2 = ITIP20Factory::getTokenAddressCall { sender, salt };
            assert_eq!(factory.get_token_address(call2)?, address);

            Ok(())
        })
    }

    #[test]
    fn test_compute_tip20_address_deterministic() {
        let sender1 = Address::random();
        let sender2 = Address::random();
        let salt1 = B256::random();
        let salt2 = B256::random();

        let (addr0, lower0) = compute_tip20_address(sender1, salt1);
        let (addr1, lower1) = compute_tip20_address(sender1, salt1);
        assert_eq!(addr0, addr1);
        assert_eq!(lower0, lower1);

        // Same salt with different senders should produce different addresses
        let (addr2, lower2) = compute_tip20_address(sender1, salt1);
        let (addr3, lower3) = compute_tip20_address(sender2, salt1);
        assert_ne!(addr2, addr3);
        assert_ne!(lower2, lower3);

        // Same sender with different salts should produce different addresses
        let (addr4, lower4) = compute_tip20_address(sender1, salt1);
        let (addr5, lower5) = compute_tip20_address(sender1, salt2);
        assert_ne!(addr4, addr5);
        assert_ne!(lower4, lower5);

        // All addresses should have TIP20 prefix
        assert!(addr1.is_tip20());
        assert!(addr2.is_tip20());
        assert!(addr3.is_tip20());
        assert!(addr4.is_tip20());
        assert!(addr5.is_tip20());
    }

    #[test]
    fn test_create_token() -> eyre::Result<()> {
        let mut storage = HashMapStorageProvider::new(1);
        let sender = Address::random();
        StorageCtx::enter(&mut storage, || {
            let mut factory = TIP20Setup::factory()?;
            let path_usd = TIP20Setup::path_usd(sender).apply()?;
            factory.clear_emitted_events();

            let salt1 = B256::random();
            let salt2 = B256::random();
            let call1 = createTokenCall {
                name: "Test Token 1".to_string(),
                symbol: "TEST1".to_string(),
                currency: "USD".to_string(),
                quoteToken: path_usd.address(),
                admin: sender,
                salt: salt1,
            };
            let call2 = createTokenCall {
                name: "Test Token 2".to_string(),
                symbol: "TEST2".to_string(),
                currency: "USD".to_string(),
                quoteToken: path_usd.address(),
                admin: sender,
                salt: salt2,
            };

            let token_addr_1 = factory.create_token(sender, call1.clone())?;
            let token_addr_2 = factory.create_token(sender, call2.clone())?;

            // Verify addresses are different
            assert_ne!(token_addr_1, token_addr_2);

            // Verify addresses have TIP20 prefix
            assert!(token_addr_1.is_tip20());
            assert!(token_addr_2.is_tip20());

            // Verify tokens are valid TIP20s
            assert!(factory.is_tip20(token_addr_1)?);
            assert!(factory.is_tip20(token_addr_2)?);

            // Verify event emission
            factory.assert_emitted_events(vec![
                TIP20FactoryEvent::token_created(
                    token_addr_1,
                    call1.name,
                    call1.symbol,
                    call1.currency,
                    call1.quoteToken,
                    call1.admin,
                    call1.salt,
                ),
                TIP20FactoryEvent::token_created(
                    token_addr_2,
                    call2.name,
                    call2.symbol,
                    call2.currency,
                    call2.quoteToken,
                    call2.admin,
                    call2.salt,
                ),
            ]);

            Ok(())
        })
    }

    #[test]
    fn test_create_token_selector_and_event_unchanged() {
        assert_eq!(
            createTokenCall::SELECTOR,
            [0x68, 0x13, 0x04, 0x45],
            "createToken selector must remain 0x68130445"
        );

        assert_eq!(
            ITIP20Factory::TokenCreated::SIGNATURE_HASH,
            alloy::primitives::b256!(
                "44f7b8011db3e3647a530b4ff635726de5fafc8fa8ad10f0f31c0eb9dd52fc65"
            ),
            "TokenCreated topic0 must remain unchanged"
        );
    }

    #[test]
    fn test_create_token_with_logo() -> eyre::Result<()> {
        let mut storage = HashMapStorageProvider::new(1);
        let sender = Address::random();
        // Use a distinct `admin` to lock in the spec-mandated
        // `updater = msg.sender` semantics for the deploy-time
        // `LogoURIUpdated` event (TIP-1026).
        let admin = Address::random();
        assert_ne!(sender, admin);

        StorageCtx::enter(&mut storage, || {
            let mut factory = TIP20Setup::factory()?;
            let path_usd = TIP20Setup::path_usd(sender).apply()?;
            factory.clear_emitted_events();

            let salt = B256::random();
            let logo_uri = "https://example.com/icon.svg".to_string();
            let call = createTokenWithLogoCall {
                name: "Logo Token".to_string(),
                symbol: "LOGO".to_string(),
                currency: "USD".to_string(),
                quoteToken: path_usd.address(),
                admin,
                salt,
                logoURI: logo_uri.clone(),
            };

            let token_addr = factory.create_token_with_logo(sender, call.clone())?;

            // Token deployed correctly
            assert!(token_addr.is_tip20());
            assert!(factory.is_tip20(token_addr)?);

            // logoURI is stored on the new token
            let token = TIP20Token::from_address(token_addr)?;
            assert_eq!(token.logo_uri()?, logo_uri);

            // The deploy-time LogoURIUpdated event uses `updater = msg.sender`
            // per TIP-1026.
            let logo_topic = ITIP20::LogoURIUpdated::SIGNATURE_HASH;
            let logo_event = token
                .emitted_events()
                .iter()
                .find(|e| e.topics().first() == Some(&logo_topic))
                .expect("LogoURIUpdated event missing")
                .clone();
            let decoded = ITIP20::LogoURIUpdated::decode_log_data(&logo_event).expect("decode log");
            assert_eq!(decoded.updater, sender);
            assert_eq!(decoded.newLogoURI, logo_uri);

            // Factory emits TokenCreated (unchanged signature)
            factory.assert_emitted_events(vec![TIP20FactoryEvent::TokenCreated(
                ITIP20Factory::TokenCreated {
                    token: token_addr,
                    name: call.name,
                    symbol: call.symbol,
                    currency: call.currency,
                    quoteToken: call.quoteToken,
                    admin: call.admin,
                    salt: call.salt,
                },
            )]);

            Ok(())
        })
    }

    #[test]
    fn test_create_token_with_logo_empty_uri_skips_event() -> eyre::Result<()> {
        let mut storage = HashMapStorageProvider::new(1);
        let sender = Address::random();

        StorageCtx::enter(&mut storage, || {
            let mut factory = TIP20Setup::factory()?;
            let path_usd = TIP20Setup::path_usd(sender).apply()?;
            factory.clear_emitted_events();

            let token_addr = factory.create_token_with_logo(
                sender,
                createTokenWithLogoCall {
                    name: "Empty Logo".to_string(),
                    symbol: "EMPTY".to_string(),
                    currency: "USD".to_string(),
                    quoteToken: path_usd.address(),
                    admin: sender,
                    salt: B256::random(),
                    logoURI: String::new(),
                },
            )?;

            // logoURI remains the default (empty)
            let token = TIP20Token::from_address(token_addr)?;
            assert_eq!(token.logo_uri()?, "");

            // No LogoURIUpdated event was emitted on the new token
            let logo_topic = ITIP20::LogoURIUpdated::SIGNATURE_HASH;
            assert!(
                !token
                    .emitted_events()
                    .iter()
                    .any(|e| e.topics().first() == Some(&logo_topic)),
                "LogoURIUpdated should not be emitted when logoURI is empty"
            );

            Ok(())
        })
    }

    #[test]
    fn test_create_token_with_logo_rejects_atomically() -> eyre::Result<()> {
        let mut storage = HashMapStorageProvider::new(1);
        let sender = Address::random();

        StorageCtx::enter(&mut storage, || {
            let mut factory = TIP20Setup::factory()?;
            let path_usd = TIP20Setup::path_usd(sender).apply()?;
            let salt = B256::random();

            let call = |logo_uri: &str| createTokenWithLogoCall {
                name: "Tok".to_string(),
                symbol: "TOK".to_string(),
                currency: "USD".to_string(),
                quoteToken: path_usd.address(),
                admin: sender,
                salt,
                logoURI: logo_uri.to_string(),
            };

            // (a1) Length cap: 257 bytes — one over the limit. Valid scheme
            // so we exercise the length check, not the URI/scheme check.
            let prefix = "https://example.com/";
            let too_long = format!("{prefix}{}", "a".repeat(257 - prefix.len()));
            assert_eq!(too_long.len(), 257);
            assert_eq!(
                factory.create_token_with_logo(sender, call(&too_long)),
                Err(TIP20Error::logo_uri_too_long().into())
            );

            // (a2) Disallowed scheme — `javascript:` is the canonical example
            // from the spec's security considerations.
            assert_eq!(
                factory.create_token_with_logo(sender, call("javascript:alert(1)")),
                Err(TIP20Error::invalid_logo_uri().into())
            );

            // (b) Atomicity: the same salt is reusable with a valid URI,
            // proving no partial token was left behind by either rejection.
            let token =
                factory.create_token_with_logo(sender, call("https://example.com/icon.svg"))?;
            assert!(factory.is_tip20(token)?);

            Ok(())
        })
    }

    /// A valid call for an 18-decimal asset token that everybody may hold.
    fn asset_token(admin: Address) -> createTokenWithDecimalsCall {
        createTokenWithDecimalsCall {
            name: "Acme Corp".to_string(),
            symbol: "ACME".to_string(),
            currency: "ACME".to_string(),
            quoteToken: PATH_USD_ADDRESS,
            admin,
            salt: B256::repeat_byte(0xac),
            logoURI: "https://example.com/acme.svg".to_string(),
            decimals: 18,
            transferPolicyId: ALLOW_ALL_POLICY_ID,
        }
    }

    /// A token created with decimals differs from one of the older overload only in its decimals,
    /// its policy and one more event. In particular it emits no `TransferPolicyUpdate`.
    #[test_case(6, "USD", ALLOW_ALL_POLICY_ID; "6 decimals in USD")]
    #[test_case(6, "ACME", REJECT_ALL_POLICY_ID; "6 decimals, nobody may hold it")]
    #[test_case(18, "ACME", ALLOW_ALL_POLICY_ID; "18 decimals")]
    #[test_case(18, "ACME", REJECT_ALL_POLICY_ID; "18 decimals, nobody may hold it")]
    fn create_token_with_decimals_adds_to_the_logo_overload(
        decimals: u8,
        currency: &str,
        policy: u64,
    ) -> eyre::Result<()> {
        let [sender, admin] = actors();
        let call = createTokenWithDecimalsCall {
            currency: currency.to_string(),
            decimals,
            transferPolicyId: policy,
            ..asset_token(admin)
        };
        let create = |with_decimals: bool| -> eyre::Result<_> {
            let mut storage = HashMapStorageProvider::new_with_spec(1, TempoHardfork::T17);
            let token = StorageCtx::enter(&mut storage, || -> eyre::Result<_> {
                TIP20Setup::path_usd(admin).apply()?;
                let mut factory = TIP20Setup::factory()?;
                let token = if with_decimals {
                    factory.create_token_with_decimals(sender, call.clone())?
                } else {
                    let call = call.clone();
                    let token = factory.create_token_with_logo(
                        sender,
                        createTokenWithLogoCall {
                            name: call.name,
                            symbol: call.symbol,
                            currency: call.currency,
                            quoteToken: call.quoteToken,
                            admin: call.admin,
                            salt: call.salt,
                            logoURI: call.logoURI,
                        },
                    )?;
                    TIP403Registry::new().set_token_transfer_policy(token, policy)?;
                    token
                };
                let handle = TIP20Token::from_address(token)?;
                assert_eq!(handle.decimals()?, if with_decimals { decimals } else { 6 });
                assert_eq!(handle.transfer_policy_id()?, policy);
                Ok(token)
            })?;
            let events = storage.events.clone();
            let slots: HashSet<_> = storage
                .into_storage()
                .filter(|(_, _, value)| !value.is_zero())
                .collect();
            Ok((token, events, slots))
        };

        let (token, mut events, mut slots) = create(false)?;
        let factory_events = events.get_mut(&TIP20_FACTORY_ADDRESS).unwrap();
        factory_events.push(
            TIP20FactoryEvent::token_created_with_decimals(token, decimals, policy).into_log_data(),
        );
        if decimals == 18 {
            slots.insert((token, tip20::slots::DECIMALS, U256::from(18)));
        }
        assert_eq!(create(true)?, (token, events, slots));
        Ok(())
    }

    /// The policy binds before the first mint, so a regulated token is never open to everybody.
    #[test]
    fn create_token_with_decimals_applies_the_policy_to_the_first_mint() -> eyre::Result<()> {
        let [admin, member, stranger] = actors();
        with_storage(TempoHardfork::T17, || {
            TIP20Setup::path_usd(admin).apply()?;
            let policy = TIP403Setup::whitelist(admin)
                .with_members([member])
                .apply()?;
            let token = TIP20Setup::factory()?.create_token_with_decimals(
                admin,
                createTokenWithDecimalsCall {
                    transferPolicyId: policy,
                    ..asset_token(admin)
                },
            )?;

            TIP20Setup::config(token)
                .with_mint(stranger, U256::ONE)
                .expect_tip20_err(TIP20Error::policy_forbids());
            TIP20Setup::config(token)
                .with_mint(member, U256::ONE)
                .apply()?;
            Ok(())
        })
    }

    /// Every argument is checked before anything is written, in the order TIP-1126 defines.
    #[test]
    fn create_token_with_decimals_checks_in_order() -> eyre::Result<()> {
        let admin = Address::random();
        let mut storage = HashMapStorageProvider::new_with_spec(1, TempoHardfork::T17);
        let taken = StorageCtx::enter(&mut storage, || {
            TIP20Setup::path_usd(admin).apply()?;
            TIP20Setup::factory()?.create_token_with_decimals(admin, asset_token(admin))
        })?;
        storage.reset_counters();

        StorageCtx::enter(&mut storage, || {
            let mut factory = TIP20Factory::new();
            // Everything is wrong at first. Each step repairs the argument that was refused.
            let mut call = createTokenWithDecimalsCall {
                name: String::new(),
                symbol: String::new(),
                currency: "USD".to_string(),
                quoteToken: Address::random(),
                logoURI: "javascript:alert(1)".to_string(),
                decimals: 8,
                transferPolicyId: 2,
                ..asset_token(admin)
            };
            let mut refused = |call: &createTokenWithDecimalsCall| {
                factory
                    .create_token_with_decimals(admin, call.clone())
                    .unwrap_err()
            };

            assert_eq!(refused(&call), TIP20FactoryError::invalid_decimals().into());
            call.decimals = 18;
            assert_eq!(refused(&call), TIP20Error::invalid_currency().into());
            call.currency = "ACME".to_string();
            assert_eq!(
                refused(&call),
                TIP20Error::invalid_transfer_policy_id().into()
            );
            call.transferPolicyId = REJECT_ALL_POLICY_ID;
            assert_eq!(refused(&call), TIP20Error::invalid_name().into());
            call.name = "Acme Corp".to_string();
            assert_eq!(refused(&call), TIP20Error::invalid_symbol().into());
            call.symbol = "ACME".to_string();
            assert_eq!(refused(&call), TIP20Error::invalid_logo_uri().into());
            call.logoURI = String::new();
            assert_eq!(
                refused(&call),
                TIP20FactoryError::token_already_exists(taken).into()
            );
            call.salt = B256::ZERO;
            assert_eq!(refused(&call), TIP20Error::invalid_quote_token().into());
        });
        assert_eq!(storage.counter_sstore(), 0);
        Ok(())
    }

    #[test_case(0)]
    #[test_case(1)]
    #[test_case(7)]
    #[test_case(17)]
    #[test_case(19)]
    #[test_case(255)]
    fn create_token_with_decimals_accepts_only_6_and_18(decimals: u8) {
        let admin = Address::random();
        with_storage(TempoHardfork::T17, || {
            TIP20Setup::create("Acme Corp", "ACME", admin)
                .currency("ACME")
                .with_decimals(decimals)
                .expect_err(TIP20FactoryError::invalid_decimals().into())
        });
    }

    /// The limits count bytes: 11 euro signs have 33. The older overloads still have no limit.
    #[test_case("", false; "empty")]
    #[test_case("A", true; "1 byte")]
    #[test_case("ABCDEFGHIJKLMNOPQRSTUVWXYZ01234", true; "31 bytes")]
    #[test_case("ABCDEFGHIJKLMNOPQRSTUVWXYZ012345", false; "32 bytes")]
    #[test_case("€€€€€€€€€€€", false; "11 characters")]
    fn create_token_with_decimals_limits_name_and_symbol(
        text: &'static str,
        accepted: bool,
    ) -> eyre::Result<()> {
        let admin = Address::random();
        with_storage(TempoHardfork::T17, || {
            let named = || TIP20Setup::create(text, "ACME", admin).currency("ACME");
            let with_symbol = || TIP20Setup::create("Acme Corp", text, admin).currency("ACME");
            if accepted {
                assert_eq!(named().with_decimals(6).apply()?.name()?, text);
                assert_eq!(with_symbol().with_decimals(6).apply()?.symbol()?, text);
            } else {
                named()
                    .with_decimals(6)
                    .expect_tip20_err(TIP20Error::invalid_name());
                with_symbol()
                    .with_decimals(6)
                    .expect_tip20_err(TIP20Error::invalid_symbol());
            }
            assert_eq!(named().apply()?.name()?, text);
            assert_eq!(with_symbol().apply()?.symbol()?, text);
            Ok(())
        })
    }

    #[test]
    fn test_create_token_invalid_quote_token() -> eyre::Result<()> {
        let mut storage = HashMapStorageProvider::new(1);
        let sender = Address::random();
        StorageCtx::enter(&mut storage, || {
            let mut factory = TIP20Setup::factory()?;
            TIP20Setup::path_usd(sender).apply()?;

            let invalid_call = createTokenCall {
                name: "Test Token".to_string(),
                symbol: "TEST".to_string(),
                currency: "USD".to_string(),
                quoteToken: Address::random(),
                admin: sender,
                salt: B256::random(),
            };

            let result = factory.create_token(sender, invalid_call);
            assert_eq!(
                result.unwrap_err(),
                TempoPrecompileError::TIP20(TIP20Error::invalid_quote_token())
            );
            Ok(())
        })
    }

    #[test]
    fn test_create_token_usd_with_non_usd_quote() -> eyre::Result<()> {
        let mut storage = HashMapStorageProvider::new(1);
        let sender = Address::random();
        StorageCtx::enter(&mut storage, || {
            let mut factory = TIP20Setup::factory()?;
            let _path_usd = TIP20Setup::path_usd(sender).apply()?;
            let eur_token = TIP20Setup::create("EUR Token", "EUR", sender)
                .currency("EUR")
                .apply()?;

            let invalid_call = createTokenCall {
                name: "USD Token".to_string(),
                symbol: "USDT".to_string(),
                currency: "USD".to_string(),
                quoteToken: eur_token.address(),
                admin: sender,
                salt: B256::random(),
            };

            let result = factory.create_token(sender, invalid_call);
            assert_eq!(
                result.unwrap_err(),
                TempoPrecompileError::TIP20(TIP20Error::invalid_quote_token())
            );
            Ok(())
        })
    }

    #[test]
    fn test_create_token_quote_token_not_deployed() -> eyre::Result<()> {
        let mut storage = HashMapStorageProvider::new(1);
        let sender = Address::random();
        StorageCtx::enter(&mut storage, || {
            let mut factory = TIP20Setup::factory()?;
            TIP20Setup::path_usd(sender).apply()?;

            // Create an address with TIP20 prefix but no code
            let non_existent_tip20 = address!("20C0000000000000000000000000000000009999");
            let invalid_call = createTokenCall {
                name: "Test Token".to_string(),
                symbol: "TEST".to_string(),
                currency: "USD".to_string(),
                quoteToken: non_existent_tip20,
                admin: sender,
                salt: B256::random(),
            };

            let result = factory.create_token(sender, invalid_call);
            assert_eq!(
                result.unwrap_err(),
                TempoPrecompileError::TIP20(TIP20Error::invalid_quote_token())
            );
            Ok(())
        })
    }

    #[test]
    fn test_create_token_already_deployed() -> eyre::Result<()> {
        let mut storage = HashMapStorageProvider::new(1);
        let sender = Address::random();
        StorageCtx::enter(&mut storage, || {
            let mut factory = TIP20Setup::factory()?;
            TIP20Setup::path_usd(sender).apply()?;

            let salt = B256::random();
            let create_token_call = createTokenCall {
                name: "Test Token".to_string(),
                symbol: "TEST".to_string(),
                currency: "USD".to_string(),
                quoteToken: PATH_USD_ADDRESS,
                admin: sender,
                salt,
            };

            let token = factory.create_token(sender, create_token_call.clone())?;
            let result = factory.create_token(sender, create_token_call);
            assert_eq!(
                result.unwrap_err(),
                TempoPrecompileError::TIP20Factory(TIP20FactoryError::TokenAlreadyExists(
                    ITIP20Factory::TokenAlreadyExists { token }
                ))
            );

            Ok(())
        })
    }

    #[test]
    fn test_create_token_reserved_address_rejects_invalid_prefix() -> eyre::Result<()> {
        let mut storage = HashMapStorageProvider::new(1);
        let admin = Address::random();

        StorageCtx::enter(&mut storage, || {
            let mut factory = TIP20Factory::initialized()?;

            let result = factory.create_token_reserved_address(
                Address::random(), // No TIP20 prefix
                "Test",
                "TST",
                "USD",
                Address::ZERO,
                admin,
            );

            assert_eq!(
                result.unwrap_err(),
                TempoPrecompileError::TIP20(TIP20Error::invalid_token())
            );

            Ok(())
        })
    }

    #[test]
    fn test_create_token_reserved_address_rejects_already_deployed() -> eyre::Result<()> {
        let mut storage = HashMapStorageProvider::new(1);
        let admin = Address::random();

        StorageCtx::enter(&mut storage, || {
            let mut factory = TIP20Factory::initialized()?;

            factory.create_token_reserved_address(
                PATH_USD_ADDRESS,
                "pathUSD",
                "pathUSD",
                "USD",
                Address::ZERO,
                admin,
            )?;

            let result = factory.create_token_reserved_address(
                PATH_USD_ADDRESS,
                "pathUSD",
                "pathUSD",
                "USD",
                Address::ZERO,
                admin,
            );

            assert_eq!(
                result.unwrap_err(),
                TempoPrecompileError::TIP20Factory(TIP20FactoryError::token_already_exists(
                    PATH_USD_ADDRESS
                ))
            );

            Ok(())
        })
    }

    #[test]
    fn test_create_token_reserved_address_rejects_non_usd_quote_for_usd_token() -> eyre::Result<()>
    {
        let mut storage = HashMapStorageProvider::new(1);
        let admin = Address::random();

        StorageCtx::enter(&mut storage, || {
            let eur_token = TIP20Setup::create("EUR Token", "EUR", admin)
                .currency("EUR")
                .apply()?;

            let mut factory = TIP20Factory::new();

            let result = factory.create_token_reserved_address(
                address!("20C0000000000000000000000000000000000001"), // reserved address
                "Test USD",
                "TUSD",
                "USD",
                eur_token.address(),
                admin,
            );

            assert_eq!(
                result.unwrap_err(),
                TempoPrecompileError::TIP20(TIP20Error::invalid_quote_token())
            );

            Ok(())
        })
    }

    #[test]
    fn test_create_token_reserved_address_rejects_non_reserved_address() -> eyre::Result<()> {
        let mut storage = HashMapStorageProvider::new(1);
        let admin = Address::random();

        StorageCtx::enter(&mut storage, || {
            let _path_usd = TIP20Setup::path_usd(admin).apply()?;
            let mut factory = TIP20Factory::new();

            // 0x9999 = 39321 > 1024 (RESERVED_SIZE)
            let non_reserved = address!("20C0000000000000000000000000000000009999");

            let result = factory.create_token_reserved_address(
                non_reserved,
                "Test",
                "TST",
                "USD",
                PATH_USD_ADDRESS,
                admin,
            );

            assert_eq!(
                result.unwrap_err(),
                TempoPrecompileError::TIP20Factory(TIP20FactoryError::address_not_reserved())
            );

            Ok(())
        })
    }

    #[test]
    fn test_create_token_reserved_address_requires_zero_addr_as_first_quote() -> eyre::Result<()> {
        let mut storage = HashMapStorageProvider::new(1);
        let admin = Address::random();

        StorageCtx::enter(&mut storage, || {
            let mut factory = TIP20Factory::initialized()?;

            // Try to create PATH_USD with a non-deployed TIP20 as quote_token
            let result = factory.create_token_reserved_address(
                PATH_USD_ADDRESS,
                "pathUSD",
                "pathUSD",
                "USD",
                address!("20C0000000000000000000000000000000000001"),
                admin,
            );
            assert!(matches!(
                result,
                Err(TempoPrecompileError::TIP20(TIP20Error::InvalidQuoteToken(
                    _
                )))
            ));

            // Only possible to deploy PATH_USD (the first token) without a quote token
            factory.create_token_reserved_address(
                PATH_USD_ADDRESS,
                "pathUSD",
                "pathUSD",
                "USD",
                Address::ZERO,
                admin,
            )?;

            Ok(())
        })
    }

    #[test]
    fn test_path_usd_requires_zero_quote_token() -> eyre::Result<()> {
        let mut storage = HashMapStorageProvider::new(1);
        let admin = Address::random();

        StorageCtx::enter(&mut storage, || {
            let mut factory = TIP20Factory::initialized()?;

            let other_usd = factory.create_token_reserved_address(
                address!("20C0000000000000000000000000000000000001"),
                "testUSD",
                "testUSD",
                "USD",
                Address::ZERO,
                admin,
            )?;

            let result = factory.create_token_reserved_address(
                PATH_USD_ADDRESS,
                "pathUSD",
                "pathUSD",
                "USD",
                other_usd,
                admin,
            );
            assert!(matches!(
                result,
                Err(TempoPrecompileError::TIP20(TIP20Error::InvalidQuoteToken(
                    _
                )))
            ));

            factory.create_token_reserved_address(
                PATH_USD_ADDRESS,
                "pathUSD",
                "pathUSD",
                "USD",
                Address::ZERO,
                admin,
            )?;

            assert!(TIP20Token::from_address(PATH_USD_ADDRESS)?.is_initialized()?);

            Ok(())
        })
    }

    #[test]
    fn test_compute_tip20_address_returns_non_default() {
        let sender = Address::random();
        let salt = B256::random();

        let (address, lower_bytes) = compute_tip20_address(sender, salt);

        // Address should NOT be default
        assert_ne!(address, Address::ZERO);

        // Address should have TIP20 prefix
        assert!(address.is_tip20());

        // Same inputs should produce same outputs (deterministic)
        let (address2, lower_bytes2) = compute_tip20_address(sender, salt);
        assert_eq!(address, address2);
        assert_eq!(lower_bytes, lower_bytes2);

        // Different sender should produce different outputs
        let (address3, _) = compute_tip20_address(Address::random(), salt);
        assert_ne!(address, address3);

        // Different salt should produce different outputs
        let (address4, _) = compute_tip20_address(sender, B256::random());
        assert_ne!(address, address4);
    }

    #[test]
    fn test_get_token_address_returns_correct_address() -> eyre::Result<()> {
        let mut storage = HashMapStorageProvider::new(1);
        let sender = Address::random();

        StorageCtx::enter(&mut storage, || {
            let factory = TIP20Factory::new();

            // Use a salt that produces non-reserved address
            let salt = B256::repeat_byte(0xFF);

            let address =
                factory.get_token_address(ITIP20Factory::getTokenAddressCall { sender, salt })?;

            // Address should NOT be default
            assert_ne!(address, Address::ZERO);

            // Should have TIP20 prefix
            assert!(address.is_tip20());

            // Should be deterministic
            let address2 =
                factory.get_token_address(ITIP20Factory::getTokenAddressCall { sender, salt })?;
            assert_eq!(address, address2);

            Ok(())
        })
    }

    #[test]
    fn test_is_tip20_returns_correct_boolean() -> eyre::Result<()> {
        let mut storage = HashMapStorageProvider::new(1);
        let admin = Address::random();

        StorageCtx::enter(&mut storage, || {
            let factory = TIP20Factory::new();

            // Non-TIP20 address should return false
            let non_tip20 = Address::random();
            assert!(
                !factory.is_tip20(non_tip20)?,
                "Non-TIP20 address should return false"
            );

            // PATH_USD before deployment should return false (no code)
            assert!(
                !factory.is_tip20(PATH_USD_ADDRESS)?,
                "Undeployed TIP20 should return false"
            );

            // Deploy pathUSD
            TIP20Setup::path_usd(admin).apply()?;

            // Now PATH_USD should return true
            assert!(
                factory.is_tip20(PATH_USD_ADDRESS)?,
                "Deployed TIP20 should return true"
            );

            Ok(())
        })
    }

    #[test]
    fn test_get_token_address_reserved_boundary() {
        let sender = Address::ZERO;
        let salt = B256::repeat_byte(0xAB);
        let (_, lower_bytes) = compute_tip20_address(sender, salt);
        assert!(
            lower_bytes >= RESERVED_SIZE,
            "compute_tip20_address should produce non-reserved addresses for typical salts"
        );
    }
}
