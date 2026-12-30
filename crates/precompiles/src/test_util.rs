//! Test utilities for precompile dispatch testing

pub mod abi_conformance;
#[cfg(any(test, feature = "test-utils"))]
mod calls;
#[cfg(feature = "rpc-test-utils")]
mod rpc;
pub mod storage_conformance;

#[cfg(any(test, feature = "test-utils"))]
pub use calls::SetupCall;

/// Resolves a contract artifact within a Foundry output directory.
pub fn foundry_artifact_path(
    artifacts: &std::path::Path,
    source: &str,
    contract: &str,
) -> std::path::PathBuf {
    artifacts.join(source).join(format!("{contract}.json"))
}

#[cfg(any(test, feature = "test-utils"))]
use crate::account_keychain::{AccountKeychain, KeyRestrictions, SignatureType};
use crate::{
    PATH_USD_ADDRESS, Precompile, Result,
    address_registry::{AddressRegistry, IAddressRegistry},
    storage::{ContractStorage, StorageCtx, hashmap::HashMapStorageProvider},
    tip20::{self, ITIP20, TIP20Token},
    tip20_factory::{self, TIP20Factory},
    tip403_registry::{ITIP403Registry, PolicyType, TIP403Registry},
};
#[cfg(any(test, feature = "test-utils"))]
use crate::{
    STABLECOIN_DEX_ADDRESS, error::TempoPrecompileError, stablecoin_dex::StablecoinDEX,
    tip_fee_manager::TipFeeManager, tip403_registry::ALLOW_ALL_POLICY_ID,
};
#[cfg(test)]
use alloy::primitives::Bytes;
use alloy::{
    primitives::{Address, B256, Log, U256, address, fixed_bytes, hex_literal::hex},
    sol_types::{SolError, SolEvent},
};
use evm2::PrecompileError;
#[cfg(test)]
use evm2::precompiles::PrecompileResult;
#[cfg(any(test, feature = "test-utils"))]
use tempo_contracts::precompiles::TIP20Error;
use tempo_contracts::precompiles::{ITIP20Factory, TIP20_FACTORY_ADDRESS, UnknownFunctionSelector};
#[cfg(any(test, feature = "test-utils"))]
use tempo_primitives::test_utils::salts;
use tempo_primitives::{MasterId, TempoAddressExt};

/// Returns the revert payload or panics with the unexpected EVM2 result.
#[cfg(test)]
pub fn revert_bytes(result: &PrecompileResult) -> &Bytes {
    match result {
        Err(PrecompileError::Revert(bytes)) => bytes,
        other => panic!("expected precompile revert, got {other:?}"),
    }
}

/// Checks that all selectors in an interface have dispatch handlers.
///
/// Calls each selector with dummy parameters and checks for "Unknown function selector" errors.
/// Returns unsupported selectors as `(selector_bytes, function_name)` tuples.
pub fn check_selector_coverage<P: Precompile>(
    precompile: &mut P,
    selectors: &[[u8; 4]],
    interface_name: &str,
    name_lookup: impl Fn([u8; 4]) -> Option<&'static str>,
) -> Vec<([u8; 4], &'static str)> {
    let mut unsupported_selectors = Vec::new();

    for selector in selectors.iter() {
        let mut calldata = selector.to_vec();
        // Add some dummy data for functions that require parameters
        calldata.extend_from_slice(&[0u8; 32]);

        let result = precompile.call(&calldata, Address::ZERO);

        let is_unsupported = matches!(
            &result,
            Err(PrecompileError::Revert(bytes))
                if UnknownFunctionSelector::abi_decode(bytes).is_ok()
        );

        if is_unsupported && let Some(name) = name_lookup(*selector) {
            unsupported_selectors.push((*selector, name));
        }
    }

    // Print unsupported selectors for visibility
    if !unsupported_selectors.is_empty() {
        eprintln!("Unsupported {interface_name} selectors:");
        for (selector, name) in &unsupported_selectors {
            eprintln!("  - {name} ({selector:?})");
        }
    }

    unsupported_selectors
}

/// Asserts that multiple selector coverage checks all pass (no unsupported selectors).
///
/// Takes an iterator of unsupported selector results and panics if any are found.
pub fn assert_full_coverage(results: impl IntoIterator<Item = Vec<([u8; 4], &'static str)>>) {
    let all_unsupported: Vec<_> = results
        .into_iter()
        .flat_map(|r| r.into_iter())
        .map(|(_, name)| name)
        .collect();

    assert!(
        all_unsupported.is_empty(),
        "Found {} unsupported selectors: {:?}",
        all_unsupported.len(),
        all_unsupported
    );
}

/// Creates a test [`HashMapStorageProvider`] (chain ID 1) paired with a random address.
pub fn setup_storage() -> (HashMapStorageProvider, Address) {
    (HashMapStorageProvider::new(1), Address::random())
}

/// Runs `f` in a [`StorageCtx`] over a fresh [`HashMapStorageProvider`] (chain ID 1) at `spec`.
pub fn with_storage<R>(spec: tempo_chainspec::hardfork::TempoHardfork, f: impl FnOnce() -> R) -> R {
    StorageCtx::enter(&mut HashMapStorageProvider::new_with_spec(1, spec), f)
}

/// Setup mode - determines how the token is obtained.
#[derive(Default, Clone)]
#[cfg(any(test, feature = "test-utils"))]
enum Action {
    #[default]
    /// Ensure pathUSD (token 0) is deployed and configure it.
    PathUSD,

    /// Create and configure a new token using the TIP20Factory.
    CreateToken {
        name: &'static str,
        symbol: &'static str,
        currency: String,
    },
    /// Configure an existing token at the given address
    ConfigureToken { address: Address },
}

/// Helper for TIP20 token setup in tests.
///
/// Supports creating new tokens, configuring pathUSD, or modifying existing tokens.
/// Uses a chainable API for role grants, minting, approvals, and rewards.
///
/// # Examples
///
/// ```ignore
/// // Initialize and configure pathUSD
/// TIP20Setup::path_usd(admin)
///     .with_issuer(admin)
///     .apply()?;
///
/// // Create a new token
/// let token = TIP20Setup::new("MyToken", "MTK", admin)
///     .with_mint(user, amount)
///     .apply()?;
///
/// // Configure an existing token
/// TIP20Setup::from_address(token_address, admin)
///     .with_mint(user, amount)
///     .apply()?;
/// ```
#[derive(Default)]
#[cfg(any(test, feature = "test-utils"))]
pub struct TIP20Setup {
    action: Action,
    quote_token: Option<Address>,
    decimals: Option<u8>,
    admin: Option<Address>,
    salt: Option<B256>,
    roles: Vec<(Address, B256)>,
    mints: Vec<(Address, U256)>,
    approvals: Vec<(Address, Address, U256)>,
    transfer_policy: Option<TIP403Setup>,
    clear_events: bool,
}

#[cfg(any(test, feature = "test-utils"))]
impl TIP20Setup {
    /// Configure pathUSD (token 0).
    pub fn path_usd(admin: Address) -> Self {
        Self {
            action: Action::PathUSD,
            admin: Some(admin),
            ..Default::default()
        }
    }

    /// Create a new token via factory. Ensures that `pathUSD` and `TIP20Factory` are initialized.
    ///
    /// Defaults to `currency: "USD"`, `quote_token: pathUSD`
    pub fn create(name: &'static str, symbol: &'static str, admin: Address) -> Self {
        Self {
            action: Action::CreateToken {
                name,
                symbol,
                currency: "USD".into(),
            },
            admin: Some(admin),
            ..Default::default()
        }
    }

    /// Configure an existing token at the given address.
    pub fn config(address: Address) -> Self {
        Self {
            action: Action::ConfigureToken { address },
            ..Default::default()
        }
    }

    /// Clear the emitted events of the token when `apply()` is called.
    ///
    /// SAFETY: the caller must ensure the test uses `HashMapStorageProvider`.
    pub fn clear_events(mut self) -> Self {
        self.clear_events = true;
        self
    }

    /// Set the token currency (default: "USD"). Only applies to new tokens.
    pub fn currency(mut self, currency: impl Into<String>) -> Self {
        if let Action::CreateToken {
            currency: ref mut c,
            ..
        } = self.action
        {
            *c = currency.into();
        }
        self
    }

    /// Set a custom quote token (default: pathUSD).
    pub fn quote_token(mut self, token: Address) -> Self {
        self.quote_token = Some(token);
        self
    }

    /// Create the token through the factory overload that takes decimals (T17+). Only applies to new
    /// tokens.
    pub fn with_decimals(mut self, decimals: u8) -> Self {
        self.decimals = Some(decimals);
        self
    }

    /// Set a custom salt for token address derivation (default: random).
    pub fn with_salt(mut self, salt: B256) -> Self {
        self.salt = Some(salt);
        self
    }

    /// Set the admin address explicitly. Required for `config()` when using `with_mint()`.
    pub fn with_admin(mut self, admin: Address) -> Self {
        self.admin = Some(admin);
        self
    }

    /// Grant ISSUER_ROLE to an account.
    pub fn with_issuer(self, account: Address) -> Self {
        self.with_role(account, tip20::ISSUER_ROLE)
    }

    /// Grant an arbitrary role to an account.
    pub fn with_role(mut self, account: Address, role: B256) -> Self {
        self.roles.push((account, role));
        self
    }

    /// Mint tokens to an address after creation, granting the admin ISSUER_ROLE if it lacks it.
    pub fn with_mint(mut self, to: Address, amount: U256) -> Self {
        self.mints.push((to, amount));
        self
    }

    /// Set an approval from owner to spender.
    pub fn with_approval(mut self, owner: Address, spender: Address, amount: U256) -> Self {
        self.approvals.push((owner, spender, amount));
        self
    }

    /// Create `policy` and make it the token's transfer policy, after mints and approvals.
    pub fn with_transfer_policy(mut self, policy: TIP403Setup) -> Self {
        self.transfer_policy = Some(policy);
        self
    }

    /// Initialize pathUSD if needed and return it.
    fn path_usd_inner(&self) -> Result<TIP20Token> {
        if is_initialized(PATH_USD_ADDRESS)? {
            return TIP20Token::from_address(PATH_USD_ADDRESS);
        }

        let admin = self
            .admin
            .expect("pathUSD is uninitialized and requires an admin");

        Self::factory()?.create_token_reserved_address(
            PATH_USD_ADDRESS,
            "pathUSD",
            "pathUSD",
            "USD",
            Address::ZERO,
            admin,
        )?;

        TIP20Token::from_address(PATH_USD_ADDRESS)
    }

    /// Returns the [`TIP20Factory`], initializing it if not yet deployed.
    pub fn factory() -> Result<TIP20Factory> {
        let mut factory = TIP20Factory::new();
        if !is_initialized(TIP20_FACTORY_ADDRESS)? {
            factory.initialize()?;
        }
        Ok(factory)
    }

    /// Applies the configuration and returns the fully configured [`TIP20Token`].
    pub fn apply(self) -> Result<TIP20Token> {
        let mut token = match self.action.clone() {
            Action::PathUSD => self.path_usd_inner()?,
            Action::CreateToken {
                name,
                symbol,
                currency,
            } => {
                let mut factory = Self::factory()?;
                self.path_usd_inner()?;

                let admin = self.admin.expect("initializing a token requires an admin");
                let quote = self.quote_token.unwrap_or(PATH_USD_ADDRESS);
                let salt = self.salt.unwrap_or_else(B256::random);
                let create = tip20_factory::createTokenCall {
                    name: name.to_string(),
                    symbol: symbol.to_string(),
                    currency,
                    quoteToken: quote,
                    admin,
                    salt,
                };
                let token_address = match self.decimals {
                    Some(decimals) => factory
                        .create_token_with_decimals(admin, with_decimals(create, decimals))?,
                    None => factory.create_token(admin, create)?,
                };
                TIP20Token::from_address(token_address)?
            }
            Action::ConfigureToken { address } => {
                assert!(
                    is_initialized(address)?,
                    "token not initialized, use `fn create` instead"
                );
                TIP20Token::from_address(address)?
            }
        };

        // Apply roles
        for (account, role) in self.roles {
            token.grant_role_internal(account, role)?;
        }

        // Resolved at most once, and only when a mint or the transfer policy needs it.
        let (mut admin, token_address) = (self.admin, token.address());
        let mut admin = || {
            *admin.get_or_insert_with(|| {
                get_tip20_admin(token_address).expect("unable to get token admin")
            })
        };

        // Apply mints
        if !self.mints.is_empty() {
            token.grant_role_internal(admin(), tip20::ISSUER_ROLE)?;
        }
        for (to, amount) in self.mints {
            token.mint(admin(), ITIP20::mintCall { to, amount })?;
        }

        // Apply approvals
        for (owner, spender, amount) in self.approvals {
            token.approve(owner, ITIP20::approveCall { spender, amount })?;
        }

        if let Some(policy) = self.transfer_policy {
            token.change_transfer_policy_id(
                admin(),
                ITIP20::changeTransferPolicyIdCall {
                    newPolicyId: policy.apply()?,
                },
            )?;
        }

        if self.clear_events {
            token.clear_emitted_events();
        }

        Ok(token)
    }

    /// Applies the configuration and asserts it fails with `expected`.
    pub fn expect_err(self, expected: TempoPrecompileError) {
        let result = self.apply();
        assert!(result.is_err_and(|err| err == expected));
    }

    /// Applies the configuration and asserts it fails with the given [`TIP20Error`].
    pub fn expect_tip20_err(self, expected: TIP20Error) {
        let result = self.apply();
        assert!(result.is_err_and(|err| err == TempoPrecompileError::TIP20(expected)));
    }
}

/// Extends `create` to the factory overload that takes decimals, without a logo and with the policy
/// an ordinary token starts with.
#[cfg(any(test, feature = "test-utils"))]
fn with_decimals(
    create: tip20_factory::createTokenCall,
    decimals: u8,
) -> tip20_factory::createTokenWithDecimalsCall {
    tip20_factory::createTokenWithDecimalsCall {
        name: create.name,
        symbol: create.symbol,
        currency: create.currency,
        quoteToken: create.quoteToken,
        admin: create.admin,
        salt: create.salt,
        logoURI: String::new(),
        decimals,
        transferPolicyId: ALLOW_ALL_POLICY_ID,
    }
}

/// Sets up a pair on the [`StablecoinDEX`], with funded traders.
///
/// ```ignore
/// let (base, quote) = DexSetup::new(admin).trader(alice, amount).apply()?;
/// let (base, quote) = DexSetup::pair(admin, base, quote).trader(bob, amount).apply()?;
/// ```
#[cfg(any(test, feature = "test-utils"))]
pub struct DexSetup {
    base: TIP20Setup,
    quote: TIP20Setup,
    create_pair: bool,
}

#[cfg(any(test, feature = "test-utils"))]
impl DexSetup {
    /// A new BASE token over pathUSD and their pair. `admin` administers BASE, creates pathUSD
    /// if it's missing, and mints both to the traders. BASE's salt comes from the test RNG.
    pub fn new(admin: Address) -> Self {
        let [salt] = salts();
        Self {
            base: TIP20Setup::create("BASE", "BASE", admin).with_salt(salt),
            quote: TIP20Setup::path_usd(admin),
            create_pair: true,
        }
    }

    /// The pair of existing tokens `base` and its quote token `quote`. `admin` administers
    /// both and mints them to the traders.
    pub fn pair(admin: Address, base: Address, quote: Address) -> Self {
        Self {
            base: TIP20Setup::config(base).with_admin(admin),
            quote: TIP20Setup::config(quote).with_admin(admin),
            create_pair: true,
        }
    }

    /// Creates BASE with `salt`. Has no effect on [`Self::pair`].
    pub fn with_salt(mut self, salt: B256) -> Self {
        self.base = self.base.with_salt(salt);
        self
    }

    /// Mints `amount` of both tokens to `trader`, who approves exactly that to the DEX.
    pub fn trader(mut self, trader: Address, amount: u128) -> Self {
        let amount = U256::from(amount);
        let fund = |token: TIP20Setup| {
            token
                .with_mint(trader, amount)
                .with_approval(trader, STABLECOIN_DEX_ADDRESS, amount)
        };
        self.base = fund(self.base);
        self.quote = fund(self.quote);
        self
    }

    /// Leaves the pair uncreated.
    pub fn without_pair(mut self) -> Self {
        self.create_pair = false;
        self
    }

    /// Applies the setup in the entered storage context. Returns `(base, quote)`.
    pub fn apply(self) -> Result<(Address, Address)> {
        let quote = self.quote.apply()?.address();
        let base = self.base.apply()?.address();
        if self.create_pair {
            StablecoinDEX::new().create_pair(base)?;
        }
        Ok((base, quote))
    }
}

/// Sets up a USD user token and a USD validator token with a fee AMM pool between them.
///
/// ```ignore
/// let (user_token, validator_token) = FeeAmmSetup::new(admin).liquidity(lp, amount).apply()?;
/// ```
#[cfg(any(test, feature = "test-utils"))]
pub struct FeeAmmSetup {
    user_token: TIP20Setup,
    validator_token: TIP20Setup,
    liquidity: Vec<(Address, U256)>,
}

#[cfg(any(test, feature = "test-utils"))]
impl FeeAmmSetup {
    /// New user and validator tokens administered by `admin`, with an empty pool. Their salts
    /// come from the test RNG.
    pub fn new(admin: Address) -> Self {
        let [user_salt, validator_salt] = salts();
        Self {
            user_token: TIP20Setup::create("UserToken", "UTK", admin).with_salt(user_salt),
            validator_token: TIP20Setup::create("ValidatorToken", "VTK", admin)
                .with_salt(validator_salt),
            liquidity: Vec::new(),
        }
    }

    /// The pool of existing tokens `user_token` and `validator_token`. `admin` administers
    /// the validator token and mints it to the liquidity providers.
    pub fn pool(admin: Address, user_token: Address, validator_token: Address) -> Self {
        Self {
            user_token: TIP20Setup::config(user_token).with_admin(admin),
            validator_token: TIP20Setup::config(validator_token).with_admin(admin),
            liquidity: Vec::new(),
        }
    }

    /// Creates the user and validator tokens with these salts. Has no effect on [`Self::pool`].
    pub fn with_salts(mut self, user: B256, validator: B256) -> Self {
        self.user_token = self.user_token.with_salt(user);
        self.validator_token = self.validator_token.with_salt(validator);
        self
    }

    /// Mints `amount` validator tokens to `provider`, who deposits them all into the pool.
    pub fn liquidity(mut self, provider: Address, amount: U256) -> Self {
        self.validator_token = self.validator_token.with_mint(provider, amount);
        self.liquidity.push((provider, amount));
        self
    }

    /// Applies the setup in the entered storage context. Returns `(user_token, validator_token)`.
    pub fn apply(self) -> Result<(Address, Address)> {
        let user_token = self.user_token.apply()?.address();
        let validator_token = self.validator_token.apply()?.address();
        let mut fee_manager = TipFeeManager::new();
        for (provider, amount) in self.liquidity {
            fee_manager.mint(provider, user_token, validator_token, amount, provider)?;
        }
        Ok((user_token, validator_token))
    }
}

/// Sets up `account`'s [`AccountKeychain`] as its transaction sees it, by default as the root key.
///
/// ```ignore
/// let keychain = KeychainSetup::new(user)
///     .key(access_key, KeyRestrictions::unrestricted().limit(token, amount, 0))
///     .acting_as(access_key)
///     .apply()?;
/// ```
#[cfg(any(test, feature = "test-utils"))]
pub struct KeychainSetup {
    account: Address,
    keys: Vec<(Address, KeyRestrictions)>,
    acting_as: Address,
}

#[cfg(any(test, feature = "test-utils"))]
impl KeychainSetup {
    /// A keychain for `account` with no access keys, used by its root key.
    pub fn new(account: Address) -> Self {
        Self {
            account,
            keys: Vec::new(),
            acting_as: Address::ZERO,
        }
    }

    /// Authorizes the Secp256k1 access key `key_id` with `restrictions`.
    pub fn key(mut self, key_id: Address, restrictions: KeyRestrictions) -> Self {
        self.keys.push((key_id, restrictions));
        self
    }

    /// Runs the transaction as access key `key_id` once the keys are authorized.
    pub fn acting_as(mut self, key_id: Address) -> Self {
        self.acting_as = key_id;
        self
    }

    /// Initializes the keychain and applies the setup in the entered storage context.
    pub fn apply(self) -> Result<AccountKeychain> {
        let mut keychain = AccountKeychain::initialized()?;
        keychain.set_transaction_key(Address::ZERO)?;
        keychain.set_tx_origin(self.account)?;
        for (key_id, restrictions) in self.keys {
            keychain.authorize_key(
                self.account,
                key_id,
                SignatureType::Secp256k1,
                restrictions,
                None,
            )?;
        }
        keychain.set_transaction_key(self.acting_as)?;
        Ok(keychain)
    }
}

/// Helper for TIP-403 policy setup in tests.
///
/// ```ignore
/// let policy_id = TIP403Setup::whitelist(admin).with_members([alice, bob]).apply()?;
/// let token = TIP20Setup::create("Test", "TST", admin)
///     .with_transfer_policy(TIP403Setup::compound(policy_id, ALLOW_ALL_POLICY_ID, policy_id))
///     .apply()?;
/// ```
#[cfg(any(test, feature = "test-utils"))]
pub enum TIP403Setup {
    /// A whitelist or blacklist.
    Simple {
        /// Policy admin, also the creator.
        admin: Address,
        /// `WHITELIST` or `BLACKLIST`.
        policy_type: PolicyType,
        /// Accounts the policy starts with.
        members: Vec<Address>,
    },
    /// A compound policy over existing simple policy IDs.
    Compound(ITIP403Registry::createCompoundPolicyCall),
}

#[cfg(any(test, feature = "test-utils"))]
impl TIP403Setup {
    /// A whitelist owned by `admin`.
    pub fn whitelist(admin: Address) -> Self {
        Self::Simple {
            admin,
            policy_type: PolicyType::WHITELIST,
            members: Vec::new(),
        }
    }

    /// A blacklist owned by `admin`.
    pub fn blacklist(admin: Address) -> Self {
        Self::Simple {
            admin,
            policy_type: PolicyType::BLACKLIST,
            members: Vec::new(),
        }
    }

    /// A compound policy over the given simple policy IDs, created by the zero address.
    pub fn compound(sender: u64, recipient: u64, mint_recipient: u64) -> Self {
        Self::Compound(ITIP403Registry::createCompoundPolicyCall {
            senderPolicyId: sender,
            recipientPolicyId: recipient,
            mintRecipientPolicyId: mint_recipient,
        })
    }

    /// Add accounts to the whitelist or blacklist. Panics on a compound policy.
    pub fn with_members(mut self, accounts: impl IntoIterator<Item = Address>) -> Self {
        let Self::Simple { members, .. } = &mut self else {
            panic!("compound policies have no members");
        };
        members.extend(accounts);
        self
    }

    /// Creates the policy and returns its ID.
    pub fn apply(self) -> Result<u64> {
        let mut registry = TIP403Registry::new();
        match self {
            Self::Simple {
                admin,
                policy_type,
                members,
            } => registry.create_policy_with_accounts(
                admin,
                ITIP403Registry::createPolicyWithAccountsCall {
                    admin,
                    policyType: policy_type,
                    accounts: members,
                },
            ),
            Self::Compound(call) => registry.create_compound_policy(Address::ZERO, call),
        }
    }
}

/// Checks if a contract at the given address has bytecode deployed.
#[cfg(any(test, feature = "test-utils"))]
fn is_initialized(address: Address) -> Result<bool> {
    crate::storage::StorageCtx.has_bytecode(address)
}

/// Looks up the admin of a TIP-20 token by scanning `TokenCreated` events from the factory.
#[cfg(any(test, feature = "test-utils"))]
fn get_tip20_admin(token: Address) -> Option<Address> {
    let events = StorageCtx.get_events(TIP20_FACTORY_ADDRESS);
    for log_data in events {
        let log = Log::new_unchecked(
            TIP20_FACTORY_ADDRESS,
            log_data.topics().to_vec(),
            log_data.data.clone(),
        );
        if let Ok(event) = ITIP20Factory::TokenCreated::decode_log(&log)
            && event.token == token
        {
            return Some(event.admin);
        }
    }

    None
}

fn create_empty_blacklist(registry: &mut TIP403Registry, admin: Address) -> Result<u64> {
    registry.create_policy(
        admin,
        ITIP403Registry::createPolicyCall {
            admin,
            policyType: PolicyType::BLACKLIST,
        },
    )
}

pub fn set_empty_compound_transfer_policy(admin: Address, token: Address) -> Result<u64> {
    let mut registry = TIP403Registry::new();
    let call = ITIP403Registry::createCompoundPolicyCall {
        senderPolicyId: create_empty_blacklist(&mut registry, admin)?,
        recipientPolicyId: create_empty_blacklist(&mut registry, admin)?,
        mintRecipientPolicyId: create_empty_blacklist(&mut registry, admin)?,
    };
    let policy_id = registry.create_compound_policy(admin, call)?;
    TIP20Token::from_address(token)?.change_transfer_policy_id(
        admin,
        ITIP20::changeTransferPolicyIdCall {
            newPolicyId: policy_id,
        },
    )?;
    Ok(policy_id)
}

pub fn set_empty_receive_policies(admin: Address, accounts: &[Address]) -> Result<()> {
    let mut registry = TIP403Registry::new();
    let call = ITIP403Registry::setReceivePolicyCall {
        senderPolicyId: create_empty_blacklist(&mut registry, admin)?,
        tokenFilterId: create_empty_blacklist(&mut registry, admin)?,
        recoveryAuthority: Address::ZERO,
    };
    for account in accounts {
        registry.set_receive_policy(*account, call.clone())?;
    }
    Ok(())
}

/// Test helper function for constructing EVM words from hex string literals.
///
/// Takes an array of hex strings (with or without "0x" prefix), concatenates
/// them left-to-right, left-pads with zeros to 32 bytes, and returns a U256.
///
/// # Example
/// ```ignore
/// let word = gen_word_from(&[
///     "0x2a",                                        // 1 byte
///     "0x1111111111111111111111111111111111111111",  // 20 bytes
///     "0x01",                                        // 1 byte
/// ]);
/// // Produces: [10 zeros] [0x2a] [20 bytes of 0x11] [0x01]
/// ```
pub fn gen_word_from(values: &[&str]) -> U256 {
    let mut bytes = Vec::new();

    for value in values {
        let hex_str = value.strip_prefix("0x").unwrap_or(value);

        // Parse hex string to bytes
        assert!(
            hex_str.len() % 2 == 0,
            "Hex string '{value}' has odd length"
        );

        for i in (0..hex_str.len()).step_by(2) {
            let byte_str = &hex_str[i..i + 2];
            let byte = u8::from_str_radix(byte_str, 16)
                .unwrap_or_else(|e| panic!("Invalid hex in '{value}': {e}"));
            bytes.push(byte);
        }
    }

    assert!(
        bytes.len() <= 32,
        "Total bytes ({}) exceed 32-byte slot limit",
        bytes.len()
    );

    // Left-pad with zeros to 32 bytes
    let mut slot_bytes = [0u8; 32];
    let start_idx = 32 - bytes.len();
    slot_bytes[start_idx..].copy_from_slice(&bytes);

    U256::from_be_bytes(slot_bytes)
}

// ────────────────── TIP-1022 Virtual Address Helpers ──────────────────

/// Pre-computed (address, salt) pair satisfying the 32-bit PoW.
/// Uses the standard test mnemonic index-0 address so it works in both unit and integration tests.
pub const VIRTUAL_MASTER: Address = address!("f39Fd6e51aad88F6F4ce6aB8827279cffFb92266");
pub const VIRTUAL_SALT: [u8; 32] =
    hex!("00000000000000000000000000000000000000000000000000000000abf52baf");

/// Registers [`VIRTUAL_MASTER`] and returns `(master_id, virtual_address)`.
pub fn register_virtual_master(registry: &mut AddressRegistry) -> Result<(MasterId, Address)> {
    let master_id = registry.register_virtual_master(
        VIRTUAL_MASTER,
        IAddressRegistry::registerVirtualMasterCall {
            salt: VIRTUAL_SALT.into(),
        },
    )?;
    let virtual_addr = Address::new_virtual(master_id, fixed_bytes!("010203040506"));
    Ok((master_id, virtual_addr))
}
