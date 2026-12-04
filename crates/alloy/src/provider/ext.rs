use alloy_contract::Result as ContractResult;
use alloy_network::Network;
use alloy_primitives::{Address, U256};
use alloy_provider::{
    Identity, Provider, ProviderBuilder, ProviderLayer, RootProvider,
    fillers::{JoinFill, TxFiller},
};
use alloy_rpc_client::{BuiltInConnectionString, ConnectionConfig};
use alloy_transport::{
    Authorization, BoxTransport, Transport, TransportConnect, TransportError, TransportErrorKind,
    impl_future,
};
use std::str::FromStr;
use tempo_chainspec::{hardfork::TempoHardfork, zone_verifier::PcrPolicy};
use tempo_contracts::precompiles::{
    ACCOUNT_KEYCHAIN_ADDRESS,
    IAccountKeychain::{IAccountKeychainInstance, KeyInfo},
    INonce::INonceInstance,
    NONCE_PRECOMPILE_ADDRESS, getAllowedCallsReturn, getRemainingLimitReturn,
};
use tempo_primitives::transaction::{CallScope, TEMPO_EXPIRING_NONCE_KEY};

use crate::{
    TempoFillers, TempoNetwork,
    fillers::{
        ExpiringNonceFiller, NonceKeyFiller, Random2DNonceFiller, SponsorFiller, TempoNonceFiller,
    },
    rpc::ForkSchedule,
    transport::{AuthHeaderTransport, RelayConnector, SponsorshipMode},
};

/// Extension trait for [`Provider`] with Tempo-specific functionality.
pub trait TempoProviderExt: Provider<TempoNetwork> {
    /// Returns a typed instance for the Account Keychain precompile.
    fn account_keychain(&self) -> IAccountKeychainInstance<&Self, TempoNetwork>
    where
        Self: Sized,
    {
        IAccountKeychainInstance::new(ACCOUNT_KEYCHAIN_ADDRESS, self)
    }

    /// Returns a typed instance for the Nonce Manager precompile.
    fn nonce_manager(&self) -> INonceInstance<&Self, TempoNetwork>
    where
        Self: Sized,
    {
        INonceInstance::new(NONCE_PRECOMPILE_ADDRESS, self)
    }

    /// Returns the current nonce for an account and nonce key.
    ///
    /// Protocol nonce key `0` uses `eth_getTransactionCount`. Expiring nonce transactions always
    /// use nonce `0`; all other nonce keys are read from the Nonce Manager precompile.
    fn get_transaction_count_with_nonce_key(
        &self,
        account: Address,
        nonce_key: U256,
    ) -> impl_future!(<Output = ContractResult<u64>>)
    where
        Self: Sized,
    {
        async move {
            if nonce_key.is_zero() {
                return self
                    .get_transaction_count(account)
                    .pending()
                    .await
                    .map_err(Into::into);
            }

            if nonce_key == TEMPO_EXPIRING_NONCE_KEY {
                return Ok(0);
            }

            self.nonce_manager()
                .getNonce(account, nonce_key)
                .call()
                .await
        }
    }

    /// Returns information about a key authorized for an account.
    fn get_keychain_key(
        &self,
        account: Address,
        key_id: Address,
    ) -> impl_future!(<Output = ContractResult<KeyInfo>>)
    where
        Self: Sized,
    {
        async move { self.account_keychain().getKey(account, key_id).call().await }
    }

    /// Returns the remaining spending limit for an account/key/token tuple.
    fn get_keychain_remaining_limit(
        &self,
        account: Address,
        key_id: Address,
        token: Address,
    ) -> impl_future!(<Output = ContractResult<U256>>)
    where
        Self: Sized,
    {
        async move {
            self.get_keychain_remaining_limit_with_period(account, key_id, token)
                .await
                .map(|getRemainingLimitReturn { remaining, .. }| remaining)
        }
    }

    /// Returns the remaining spending limit together with the current period end.
    fn get_keychain_remaining_limit_with_period(
        &self,
        account: Address,
        key_id: Address,
        token: Address,
    ) -> impl_future!(<Output = ContractResult<getRemainingLimitReturn>>)
    where
        Self: Sized,
    {
        async move {
            self.account_keychain()
                .getRemainingLimitWithPeriod(account, key_id, token)
                .call()
                .await
        }
    }

    /// Returns the configured call scopes for an account key.
    ///
    /// `None` means unrestricted. `Some(vec![])` means scoped deny-all.
    fn get_keychain_allowed_calls(
        &self,
        account: Address,
        key_id: Address,
    ) -> impl_future!(<Output = ContractResult<Option<Vec<CallScope>>>>)
    where
        Self: Sized,
    {
        async move {
            self.account_keychain()
                .getAllowedCalls(account, key_id)
                .call()
                .await
                .map(|getAllowedCallsReturn { isScoped, scopes }| {
                    isScoped.then(|| scopes.into_iter().map(Into::into).collect())
                })
        }
    }

    /// Returns the key ID used in the current transaction context.
    fn get_keychain_transaction_key(&self) -> impl_future!(<Output = ContractResult<Address>>)
    where
        Self: Sized,
    {
        async move { self.account_keychain().getTransactionKey().call().await }
    }

    /// Returns `true` if the given Tempo hardfork is active on the connected chain.
    ///
    /// Queries [`Self::get_active_hardfork`] and compares the result with the given hardfork.
    /// Returns an error if the node reports an unknown hardfork.
    fn is_hardfork_active(
        &self,
        hardfork: TempoHardfork,
    ) -> impl_future!(<Output = Result<bool, alloy_transport::TransportError>>)
    where
        Self: Sized,
    {
        async move { Ok(self.get_active_hardfork().await? >= hardfork) }
    }

    /// Returns the latest active Tempo hardfork at the connected chain's head.
    ///
    /// Queries the node's `tempo_forkSchedule` RPC. Returns an error if the node reports a
    /// hardfork that this version of the SDK does not recognize.
    fn get_active_hardfork(&self) -> impl_future!(<Output = Result<TempoHardfork, TransportError>>)
    where
        Self: Sized,
    {
        async move {
            self.get_fork_schedule()
                .await?
                .active
                .parse::<TempoHardfork>()
                .map_err(TransportErrorKind::custom)
        }
    }

    /// Returns the Tempo fork schedule and active fork at the connected chain's head.
    ///
    /// Calls `tempo_forkSchedule` on every invocation, preserving unknown fork names.
    fn get_fork_schedule(&self) -> impl_future!(<Output = Result<ForkSchedule, TransportError>>)
    where
        Self: Sized,
    {
        async move { self.raw_request("tempo_forkSchedule".into(), ()).await }
    }

    /// Returns the node's zone verifier PCR policy from `tempo_zoneVerifierPcrs`.
    fn get_zone_verifier_pcrs(&self) -> impl_future!(<Output = Result<PcrPolicy, TransportError>>)
    where
        Self: Sized,
    {
        async move { self.raw_request("tempo_zoneVerifierPcrs".into(), ()).await }
    }
}

impl<P> TempoProviderExt for P where P: Provider<TempoNetwork> {}

/// Config for sponsor requests via provider builder: mode, auth, and request-header forwarding.
#[derive(Clone, Debug)]
pub struct SponsorConfig {
    mode: SponsorshipMode,
    config: ConnectionConfig,
    forward_headers: bool,
}

impl SponsorConfig {
    /// Configure sponsorship mode and whether sponsor requests receive original request headers.
    pub const fn new(mode: SponsorshipMode, forward_headers: bool) -> Self {
        Self {
            mode,
            config: ConnectionConfig::new(),
            forward_headers,
        }
    }

    /// Configure sign-and-relay sponsorship. Forwards request headers by default.
    pub const fn sign_and_relay() -> Self {
        Self::new(SponsorshipMode::SignAndRelay, true)
    }

    /// Configure sign-only sponsorship without forwarding request headers by default.
    pub const fn sign_only() -> Self {
        Self::new(SponsorshipMode::SignOnly, false)
    }

    /// Set the sponsor built-in connection configuration.
    ///
    /// Existing authentication configured with [`Self::with_auth`] is preserved unless the new
    /// connection configuration also contains authentication.
    pub fn with_connection_config(mut self, mut connection_config: ConnectionConfig) -> Self {
        if connection_config.auth.is_none() {
            connection_config.auth = self.config.auth;
        }
        self.config = connection_config;
        self
    }

    /// Set sponsor authentication. Overrides any forwarded `authorization` header on sponsor requests.
    pub fn with_auth(mut self, auth: Authorization) -> Self {
        self.config = self.config.with_auth(auth);
        self
    }
}

impl Default for SponsorConfig {
    fn default() -> Self {
        Self::sign_and_relay()
    }
}

/// A [`ProviderBuilder`] wrapper that connects through a Tempo sponsor.
///
/// Header forwarding is controlled by [`SponsorConfig`]. Sign-only sponsor signing never receives
/// original headers; its final default-RPC broadcast still preserves them.
#[derive(Debug)]
pub struct SponsoredProviderBuilder<L, F, N = TempoNetwork> {
    inner: ProviderBuilder<L, F, N>,
    sponsor_rpc: String,
    sponsor_config: SponsorConfig,
}

#[derive(Clone, Debug)]
struct ConfiguredBuiltInConnection {
    connection: BuiltInConnectionString,
    config: ConnectionConfig,
}

impl TransportConnect for ConfiguredBuiltInConnection {
    fn is_local(&self) -> bool {
        self.connection.is_local()
    }

    async fn get_transport(&self) -> Result<BoxTransport, TransportError> {
        let transport = self
            .connection
            .connect_boxed_with(self.config.clone())
            .await?;
        Ok(match self.config.auth.clone() {
            Some(auth) => AuthHeaderTransport::new(transport, auth)?.boxed(),
            None => transport,
        })
    }
}

impl<L, F, N> SponsoredProviderBuilder<L, F, N> {
    /// Connect to the default Tempo RPC endpoint with sponsor support enabled.
    pub async fn connect(self, default_rpc: &str) -> Result<F::Provider, TransportError>
    where
        L: ProviderLayer<RootProvider<N>, N>,
        F: TxFiller<N> + ProviderLayer<L::Provider, N>,
        N: Network,
    {
        let default =
            BuiltInConnectionString::from_str(default_rpc).map_err(TransportErrorKind::custom)?;
        let SponsorConfig {
            mode,
            config,
            forward_headers,
        } = self.sponsor_config;
        let sponsor = ConfiguredBuiltInConnection {
            connection: BuiltInConnectionString::from_str(&self.sponsor_rpc)
                .map_err(TransportErrorKind::custom)?,
            config,
        };
        let connect = RelayConnector::with_config(default, sponsor, mode, forward_headers);
        self.inner.connect_with(&connect).await
    }
}

/// Extension trait for [`ProviderBuilder`] with Tempo-specific functionality.
pub trait TempoProviderBuilderExt<L, F>: Sized {
    /// Enable Tempo transaction sponsorship for the provider built by this builder.
    ///
    /// This injects [`SponsorFiller`] so outgoing transactions are marked for sponsorship before
    /// user signing. After calling this, use [`SponsoredProviderBuilder::connect`] with the default
    /// Tempo RPC URL.
    fn sponsor(
        self,
        sponsor_rpc: impl Into<String>,
    ) -> SponsoredProviderBuilder<L, JoinFill<SponsorFiller, F>, TempoNetwork>;

    /// Enable Tempo transaction sponsorship with an explicit sponsor configuration.
    fn sponsor_with_config(
        self,
        sponsor_rpc: impl Into<String>,
        sponsor_config: SponsorConfig,
    ) -> SponsoredProviderBuilder<L, JoinFill<SponsorFiller, F>, TempoNetwork>;

    /// Returns a provider builder with the recommended Tempo fillers and the random 2D nonce filler.
    ///
    /// Call this before adding a wallet or custom fillers. Existing provider layers and
    /// gas and chain ID fillers are preserved.
    ///
    /// See [`Random2DNonceFiller`] for more information on random 2D nonces.
    ///
    /// Configured custom fillers cannot be silently discarded:
    ///
    /// ```compile_fail
    /// use alloy_provider::{Identity, ProviderBuilder};
    /// use tempo_alloy::{TempoNetwork, provider::TempoProviderBuilderExt};
    ///
    /// ProviderBuilder::new_with_network::<TempoNetwork>()
    ///     .filler(Identity)
    ///     .with_random_2d_nonces();
    /// ```
    fn with_random_2d_nonces(
        self,
    ) -> ProviderBuilder<L, JoinFill<Identity, TempoFillers<Random2DNonceFiller>>, TempoNetwork>
    where
        F: Into<JoinFill<Identity, TempoFillers<TempoNonceFiller>>>;

    /// Returns a provider builder with the recommended Tempo fillers and the expiring nonce filler.
    ///
    /// Call this before adding a wallet or custom fillers. Existing provider layers and
    /// gas and chain ID fillers are preserved.
    ///
    /// See [`ExpiringNonceFiller`] for more information on expiring nonces ([TIP-1009]).
    ///
    /// [TIP-1009]: <https://docs.tempo.xyz/protocol/tips/tip-1009>
    fn with_expiring_nonces(
        self,
    ) -> ProviderBuilder<L, JoinFill<Identity, TempoFillers<ExpiringNonceFiller>>, TempoNetwork>
    where
        F: Into<JoinFill<Identity, TempoFillers<TempoNonceFiller>>>;

    /// Returns a provider builder with the recommended Tempo fillers and the nonce key filler.
    ///
    /// Call this before adding a wallet or custom fillers. Existing provider layers and
    /// gas and chain ID fillers are preserved.
    ///
    /// The nonce key filler requires `nonce_key` to be set on the transaction request and
    /// fills the correct next nonce by querying the chain, with caching for batched sends.
    ///
    /// See [`NonceKeyFiller`] for more information.
    fn with_nonce_key_filler(
        self,
    ) -> ProviderBuilder<L, JoinFill<Identity, TempoFillers<NonceKeyFiller>>, TempoNetwork>
    where
        F: Into<JoinFill<Identity, TempoFillers<TempoNonceFiller>>>;
}

impl<L, F> TempoProviderBuilderExt<L, F> for ProviderBuilder<L, F, TempoNetwork>
where
    F: TxFiller<TempoNetwork>,
{
    fn sponsor(
        self,
        sponsor_rpc: impl Into<String>,
    ) -> SponsoredProviderBuilder<L, JoinFill<SponsorFiller, F>, TempoNetwork> {
        self.sponsor_with_config(sponsor_rpc, SponsorConfig::default())
    }

    fn sponsor_with_config(
        self,
        sponsor_rpc: impl Into<String>,
        sponsor_config: SponsorConfig,
    ) -> SponsoredProviderBuilder<L, JoinFill<SponsorFiller, F>, TempoNetwork> {
        SponsoredProviderBuilder {
            inner: self.map_filler(|fillers| JoinFill::new(SponsorFiller, fillers)),
            sponsor_rpc: sponsor_rpc.into(),
            sponsor_config,
        }
    }

    fn with_random_2d_nonces(
        self,
    ) -> ProviderBuilder<L, JoinFill<Identity, TempoFillers<Random2DNonceFiller>>, TempoNetwork>
    where
        F: Into<JoinFill<Identity, TempoFillers<TempoNonceFiller>>>,
    {
        self.map_filler(|fillers| {
            fillers
                .into()
                .map_right(|fillers| fillers.map_left(|_| Default::default()))
        })
    }

    fn with_expiring_nonces(
        self,
    ) -> ProviderBuilder<L, JoinFill<Identity, TempoFillers<ExpiringNonceFiller>>, TempoNetwork>
    where
        F: Into<JoinFill<Identity, TempoFillers<TempoNonceFiller>>>,
    {
        self.map_filler(|fillers| {
            fillers
                .into()
                .map_right(|fillers| fillers.map_left(|_| Default::default()))
        })
    }

    fn with_nonce_key_filler(
        self,
    ) -> ProviderBuilder<L, JoinFill<Identity, TempoFillers<NonceKeyFiller>>, TempoNetwork>
    where
        F: Into<JoinFill<Identity, TempoFillers<TempoNonceFiller>>>,
    {
        self.map_filler(|fillers| {
            fillers
                .into()
                .map_right(|fillers| fillers.map_left(|_| Default::default()))
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy::sol_types::SolCall;
    use alloy_primitives::{Address, Bytes, U64, U256};
    use alloy_provider::{
        Identity, ProviderBuilder, Stack,
        fillers::{ChainIdFiller, JoinFill},
        mock::Asserter,
    };
    use tempo_contracts::precompiles::{
        IAccountKeychain::{
            CallScope as AbiCallScope, KeyInfo, SelectorRule as AbiSelectorRule, SignatureType,
            getAllowedCallsCall, getKeyCall, getRemainingLimitWithPeriodCall,
            getTransactionKeyCall,
        },
        INonce::getNonceCall,
        getAllowedCallsReturn, getRemainingLimitReturn,
    };
    use tempo_primitives::transaction::{CallScope, SelectorRule, TEMPO_EXPIRING_NONCE_KEY};
    use test_case::test_case;

    use crate::{
        TempoFillers, TempoNetwork,
        fillers::{ExpiringNonceFiller, NonceKeyFiller, Random2DNonceFiller},
        provider::ext::{SponsorConfig, TempoProviderBuilderExt, TempoProviderExt},
    };

    fn mock_provider(asserter: Asserter) -> impl alloy_provider::Provider<TempoNetwork> {
        ProviderBuilder::<_, _, TempoNetwork>::default().connect_mocked_client(asserter)
    }

    #[test]
    fn test_sponsor_builder_extension() {
        let _ = ProviderBuilder::<_, _, TempoNetwork>::default()
            .sponsor("https://sponsor.testnet.tempo.xyz");
        let _ = ProviderBuilder::<_, _, TempoNetwork>::default().sponsor_with_config(
            "https://sponsor.testnet.tempo.xyz",
            SponsorConfig::sign_only(),
        );
    }

    #[test]
    fn test_with_random_nonces() {
        let _: ProviderBuilder<
            Stack<Identity, Identity>,
            JoinFill<Identity, TempoFillers<Random2DNonceFiller>>,
            _,
        > = ProviderBuilder::new_with_network::<TempoNetwork>()
            .layer(Identity)
            .map_filler(|mut fillers| {
                *fillers.right_mut().right_mut().right_mut() = ChainIdFiller::new(Some(42431));
                fillers
            })
            .with_random_2d_nonces()
            .map_filler(|fillers| {
                assert_eq!(
                    fillers.right().right().right(),
                    &ChainIdFiller::new(Some(42431))
                );
                fillers
            });
    }

    #[test]
    fn test_with_expiring_nonces() {
        let _: ProviderBuilder<
            Stack<Identity, Identity>,
            JoinFill<Identity, TempoFillers<ExpiringNonceFiller>>,
            _,
        > = ProviderBuilder::new_with_network::<TempoNetwork>()
            .layer(Identity)
            .with_expiring_nonces();
    }

    #[test]
    fn test_with_nonce_key_filler() {
        let _: ProviderBuilder<
            Stack<Identity, Identity>,
            JoinFill<Identity, TempoFillers<NonceKeyFiller>>,
            _,
        > = ProviderBuilder::new_with_network::<TempoNetwork>()
            .layer(Identity)
            .with_nonce_key_filler();
    }

    #[tokio::test]
    async fn test_get_keychain_key() {
        let asserter = Asserter::new();
        let provider = mock_provider(asserter.clone());
        let account = Address::repeat_byte(0x11);
        let key_id = Address::repeat_byte(0x22);
        let expected = KeyInfo {
            signatureType: SignatureType::P256,
            keyId: key_id,
            expiry: 1_234_567_890,
            enforceLimits: true,
            isRevoked: false,
        };

        asserter.push_success(&Bytes::from(getKeyCall::abi_encode_returns(&expected)));

        let actual = provider
            .get_keychain_key(account, key_id)
            .await
            .expect("key info call succeeds");

        assert_eq!(actual, expected);
    }

    #[tokio::test]
    async fn test_get_transaction_count_with_protocol_nonce_key() {
        let asserter = Asserter::new();
        let provider = mock_provider(asserter.clone());
        let account = Address::repeat_byte(0x11);
        let expected = 42_u64;

        asserter.push_success(&U64::from(expected));

        let actual = provider
            .get_transaction_count_with_nonce_key(account, U256::ZERO)
            .await
            .expect("protocol nonce query succeeds");

        assert_eq!(actual, expected);
    }

    #[tokio::test]
    async fn test_get_transaction_count_with_expiring_nonce_key() {
        let provider = mock_provider(Asserter::new());

        let actual = provider
            .get_transaction_count_with_nonce_key(
                Address::repeat_byte(0x11),
                TEMPO_EXPIRING_NONCE_KEY,
            )
            .await
            .expect("expiring nonce query succeeds");

        assert_eq!(actual, 0);
    }

    #[tokio::test]
    async fn test_get_transaction_count_with_2d_nonce_key() {
        let asserter = Asserter::new();
        let provider = mock_provider(asserter.clone());
        let account = Address::repeat_byte(0x11);
        let nonce_key = U256::from(7_u64);
        let expected = 42_u64;

        asserter.push_success(&Bytes::from(getNonceCall::abi_encode_returns(&expected)));

        let actual = provider
            .get_transaction_count_with_nonce_key(account, nonce_key)
            .await
            .expect("2D nonce query succeeds");

        assert_eq!(actual, expected);
    }

    #[tokio::test]
    async fn test_nonce_manager_accessor() {
        let asserter = Asserter::new();
        let provider = mock_provider(asserter.clone());
        let account = Address::repeat_byte(0x11);
        let nonce_key = U256::from(7_u64);
        let expected = 42_u64;

        asserter.push_success(&Bytes::from(getNonceCall::abi_encode_returns(&expected)));

        let actual = provider
            .nonce_manager()
            .getNonce(account, nonce_key)
            .call()
            .await
            .expect("typed nonce manager call succeeds");

        assert_eq!(actual, expected);
    }

    #[tokio::test]
    async fn test_get_keychain_remaining_limit() {
        let asserter = Asserter::new();
        let provider = mock_provider(asserter.clone());
        let account = Address::repeat_byte(0x11);
        let key_id = Address::repeat_byte(0x22);
        let token = Address::repeat_byte(0x33);
        let expected = U256::from(42_u64);

        asserter.push_success(&Bytes::from(
            getRemainingLimitWithPeriodCall::abi_encode_returns(&getRemainingLimitReturn {
                remaining: expected,
                periodEnd: 0,
            }),
        ));

        let actual = provider
            .get_keychain_remaining_limit(account, key_id, token)
            .await
            .expect("remaining limit call succeeds");

        assert_eq!(actual, expected);
    }

    #[tokio::test]
    async fn test_get_keychain_remaining_limit_with_period() {
        let asserter = Asserter::new();
        let provider = mock_provider(asserter.clone());
        let account = Address::repeat_byte(0x11);
        let key_id = Address::repeat_byte(0x22);
        let token = Address::repeat_byte(0x33);
        let expected = getRemainingLimitReturn {
            remaining: U256::from(42_u64),
            periodEnd: 123,
        };

        asserter.push_success(&Bytes::from(
            getRemainingLimitWithPeriodCall::abi_encode_returns(&expected),
        ));

        let actual = provider
            .get_keychain_remaining_limit_with_period(account, key_id, token)
            .await
            .expect("remaining limit with period call succeeds");

        assert_eq!(actual, expected);
    }

    #[tokio::test]
    async fn test_get_keychain_allowed_calls_maps_unrestricted_to_none() {
        let asserter = Asserter::new();
        let provider = mock_provider(asserter.clone());
        let account = Address::repeat_byte(0x11);
        let key_id = Address::repeat_byte(0x22);

        asserter.push_success(&Bytes::from(getAllowedCallsCall::abi_encode_returns(
            &getAllowedCallsReturn {
                isScoped: false,
                scopes: vec![],
            },
        )));

        let actual = provider
            .get_keychain_allowed_calls(account, key_id)
            .await
            .expect("allowed calls query succeeds");

        assert_eq!(actual, None);
    }

    #[tokio::test]
    async fn test_get_keychain_allowed_calls_maps_scopes() {
        let asserter = Asserter::new();
        let provider = mock_provider(asserter.clone());
        let account = Address::repeat_byte(0x11);
        let key_id = Address::repeat_byte(0x22);
        let expected = vec![CallScope {
            target: Address::repeat_byte(0x33),
            selector_rules: vec![SelectorRule {
                selector: [0xaa, 0xbb, 0xcc, 0xdd],
                recipients: vec![Address::repeat_byte(0x44)],
            }],
        }];

        asserter.push_success(&Bytes::from(getAllowedCallsCall::abi_encode_returns(
            &getAllowedCallsReturn {
                isScoped: true,
                scopes: vec![AbiCallScope {
                    target: Address::repeat_byte(0x33),
                    selectorRules: vec![AbiSelectorRule {
                        selector: [0xaa, 0xbb, 0xcc, 0xdd].into(),
                        recipients: vec![Address::repeat_byte(0x44)],
                    }],
                }],
            },
        )));

        let actual = provider
            .get_keychain_allowed_calls(account, key_id)
            .await
            .expect("allowed calls query succeeds");

        assert_eq!(actual, Some(expected));
    }

    #[tokio::test]
    async fn test_get_keychain_transaction_key() {
        let asserter = Asserter::new();
        let provider = mock_provider(asserter.clone());
        let expected = Address::repeat_byte(0x44);

        asserter.push_success(&Bytes::from(getTransactionKeyCall::abi_encode_returns(
            &expected,
        )));

        let actual = provider
            .get_keychain_transaction_key()
            .await
            .expect("transaction key call succeeds");

        assert_eq!(actual, expected);
    }

    #[tokio::test]
    async fn test_account_keychain_accessor() {
        let asserter = Asserter::new();
        let provider = mock_provider(asserter.clone());
        let account = Address::repeat_byte(0x11);
        let key_id = Address::repeat_byte(0x22);
        let expected = KeyInfo {
            signatureType: SignatureType::Secp256k1,
            keyId: key_id,
            expiry: u64::MAX,
            enforceLimits: false,
            isRevoked: true,
        };

        asserter.push_success(&Bytes::from(getKeyCall::abi_encode_returns(&expected)));

        let actual = provider
            .account_keychain()
            .getKey(account, key_id)
            .call()
            .await
            .expect("typed instance call succeeds");

        assert_eq!(actual, expected);
    }

    #[tokio::test]
    async fn test_get_keychain_key_propagates_errors() {
        let asserter = Asserter::new();
        let provider = mock_provider(asserter.clone());

        asserter.push_failure_msg("boom");

        let err = provider
            .get_keychain_key(Address::repeat_byte(0x11), Address::repeat_byte(0x22))
            .await
            .expect_err("errors should propagate");

        assert!(matches!(err, alloy_contract::Error::TransportError(_)));
        assert!(err.to_string().contains("boom"));
    }

    #[tokio::test]
    async fn test_get_active_hardfork() {
        let asserter = Asserter::new();
        let provider = mock_provider(asserter.clone());

        for fork in TempoHardfork::VARIANTS {
            asserter.push_success(&serde_json::json!({
                "schedule": [],
                "active": fork.to_string(),
            }));

            assert_eq!(provider.get_active_hardfork().await.unwrap(), *fork);
        }
    }

    #[test_case(TempoHardfork::Genesis => true)]
    #[test_case(TempoHardfork::T0 => true)]
    #[test_case(TempoHardfork::T1 => false)]
    #[tokio::test]
    async fn test_is_hardfork_active(fork: TempoHardfork) -> bool {
        let asserter = Asserter::new();
        let provider = mock_provider(asserter.clone());

        asserter.push_success(&serde_json::json!({ "active": "T0", "schedule": [] }));
        provider.is_hardfork_active(fork).await.unwrap()
    }

    #[tokio::test]
    async fn test_get_active_hardfork_rejects_unknown_fork() {
        let asserter = Asserter::new();
        let provider = mock_provider(asserter.clone());

        asserter.push_success(&serde_json::json!({ "active": "FutureFork", "schedule": [] }));
        assert!(matches!(
            provider.get_active_hardfork().await.unwrap_err(),
            TransportError::Transport(TransportErrorKind::Custom(_))
        ));

        asserter.push_success(&serde_json::json!({ "active": "FutureFork", "schedule": [] }));
        assert!(matches!(
            provider
                .is_hardfork_active(TempoHardfork::T0)
                .await
                .unwrap_err(),
            TransportError::Transport(TransportErrorKind::Custom(_))
        ));
    }

    #[tokio::test]
    async fn test_get_active_hardfork_propagates_rpc_errors() {
        let asserter = Asserter::new();
        let provider = mock_provider(asserter.clone());

        asserter.push_failure_msg("fork schedule unavailable");
        let err = provider.get_active_hardfork().await.unwrap_err();
        assert_eq!(
            err.as_error_resp().unwrap().message,
            "fork schedule unavailable"
        );
    }

    #[tokio::test]
    async fn test_get_fork_schedule_preserves_unknown_forks() {
        let asserter = Asserter::new();
        let provider = mock_provider(asserter.clone());
        let response = serde_json::json!({
            "active": "T0",
            "schedule": [
                { "name": "T0", "activationTime": 0, "active": true, "forkId": "0x471a451c" },
                { "name": "FutureFork", "activationTime": 100, "active": false }
            ]
        });
        asserter.push_success(&response);
        assert_eq!(
            serde_json::to_value(provider.get_fork_schedule().await.unwrap()).unwrap(),
            response
        );

        asserter.push_success(&response);
        assert_eq!(
            provider.get_active_hardfork().await.unwrap(),
            TempoHardfork::T0
        );

        asserter.push_success(&serde_json::json!({ "active": "FutureFork", "schedule": [] }));
        assert_eq!(
            provider.get_fork_schedule().await.unwrap().active,
            "FutureFork"
        );
    }

    #[tokio::test]
    async fn test_get_active_hardfork_follows_activation_and_reorg() {
        let asserter = Asserter::new();
        let provider = mock_provider(asserter.clone());

        for fork in [TempoHardfork::T0, TempoHardfork::T1, TempoHardfork::T0] {
            asserter
                .push_success(&serde_json::json!({ "active": fork.to_string(), "schedule": [] }));
            assert_eq!(provider.get_active_hardfork().await.unwrap(), fork);
        }
        assert!(asserter.read_q().is_empty());
    }
}
