//! One person's connection to one chain: reads, transactions, and calls that should be refused.

use std::time::Duration;

use alloy::{
    eips::BlockId,
    network::{ReceiptResponse as _, TransactionBuilder as _},
    primitives::{Address, Bytes, U256},
    providers::{DynProvider, Provider as _, ProviderBuilder},
    rpc::json_rpc::ErrorPayload,
    signers::local::PrivateKeySigner,
    sol_types::SolCall,
};
use eyre::{Result, WrapErr as _, ensure, eyre};
use reqwest::{Client, Url, header::HeaderMap};
use tempo_alloy::{
    TempoNetwork,
    fillers::FeeTokenFiller,
    primitives::transaction::Call,
    provider::TempoProviderBuilderExt as _,
    rpc::{TempoTransactionReceipt, TempoTransactionRequest},
};
use tempo_contracts::{
    precompiles::{
        PATH_USD_ADDRESS, RolesAuthError, TIP20Error, TIP20FactoryError, TIP403RegistryError,
    },
    zones::{ZoneIdentityError, ZoneIssuerActionsError, ZonePortal::ZonePortalErrors},
};
use tokio::time::{Instant, sleep};

/// Most gas a transaction may use.
const MAX_GAS: u64 = 30_000_000;

/// Gas on top of twice the estimate, which does not know the nonce key.
const EXTRA_GAS: u64 = 1_000_000;

/// How long a node may take to answer. It answers a transaction when that is in a block.
const ANSWER_TIME: Duration = Duration::from_secs(60);

/// Pause between two questions of [`poll_until`].
pub(crate) const POLL_INTERVAL: Duration = Duration::from_millis(100);

/// One person's connection to one chain.
#[derive(Debug, Clone)]
pub struct Wallet {
    address: Address,
    provider: DynProvider<TempoNetwork>,
    /// Most the person pays for a unit of gas.
    max_fee_per_gas: u128,
    /// The block that questions are about.
    block: BlockId,
}

impl Wallet {
    /// Connects `key` to the node at `url`. Every request carries `headers`.
    ///
    /// Each transaction gets a nonce key of its own, so a refused one never blocks the next, and
    /// the operator does not get in the way of the nodes that use the same key.
    pub fn connect(
        url: Url,
        headers: HeaderMap,
        key: PrivateKeySigner,
        max_fee_per_gas: u128,
    ) -> Result<Self> {
        let client = Client::builder()
            .default_headers(headers)
            .timeout(ANSWER_TIME)
            .build()?;
        let address = key.address();
        let provider = ProviderBuilder::new_with_network::<TempoNetwork>()
            .with_random_2d_nonces()
            .filler(FeeTokenFiller::new(PATH_USD_ADDRESS))
            .wallet(key)
            .connect_reqwest(client, url)
            .erased();
        Ok(Self {
            address,
            provider,
            max_fee_per_gas,
            // Nodes take the pending block without this. Its time is 12 seconds ahead, so a change
            // that is scheduled for soon would count already.
            block: BlockId::latest(),
        })
    }

    /// The same connection, but questions are about the state after block `number`.
    pub fn at(&self, number: u64) -> Self {
        Self {
            block: number.into(),
            ..self.clone()
        }
    }

    /// The account of this wallet.
    pub const fn address(&self) -> Address {
        self.address
    }

    /// The node behind this wallet.
    pub const fn provider(&self) -> &DynProvider<TempoNetwork> {
        &self.provider
    }

    /// Sends `calls` as one transaction and waits until it is in a block.
    ///
    /// Calls that would fail are not sent. The error names the contract error then.
    pub async fn send(&self, calls: Vec<Call>) -> Result<TempoTransactionReceipt> {
        let mut request = TempoTransactionRequest::default().with_calls(calls);
        request.set_from(self.address);
        let gas = self
            .provider
            .estimate_gas(request.clone())
            .block(self.block)
            .await
            .map_err(|error| match error.as_error_resp() {
                Some(response) => eyre!("refused with {}", reason(response)),
                None => error.into(),
            })?;
        request.set_gas_limit((2 * gas + EXTRA_GAS).min(MAX_GAS));
        request.set_max_fee_per_gas(self.max_fee_per_gas);
        request.set_max_priority_fee_per_gas(0);
        let receipt = self
            .provider
            .send_transaction_sync(request)
            .await
            .wrap_err("the node did not take the transaction")?;
        ensure!(
            receipt.status(),
            "transaction {} failed in block {}",
            receipt.transaction_hash(),
            receipt.block_number().unwrap_or_default()
        );
        Ok(receipt)
    }

    /// What the chain answers to `calls` without sending them: the name of the contract error, or
    /// `accepted`.
    pub async fn attempt(&self, calls: Vec<Call>) -> Result<String> {
        let request = TempoTransactionRequest::default().with_calls(calls);
        Ok(match self.call(request).await? {
            Ok(_) => "accepted".to_string(),
            Err(reason) => reason,
        })
    }

    /// Reads from the contract at `to`, as the account of this wallet.
    pub async fn read<C: SolCall>(&self, to: Address, call: C) -> Result<C::Return> {
        self.try_read(to, call)
            .await?
            .map_err(|reason| eyre!("{} at {to} answered {reason}", C::SIGNATURE))
    }

    /// Like [`Self::read`], but the inner result says why the contract refused to answer.
    pub async fn try_read<C: SolCall>(
        &self,
        to: Address,
        call: C,
    ) -> Result<Result<C::Return, String>> {
        let mut request = TempoTransactionRequest::default();
        request.set_to(to);
        request.set_input(call.abi_encode());
        match self.call(request).await? {
            Ok(data) => Ok(Ok(C::abi_decode_returns(&data).wrap_err_with(|| {
                format!("{} at {to} answered something else", C::SIGNATURE)
            })?)),
            Err(reason) => Ok(Err(reason)),
        }
    }

    /// Runs `request` without sending it. The inner result is the refusal of a contract, the outer
    /// one says that there was no answer.
    async fn call(&self, mut request: TempoTransactionRequest) -> Result<Result<Bytes, String>> {
        request.set_from(self.address);
        match self.provider.call(request).block(self.block).await {
            Ok(data) => Ok(Ok(data)),
            Err(error) => match error.as_error_resp() {
                Some(response) => Ok(Err(reason(response))),
                None => Err(error.into()),
            },
        }
    }
}

/// `call` to the contract at `to`, as part of a transaction.
pub fn call(to: Address, call: impl SolCall) -> Call {
    Call {
        to: to.into(),
        value: U256::ZERO,
        input: call.abi_encode().into(),
    }
}

/// Asks `probe` until it returns a value. An error ends the wait at once.
///
/// # Errors
///
/// After `limit`, naming `what` did not happen.
pub async fn poll_until<T>(
    what: &str,
    limit: Duration,
    mut probe: impl AsyncFnMut() -> Result<Option<T>>,
) -> Result<T> {
    let deadline = Instant::now() + limit;
    loop {
        if let Some(value) = probe().await? {
            return Ok(value);
        }
        ensure!(
            Instant::now() < deadline,
            "waited {} s in vain until {what}",
            limit.as_secs()
        );
        sleep(POLL_INTERVAL).await;
    }
}

/// Why a node refused a request: the name of the contract error when it knows one.
fn reason(response: &ErrorPayload) -> String {
    response
        .as_revert_data()
        .and_then(|data| error_name(&data))
        .map_or_else(|| response.message.to_string(), str::to_string)
}

/// Name of the contract error `data` starts with.
fn error_name(data: &[u8]) -> Option<&'static str> {
    let selector = *data.first_chunk::<4>()?;
    [
        TIP20Error::name_by_selector,
        TIP20FactoryError::name_by_selector,
        TIP403RegistryError::name_by_selector,
        RolesAuthError::name_by_selector,
        ZonePortalErrors::name_by_selector,
        ZoneIdentityError::name_by_selector,
        ZoneIssuerActionsError::name_by_selector,
    ]
    .iter()
    .find_map(|name| name(selector))
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy::sol_types::SolError;
    use tempo_contracts::{
        precompiles::ITIP20,
        zones::{IZoneIdentity, ZonePortal},
    };
    use test_case::test_case;

    #[test_case(ITIP20::PolicyForbids {}.abi_encode(), Some("PolicyForbids"); "token error")]
    #[test_case(ITIP20::AssetCancelled {}.abi_encode(), Some("AssetCancelled"); "shared error")]
    #[test_case(
        ZonePortal::TokenNotEnabled {}.abi_encode(),
        Some("TokenNotEnabled");
        "error of the portal"
    )]
    #[test_case(
        IZoneIdentity::OrgPolicyForbids {
            token: Address::ZERO,
            from: Address::ZERO,
            to: Address::ZERO,
        }
        .abi_encode(),
        Some("OrgPolicyForbids");
        "error with arguments"
    )]
    #[test_case(vec![1, 2, 3, 4], None; "unknown error")]
    #[test_case(vec![], None; "no data")]
    fn names_contract_errors(data: Vec<u8>, expected: Option<&str>) {
        assert_eq!(error_name(&data), expected);
    }

    #[tokio::test]
    async fn a_wait_ends_with_what_it_waited_for() {
        let error = poll_until("the sun rises", Duration::ZERO, async || Ok(None::<()>))
            .await
            .unwrap_err();
        assert_eq!(error.to_string(), "waited 0 s in vain until the sun rises");
    }
}
