pub mod admin;
pub mod consensus;
pub mod error;
pub mod eth_ext;
pub mod fork_schedule;
pub mod operator;
pub mod simulate;
pub mod token;

pub use admin::{TempoAdminApi, TempoAdminApiServer};
use alloy::consensus::Transaction;
use alloy_eips::BlockId;
use alloy_primitives::{
    Address, B256,
    map::{HashMap, HashSet},
};
use alloy_rpc_types_eth::{Log, ReceiptWithBloom, state::EvmOverrides};
pub use consensus::{TempoConsensusApiServer, TempoConsensusRpc};
pub use eth_ext::{TempoEthExt, TempoEthExtApiServer};
pub use fork_schedule::{TempoForkScheduleApiServer, TempoForkScheduleRpc};
use futures::TryFutureExt;
pub use operator::{TempoOperatorApiServer, TempoOperatorRpc};
use reth_primitives_traits::{
    HeaderTy, Recovered, RecoveredBlock, SealedHeaderFor, TransactionMeta, WithEncoded,
};
use reth_rpc_eth_api::{FromEthApiError, IntoEthApiError, RpcBlock, RpcTxReq};
use reth_transaction_pool::{PoolTransaction, PoolTx, TransactionOrigin};
pub use simulate::{TempoSimulate, TempoSimulateApiServer, TempoSimulateV1Response};
use std::{borrow::Cow, fmt::Debug, marker::PhantomData, sync::Arc};
pub use tempo_alloy::rpc::TempoTransactionRequest;
use tempo_chainspec::TempoChainSpec;
use tempo_precompiles::{
    NONCE_PRECOMPILE_ADDRESS, error::TempoPrecompileError, nonce::NonceManager,
    storage::StorageActions, tip20::TIP20Error,
};
use tempo_primitives::transaction::{FEE_PAYER_SIGNATURE_MARKER, TEMPO_EXPIRING_NONCE_KEY};
pub use token::{TempoToken, TempoTokenApiServer};

use crate::rpc::error::TempoEthApiError;
use alloy::primitives::{U256, uint};
use evm2::registry::HandlerError;
use reth_chainspec::{EthChainSpec, EthereumHardforks, Hardforks};
use reth_errors::{BlockExecutionError, BlockValidationError};
use reth_ethereum::tasks::{
    Runtime,
    pool::{BlockingTaskGuard, BlockingTaskPool},
};
use reth_evm::{BlockExecutorFactory, ConfigureEvm, Database, DynDatabase, EvmEnvFor, TxEnvFor};
use reth_node_api::{FullNodeComponents, FullNodeTypes, NodeTypes};
use reth_node_builder::rpc::{EthApiBuilder, EthApiCtx, RpcNodeCoreFor};
use reth_provider::{
    BlockReader, ChainSpecProvider, ProviderBlock, ProviderError, ReceiptProvider,
    StateProvider as _, StateProviderBox, StateProviderFactory, TransactionVariant,
};
use reth_rpc::{DynRpcConverter, eth::EthApi};
use reth_rpc_eth_api::{
    EthApiTypes, RpcConverter, RpcNodeCore, RpcNodeCoreExt,
    helpers::{
        Call, EthApiSpec, EthBlocks, EthCall, EthFees, EthState, EthSubscriptions, EthTransactions,
        LoadBlock, LoadFee, LoadPendingBlock, LoadReceipt, LoadState, LoadTransaction,
        SpawnBlocking, Trace,
        bal::GetBlockAccessList,
        estimate::EstimateCall,
        pending_block::{BuildPendingEnv, PendingEnvBuilder},
        spec::SignersForRpc,
    },
    transaction::{ConvertReceiptInput, ReceiptConverter},
};
use reth_rpc_eth_types::{
    EthApiError, EthApiSettings, EthStateCache, FeeHistoryCache, GasPriceOracle, PendingBlock,
    RpcInvalidTransactionError, SignError, builder::config::PendingBlockKind,
    receipt::EthReceiptConverter,
};
use tempo_alloy::{TempoNetwork, rpc::TempoTransactionReceipt};
use tempo_evm::{
    FeeTokenResolver, TempoEvmEnv, TempoEvmTypes, TempoInvalidTransaction, TempoStateAccess,
    account_access_gas,
};
use tempo_primitives::{
    TEMPO_GAS_PRICE_SCALING_FACTOR, TempoHeader, TempoPrimitives, TempoReceipt, TempoTxEnvelope,
};
use tempo_transaction_pool::TempoTransactionPoolExt;
use tokio::sync::Mutex;

/// Placeholder constant for `eth_getBalance` calls because the native token balance is N/A on
/// Tempo.
pub const NATIVE_BALANCE_PLACEHOLDER: U256 =
    uint!(4242424242424242424242424242424242424242424242424242424242424242424242424242_U256);

/// Helper trait that groups the component bounds required by [`TempoEthApi`].
///
/// This trait has no methods. It exists so the generic Tempo RPC implementation
/// and builder can name the required Tempo primitives, pooled transaction type,
/// and EVM configuration in one place.
pub trait TempoEthApiBounds:
    RpcNodeCore<
        Primitives = TempoPrimitives,
        Pool: TempoTransactionPoolExt<Transaction: PoolTransaction<Pooled = TempoTxEnvelope>>,
        Evm: ConfigureEvm<
            BlockExecutorFactory: BlockExecutorFactory<
                EvmTypes = TempoEvmTypes,
                Transaction = TempoTxEnvelope,
                EvmEnv = TempoEvmEnv,
            >,
        > + FeeTokenResolver,
    >
{
}

impl<N> TempoEthApiBounds for N where
    N: RpcNodeCore<
            Primitives = TempoPrimitives,
            Pool: TempoTransactionPoolExt<Transaction: PoolTransaction<Pooled = TempoTxEnvelope>>,
            Evm: ConfigureEvm<
                BlockExecutorFactory: BlockExecutorFactory<
                    EvmTypes = TempoEvmTypes,
                    Transaction = TempoTxEnvelope,
                    EvmEnv = TempoEvmEnv,
                >,
            > + FeeTokenResolver,
        >
{
}

/// Generic Tempo `Eth` API implementation.
///
/// This type provides the functionality for handling `eth_` related requests.
///
/// This wraps a default `Eth` implementation, and provides additional functionality where the
/// Tempo spec deviates from the default ethereum spec, e.g. gas estimation denominated in
/// `feeToken`
///
/// This type implements the [`FullEthApi`](reth_rpc_eth_api::helpers::FullEthApi) by implemented
/// all the `Eth` helper traits and prerequisite traits.
#[derive(Debug, Clone)]
pub struct TempoEthApi<N: RpcNodeCore<Primitives = TempoPrimitives>> {
    /// Gateway to node's core components.
    inner: EthApi<N, DynRpcConverter<N::Evm, TempoNetwork>>,
}

impl<N> TempoEthApi<N>
where
    N: TempoEthApiBounds,
{
    /// Creates a new `TempoEthApi`.
    pub fn new(eth_api: EthApi<N, DynRpcConverter<N::Evm, TempoNetwork>>) -> Self {
        Self { inner: eth_api }
    }
}

impl<N> EthApiTypes for TempoEthApi<N>
where
    N: TempoEthApiBounds,
{
    type Error = TempoEthApiError;
    type NetworkTypes = TempoNetwork;
    type RpcConvert = DynRpcConverter<N::Evm, TempoNetwork>;

    fn eth_api_settings(&self) -> &EthApiSettings {
        self.inner.eth_api_settings()
    }

    fn converter(&self) -> &Self::RpcConvert {
        self.inner.converter()
    }
}

impl<N> RpcNodeCore for TempoEthApi<N>
where
    N: TempoEthApiBounds,
{
    type Primitives = N::Primitives;
    type Provider = N::Provider;
    type Pool = N::Pool;
    type Evm = N::Evm;
    type Network = N::Network;

    #[inline]
    fn pool(&self) -> &Self::Pool {
        self.inner.pool()
    }

    #[inline]
    fn evm_config(&self) -> &Self::Evm {
        self.inner.evm_config()
    }

    #[inline]
    fn network(&self) -> &Self::Network {
        self.inner.network()
    }

    #[inline]
    fn provider(&self) -> &Self::Provider {
        self.inner.provider()
    }
}

impl<N> RpcNodeCoreExt for TempoEthApi<N>
where
    N: TempoEthApiBounds,
{
    #[inline]
    fn cache(&self) -> &EthStateCache<N::Primitives> {
        self.inner.cache()
    }
}

impl<N> EthApiSpec for TempoEthApi<N>
where
    N: TempoEthApiBounds,
{
    #[inline]
    fn starting_block(&self) -> U256 {
        self.inner.starting_block()
    }
}

impl<N> SpawnBlocking for TempoEthApi<N>
where
    N: TempoEthApiBounds,
{
    #[inline]
    fn io_task_spawner(&self) -> &Runtime {
        self.inner.task_spawner()
    }

    #[inline]
    fn tracing_task_pool(&self) -> &BlockingTaskPool {
        self.inner.blocking_task_pool()
    }

    #[inline]
    fn tracing_task_guard(&self) -> &BlockingTaskGuard {
        self.inner.blocking_task_guard()
    }

    #[inline]
    fn blocking_io_task_guard(&self) -> &Arc<tokio::sync::Semaphore> {
        self.inner.blocking_io_task_guard()
    }
}

impl<N> LoadPendingBlock for TempoEthApi<N>
where
    N: TempoEthApiBounds,
{
    #[inline]
    fn pending_block(&self) -> &Mutex<Option<PendingBlock<Self::Primitives>>> {
        self.inner.pending_block()
    }

    #[inline]
    fn pending_env_builder(&self) -> &dyn PendingEnvBuilder<Self::Evm> {
        self.inner.pending_env_builder()
    }

    #[inline]
    fn pending_block_kind(&self) -> PendingBlockKind {
        // Don't build a local pending block because the Tempo node can't build
        // one without consensus data (system transaction).
        PendingBlockKind::None
    }
}

impl<N> LoadFee for TempoEthApi<N>
where
    N: TempoEthApiBounds,
{
    #[inline]
    fn gas_oracle(&self) -> &GasPriceOracle<Self::Provider> {
        self.inner.gas_oracle()
    }

    #[inline]
    fn fee_history_cache(&self) -> &FeeHistoryCache<HeaderTy<N::Primitives>> {
        self.inner.fee_history_cache()
    }
}

impl<N> LoadState for TempoEthApi<N>
where
    N: TempoEthApiBounds,
{
    async fn next_available_nonce_for(
        &self,
        request: &RpcTxReq<Self::NetworkTypes>,
    ) -> Result<u64, Self::Error> {
        if let Some(nonce_key) = request.nonce_key
            && !nonce_key.is_zero()
        {
            let nonce = if nonce_key == TEMPO_EXPIRING_NONCE_KEY {
                0 // expiring nonce must be 0
            } else {
                let from = if let Some(from) = request.from {
                    from
                } else {
                    return Err(SignError::NoAccount.into_eth_err());
                };
                let slot = NonceManager::new().nonces[from][nonce_key].slot();
                let permit = self
                    .acquire_owned_blocking_io()
                    .await
                    .map_err(|_| EthApiError::InternalEthError)?;
                self.spawn_blocking_io(move |this| {
                    let _permit = permit;
                    let on_chain_nonce: u64 = this
                        .latest_state()?
                        .storage(NONCE_PRECOMPILE_ADDRESS, slot.into())
                        .map_err(Self::Error::from_eth_err)?
                        .unwrap_or_default()
                        .saturating_to();

                    // Pending 2D transactions form a gap-free sequence on each lane.
                    let highest_pending_nonce = this
                        .pool()
                        .get_pending_transactions_by_address_and_nonce_key(from, nonce_key)
                        .iter()
                        .map(|tx| tx.nonce())
                        .max();

                    next_lane_nonce(on_chain_nonce, highest_pending_nonce)
                        .map_err(Self::Error::from)
                })
                .await?
            };

            Ok(nonce)
        } else {
            Ok(self.inner.next_available_nonce_for(request).await?)
        }
    }
}

impl<N> EthState for TempoEthApi<N>
where
    N: TempoEthApiBounds,
{
    #[inline]
    async fn balance(
        &self,
        _address: alloy_primitives::Address,
        _block_id: Option<alloy_eips::BlockId>,
    ) -> Result<U256, Self::Error> {
        Ok(NATIVE_BALANCE_PLACEHOLDER)
    }

    #[inline]
    fn max_proof_window(&self) -> u64 {
        self.inner.eth_proof_window()
    }
}

impl<N> EthFees for TempoEthApi<N> where N: TempoEthApiBounds {}

impl<N> Trace for TempoEthApi<N> where N: TempoEthApiBounds {}

impl<N> EthCall for TempoEthApi<N> where N: TempoEthApiBounds {}

impl<N> GetBlockAccessList for TempoEthApi<N> where N: TempoEthApiBounds {}

impl<N> Call for TempoEthApi<N>
where
    N: TempoEthApiBounds,
{
    #[inline]
    fn call_gas_limit(&self) -> u64 {
        self.inner.gas_cap()
    }

    #[inline]
    fn max_simulate_blocks(&self) -> u64 {
        self.inner.max_simulate_blocks()
    }

    #[inline]
    fn compute_state_root_for_eth_simulate(&self) -> bool {
        self.inner.compute_state_root_for_eth_simulate()
    }

    #[inline]
    fn evm_memory_limit(&self) -> u64 {
        self.inner.evm_memory_limit()
    }

    fn simulate_call_nonce(
        &self,
        request: &TempoTransactionRequest,
        db: &mut dyn DynDatabase,
    ) -> Result<Option<u64>, EthApiError> {
        Ok(nonce_key_nonce(request, |slot| {
            db.get_storage(&NONCE_PRECOMPILE_ADDRESS, &slot)
        })?)
    }

    /// Returns the max gas limit that the caller can afford given a transaction environment.
    fn caller_gas_allowance(
        &self,
        mut db: impl Database<Error: Into<EthApiError>>,
        evm_env: &EvmEnvFor<Self::Evm>,
        tx_env: &TxEnvFor<Self::Evm>,
    ) -> Result<u64, Self::Error> {
        // A fee payer signature that does not recover is the sponsor's error, not the sender's.
        let fee_payer = tx_env.fee_payer().map_err(|_| {
            TempoEthApiError::from(BlockExecutionError::from(BlockValidationError::other(
                HandlerError::external(TempoInvalidTransaction::InvalidFeePayerSignature),
            )))
        })?;

        let actions = StorageActions::disabled();
        let fee_token_balance = match self.evm_config().resolve_fee_token(
            &mut db,
            tx_env.inner(),
            fee_payer,
            evm_env.spec,
            actions.clone(),
        ) {
            Ok(fee_token) => db
                .get_token_balance(fee_token, fee_payer, evm_env.spec, actions)
                .map_err(ProviderError::other)?,
            // No token covers the initial gas bound; cap it by the largest candidate balance.
            Err(TempoPrecompileError::TIP20(TIP20Error::InsufficientBalance(error))) => {
                error.available
            }
            Err(error) => return Err(ProviderError::other(error).into()),
        };
        // The handler checks the balance against `gas_limit * max_fee_per_gas`.
        let gas_price = Transaction::max_fee_per_gas(tx_env.inner());

        Ok(fee_token_balance
            // multiply by the scaling factor
            .saturating_mul(TEMPO_GAS_PRICE_SCALING_FACTOR)
            // Calculate the amount of gas the caller can afford with the specified gas price.
            .checked_div(U256::from(gas_price))
            // This will be 0 if gas price is 0. It is fine, because we check it before.
            .unwrap_or_default()
            .saturating_to())
    }

    fn create_txn_env(
        &self,
        evm_env: &EvmEnvFor<Self::Evm>,
        mut request: TempoTransactionRequest,
        mut db: impl Database<Error: Into<EthApiError>>,
    ) -> Result<TxEnvFor<Self::Evm>, Self::Error> {
        if request.nonce.is_none()
            && let Some(nonce) = nonce_key_nonce(&request, |slot| {
                db.get_storage(&NONCE_PRECOMPILE_ADDRESS, &slot)
                    .map_err(Into::into)
            })?
        {
            request.nonce = Some(nonce);
        }

        Ok(self.inner.create_txn_env(evm_env, request, db)?)
    }
}

impl<N> EstimateCall for TempoEthApi<N>
where
    N: TempoEthApiBounds,
{
    async fn estimate_gas_at(
        &self,
        request: RpcTxReq<Self::NetworkTypes>,
        at: BlockId,
        overrides: EvmOverrides,
    ) -> Result<U256, Self::Error> {
        estimate_gas_at_with(self, request, at, overrides, |_, estimate| estimate()).await?
    }
}

impl<N> EthSubscriptions for TempoEthApi<N> where N: TempoEthApiBounds {}
impl<N> LoadBlock for TempoEthApi<N> where N: TempoEthApiBounds {}
impl<N> LoadReceipt for TempoEthApi<N> where N: TempoEthApiBounds {}
impl<N> EthBlocks for TempoEthApi<N>
where
    N: TempoEthApiBounds,
{
    /// Recovers secp256k1 keychain key IDs on the shared block before it is converted.
    ///
    /// `clone_into_rpc_block` hands the converter clones of the transactions, so serializing the
    /// response would fill the `keyId` cache of the clones only. Recovering the key ID on the
    /// borrowed block lets the cached block keep it and spares the next request a recovery per
    /// secp256k1 keychain transaction.
    fn convert_block(
        &self,
        block: &RecoveredBlock<ProviderBlock<Self::Provider>>,
        full: bool,
    ) -> Result<RpcBlock<Self::NetworkTypes>, Self::Error> {
        if full {
            for tx in block.body().transactions() {
                if let Some(aa) = tx.as_aa() {
                    aa.populate_secp256k1_key_id();
                }
            }
        }

        Ok(block.clone_into_rpc_block(
            full.into(),
            |tx, tx_info| self.converter().fill(tx, tx_info),
            |header, block_size| self.converter().convert_header(header, Some(block_size)),
        )?)
    }
}

impl<N> LoadTransaction for TempoEthApi<N>
where
    N: TempoEthApiBounds,
{
    fn recover_raw_pooled_transaction(
        &self,
        tx: &[u8],
    ) -> Result<Recovered<TempoTxEnvelope>, EthApiError> {
        let transaction = self.inner.recover_raw_pooled_transaction(tx)?;
        if transaction.inner().is_system_tx() {
            return Err(EthApiError::InvalidTransactionSignature);
        }
        Ok(transaction)
    }
}

impl<N> EthTransactions for TempoEthApi<N>
where
    N: TempoEthApiBounds,
{
    fn signers(&self) -> &SignersForRpc<Self::Provider, Self::NetworkTypes> {
        self.inner.signers()
    }

    fn send_raw_transaction_sync_timeout(&self) -> std::time::Duration {
        self.inner.send_raw_transaction_sync_timeout()
    }

    fn send_pool_transaction(
        &self,
        origin: TransactionOrigin,
        tx: WithEncoded<PoolTx<Self::Pool>>,
    ) -> impl Future<Output = Result<B256, Self::Error>> + Send {
        self.inner
            .send_pool_transaction(origin, tx)
            .map_err(Into::into)
    }
}

/// Converter for Tempo receipts.
#[derive(Debug, Clone)]
#[expect(clippy::type_complexity)]
pub struct TempoReceiptConverter<Provider, ChainSpec = TempoChainSpec> {
    inner: EthReceiptConverter<
        ChainSpec,
        fn(TempoReceipt, usize, TransactionMeta) -> ReceiptWithBloom<TempoReceipt<Log>>,
    >,
    /// Reads the block and state needed to find the address of a 2D or expiring nonce CREATE.
    provider: Provider,
}

impl<Provider, ChainSpec> TempoReceiptConverter<Provider, ChainSpec> {
    pub fn new(chain_spec: Arc<ChainSpec>, provider: Provider) -> Self {
        Self {
            provider,
            inner: EthReceiptConverter::new(chain_spec).with_builder(
                |receipt: TempoReceipt, next_log_index, meta| {
                    let TempoReceipt {
                        tx_type,
                        success,
                        cumulative_gas_used,
                        logs,
                    } = receipt;
                    TempoReceipt {
                        tx_type,
                        success,
                        cumulative_gas_used,
                        logs: Log::collect_for_receipt(next_log_index, meta, logs),
                    }
                    .into()
                },
            ),
        }
    }
}

impl<Provider, ChainSpec> ReceiptConverter<TempoPrimitives>
    for TempoReceiptConverter<Provider, ChainSpec>
where
    Provider: BlockReader<Block = tempo_primitives::Block>
        + ReceiptProvider<Receipt = TempoReceipt>
        + StateProviderFactory
        + Debug
        + 'static,
    ChainSpec: EthChainSpec + 'static,
{
    type RpcReceipt = TempoTransactionReceipt;
    type RpcLog = Log;
    type Error = EthApiError;

    fn convert_log(
        &self,
        log: Log,
        _receipt: &TempoReceipt,
        _header: &SealedHeaderFor<TempoPrimitives>,
    ) -> Result<Self::RpcLog, Self::Error> {
        Ok(log)
    }

    fn convert_receipts(
        &self,
        receipts: Vec<ConvertReceiptInput<'_, TempoPrimitives>>,
    ) -> Result<Vec<Self::RpcReceipt>, Self::Error> {
        self.convert(receipts, None)
    }

    fn convert_receipts_with_block(
        &self,
        receipts: Vec<ConvertReceiptInput<'_, TempoPrimitives>>,
        block: &RecoveredBlock<tempo_primitives::Block>,
    ) -> Result<Vec<Self::RpcReceipt>, Self::Error> {
        self.convert(receipts, Some(block))
    }
}

impl<Provider, ChainSpec> TempoReceiptConverter<Provider, ChainSpec>
where
    Provider: BlockReader<Block = tempo_primitives::Block>
        + ReceiptProvider<Receipt = TempoReceipt>
        + StateProviderFactory,
    ChainSpec: EthChainSpec + 'static,
{
    /// Converts `receipts`, all from one block, which is `block` when the caller has it.
    fn convert(
        &self,
        receipts: Vec<ConvertReceiptInput<'_, TempoPrimitives>>,
        block: Option<&RecoveredBlock<tempo_primitives::Block>>,
    ) -> Result<Vec<TempoTransactionReceipt>, EthApiError> {
        let lane_creates = self.lane_create_addresses(&receipts, block)?;
        let receipt_context = receipts
            .iter()
            .map(|r| (r.tx, r.meta.index))
            .collect::<Vec<_>>();
        self.inner
            .convert_receipts(receipts)?
            .into_iter()
            .zip(receipt_context)
            .map(|(inner, (tx, index))| {
                let mut receipt = TempoTransactionReceipt {
                    inner,
                    fee_token: None,
                    // should never fail, we only deal with valid transactions here
                    fee_payer: tx
                        .fee_payer(tx.signer())
                        .map_err(|_| EthApiError::InvalidTransactionSignature)?,
                };

                // The Ethereum converter derives the CREATE address from `tx.nonce()`, which
                // for a 2D or expiring nonce transaction is its lane nonce. The contract is
                // deployed at the sender's account nonce instead, so report that address when
                // it can be determined from the block, and no address otherwise.
                if receipt.inner.contract_address.is_some() && !is_protocol_nonce(tx.nonce_key()) {
                    receipt.inner.contract_address = lane_creates.get(&index).copied();
                }

                if receipt.effective_gas_price == 0 || receipt.gas_used == 0 {
                    return Ok(receipt);
                }

                // Set fee token to the address that emitted the last log.
                //
                // Assumption is that every non-free transaction will end with a
                // fee token transfer to TIPFeeManager.
                receipt.fee_token = receipt.logs().last().map(|log| log.address());
                Ok(receipt)
            })
            .collect()
    }

    /// Returns the addresses of the successful 2D and expiring nonce CREATEs among `receipts`,
    /// by transaction index, for those whose address the block determines.
    ///
    /// Every protocol nonce transaction of a sender bumps its account nonce once, and so does every
    /// lane CREATE that succeeds: a CREATE may only be a Tempo transaction's first call, and a
    /// failed lane transaction rolls the bump back. Other lane transactions leave it alone. Walking
    /// the block from the sender's account nonce before it assigns each successful lane CREATE its
    /// nonce, accepted only if the walk ends at the account nonce after the block, so any other
    /// bump, such as an EIP-7702 authorization, leaves the sender's CREATEs without an address. Each
    /// transaction's outcome comes from the block's stored receipts, since `receipts` may hold only
    /// some of them.
    ///
    /// Returns no addresses if the block is not stored, such as a pending block, or its state is
    /// pruned, not yet synced or gone after a reorg.
    fn lane_create_addresses(
        &self,
        receipts: &[ConvertReceiptInput<'_, TempoPrimitives>],
        block: Option<&RecoveredBlock<tempo_primitives::Block>>,
    ) -> Result<HashMap<u64, Address>, ProviderError> {
        let senders = receipts
            .iter()
            .filter(|r| {
                r.receipt.success && r.tx.kind().is_create() && !is_protocol_nonce(r.tx.nonce_key())
            })
            .map(|r| r.tx.signer())
            .collect::<HashSet<_>>();
        let Some(block_hash) = receipts.first().map(|r| r.meta.block_hash) else {
            return Ok(HashMap::default());
        };
        if senders.is_empty() {
            return Ok(HashMap::default());
        }

        let result = (|| {
            let block = match block {
                Some(block) => Cow::Borrowed(block),
                None => match self
                    .provider
                    .recovered_block(block_hash.into(), TransactionVariant::NoHash)?
                {
                    Some(block) => Cow::Owned(block),
                    None => return Ok(HashMap::default()),
                },
            };
            let parent_state = self
                .provider
                .state_by_block_hash(block.header().inner.parent_hash)?;
            let state = self.provider.state_by_block_hash(block_hash)?;
            let Some(block_receipts) = self.provider.receipts_by_block(block_hash.into())? else {
                return Ok(HashMap::default());
            };

            let mut addresses = HashMap::default();
            for sender in senders {
                let account_nonce = |state: &StateProviderBox| {
                    Ok::<_, ProviderError>(
                        state
                            .basic_account(&sender)?
                            .map_or(0, |account| account.nonce),
                    )
                };
                let after = account_nonce(&state)?;
                let mut nonce = account_nonce(&parent_state)?;
                let mut created = Vec::new();
                for (index, ((signer, tx), receipt)) in
                    (0u64..).zip(block.transactions_with_sender().zip(&block_receipts))
                {
                    if *signer != sender {
                        continue;
                    }
                    if !is_protocol_nonce(tx.nonce_key()) {
                        if !tx.kind().is_create() || !receipt.success {
                            continue;
                        }
                        created.push((index, sender.create(nonce)));
                    }
                    nonce = nonce.saturating_add(1);
                }
                if nonce == after {
                    addresses.extend(created);
                }
            }
            Ok(addresses)
        })();
        match result {
            Err(
                ProviderError::StateAtBlockPruned(_)
                | ProviderError::InsufficientChangesets { .. }
                | ProviderError::BlockExpired { .. }
                | ProviderError::StateUnavailableDuringSync
                | ProviderError::StateForHashNotFound(_),
            ) => Ok(HashMap::default()),
            result => result,
        }
    }
}

/// Returns whether a transaction with `nonce_key` uses the account's protocol nonce: it is not a
/// Tempo transaction, or its nonce key is zero.
fn is_protocol_nonce(nonce_key: Option<U256>) -> bool {
    nonce_key.is_none_or(|key| key.is_zero())
}

#[derive(Debug)]
pub struct TempoEthApiBuilder<N = ()> {
    _marker: PhantomData<fn() -> N>,
}

impl<N> Default for TempoEthApiBuilder<N> {
    fn default() -> Self {
        Self {
            _marker: PhantomData,
        }
    }
}

impl<N> EthApiBuilder<N> for TempoEthApiBuilder<N>
where
    N: FullNodeComponents<Types: NodeTypes<Primitives = TempoPrimitives>>,
    RpcNodeCoreFor<N>: TempoEthApiBounds
        + RpcNodeCore<
            Provider = <N as FullNodeTypes>::Provider,
            Pool = <N as FullNodeComponents>::Pool,
            Evm = <N as FullNodeComponents>::Evm,
            Network = <N as FullNodeComponents>::Network,
        >,
    <<RpcNodeCoreFor<N> as RpcNodeCore>::Evm as ConfigureEvm>::NextBlockEnvCtx:
        BuildPendingEnv<TempoHeader>,
    <N::Types as NodeTypes>::ChainSpec: Hardforks + EthereumHardforks,
{
    type EthApi = TempoEthApi<RpcNodeCoreFor<N>>;

    async fn build_eth_api(self, ctx: EthApiCtx<'_, N>) -> eyre::Result<Self::EthApi> {
        let provider = FullNodeComponents::provider(ctx.components).clone();
        let chain_spec = provider.chain_spec();
        let eth_api = ctx
            .eth_api_builder()
            .map_converter(|_| {
                RpcConverter::new(TempoReceiptConverter::new(chain_spec, provider)).erased()
            })
            .build();

        Ok(TempoEthApi::new(eth_api))
    }
}

/// Estimates gas for `request` at `at`, running the underlying `estimate_gas_with` call through
/// `run`.
///
/// From T14 a fee payer signature costs one cold account access: the fee payer's account is read to
/// check its root key. A request carrying [`FEE_PAYER_SIGNATURE_MARKER`] is sponsored by a fee payer
/// that is not known yet, so the estimate adds that access on top of the unsponsored estimate and
/// keeps a request gas limit as a bound on the total. Before T14 the marker is not handled and the
/// request is estimated as it is.
#[allow(clippy::manual_async_fn)] // Explicit `+ Send` avoids rustc's RPITIT Send check on `StateProviderBox`.
pub fn estimate_gas_at_with<Api, E>(
    api: &Api,
    mut request: TempoTransactionRequest,
    at: BlockId,
    overrides: EvmOverrides,
    run: impl FnOnce(Api, Box<dyn FnOnce() -> Result<U256, Api::Error>>) -> Result<U256, E>
    + Send
    + 'static,
) -> impl Future<Output = Result<Result<U256, E>, Api::Error>> + Send
where
    Api: EstimateCall + SpawnBlocking + EthApiTypes<NetworkTypes = TempoNetwork>,
    Api::Evm: ConfigureEvm<BlockExecutorFactory: BlockExecutorFactory<EvmEnv = TempoEvmEnv>>,
    E: Send + 'static,
{
    async move {
        let permit = api
            .acquire_owned_blocking_io()
            .await
            .map_err(|_| Api::Error::from_eth_err(EthApiError::InternalEthError))?;
        let (evm_env, at) = api.evm_env_at(at).await?;
        let fee_payer_access = strip_fee_payer_marker(&mut request, &evm_env);
        let result = api
            .spawn_blocking_io_with_state(at, move |api, state| {
                let _permit = permit;
                let estimate_api = api.clone();
                Ok(run(
                    api,
                    Box::new(move || {
                        estimate_api.estimate_gas_with(
                            evm_env,
                            request,
                            state.into_evm_state_provider(),
                            overrides,
                        )
                    }),
                ))
            })
            .await?;
        Ok(result.map(|estimate| estimate.saturating_add(U256::from(fee_payer_access))))
    }
}

/// Strips a T14+ [`FEE_PAYER_SIGNATURE_MARKER`] from `request` and lowers its gas limit to match.
/// Returns the fee payer's access gas to add to the estimate, or zero.
fn strip_fee_payer_marker(request: &mut TempoTransactionRequest, evm_env: &TempoEvmEnv) -> u64 {
    if request.fee_payer_signature != Some(FEE_PAYER_SIGNATURE_MARKER) || !evm_env.spec.is_t14() {
        return 0;
    }
    let fee_payer_access = account_access_gas(&evm_env.version.gas_params, true);
    request.fee_payer_signature = None;
    request.inner.gas = request
        .inner
        .gas
        .map(|limit| limit.saturating_sub(fee_payer_access));
    fee_payer_access
}

/// Returns the next lane nonce, accounting for pending transactions without regressing state.
fn next_lane_nonce(
    on_chain_nonce: u64,
    highest_pending_nonce: Option<u64>,
) -> Result<u64, EthApiError> {
    match highest_pending_nonce {
        Some(pending) if pending >= on_chain_nonce => {
            pending
                .checked_add(1)
                .ok_or(EthApiError::InvalidTransaction(
                    RpcInvalidTransactionError::NonceMaxValue,
                ))
        }
        _ => Ok(on_chain_nonce),
    }
}

/// Returns the current nonce of the lane a request's `nonceKey` selects, reading `NonceManager`
/// storage through `read_slot`, or `None` for the protocol nonce.
fn nonce_key_nonce<E>(
    request: &TempoTransactionRequest,
    read_slot: impl FnOnce(U256) -> Result<U256, E>,
) -> Result<Option<u64>, E> {
    let Some(nonce_key) = request.nonce_key.filter(|key| !key.is_zero()) else {
        return Ok(None);
    };
    if nonce_key == TEMPO_EXPIRING_NONCE_KEY {
        // expiring nonce must be 0
        return Ok(Some(0));
    }
    let slot = NonceManager::new().nonces[request.from.unwrap_or_default()][nonce_key].slot();
    Ok(Some(read_slot(slot)?.saturating_to()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::node::TempoNode;
    use alloy::{
        consensus::{BlockBody, Header},
        primitives::{Signature, TxKind, keccak256, map::AddressMap},
    };
    use reth_db_common::init::init_genesis;
    use reth_primitives_traits::{Account, Block as _};
    use reth_provider::{
        BlockWriter, ExecutionOutcome, MetadataWriter, PruneCheckpointWriter,
        providers::BlockchainProvider, test_utils::create_test_provider_factory_with_node_types,
    };
    use reth_prune_types::{PruneCheckpoint, PruneSegment};
    use reth_storage_api::metadata::keys;
    use reth_trie_common::HashedPostState;
    use tempo_chainspec::spec::DEV;
    use tempo_primitives::{
        TempoTxType,
        transaction::{Call, TempoTransaction},
    };

    #[test]
    fn next_lane_nonce_handles_stale_entries_and_overflow() {
        assert_eq!(next_lane_nonce(5, Some(3)).unwrap(), 5);

        assert!(matches!(
            next_lane_nonce(0, Some(u64::MAX)),
            Err(EthApiError::InvalidTransaction(
                RpcInvalidTransactionError::NonceMaxValue
            ))
        ));
    }

    #[test]
    fn lane_create_receipt_omits_address_when_parent_state_is_pruned() -> eyre::Result<()> {
        let factory = create_test_provider_factory_with_node_types::<TempoNode>(DEV.clone());
        let parent_hash = init_genesis(&factory)?;

        let tx = TempoTransaction {
            nonce_key: U256::ONE,
            calls: vec![Call {
                to: TxKind::Create,
                value: U256::ZERO,
                input: Default::default(),
            }],
            ..Default::default()
        }
        .into_signed(Signature::test_signature().into());
        let block = tempo_primitives::Block {
            header: TempoHeader {
                inner: Header {
                    number: 1,
                    parent_hash,
                    ..Default::default()
                },
                ..Default::default()
            },
            body: BlockBody {
                transactions: vec![tx.into()],
                ..Default::default()
            },
        };
        let sender = Address::random();
        let block = RecoveredBlock::new_sealed(block.seal_slow(), vec![sender]);
        let receipt = TempoReceipt {
            tx_type: TempoTxType::AA,
            success: true,
            cumulative_gas_used: 60_000,
            logs: vec![],
        };

        // The CREATE bumps the sender's account nonce from 0 to 1.
        let account = Some(Account {
            nonce: 1,
            ..Default::default()
        });
        let provider_rw = factory.provider_rw()?;
        provider_rw.append_blocks_with_state(
            vec![block.clone()],
            &ExecutionOutcome::new_init(
                AddressMap::from_iter([(sender, (None, account.clone(), Default::default()))]),
                HashMap::from_iter([(1, AddressMap::from_iter([(sender, (Some(None), vec![]))]))]),
                [],
                vec![vec![receipt.clone()]],
                1,
                Vec::new(),
            ),
            HashedPostState::default()
                .with_accounts([(keccak256(sender), account)])
                .into_sorted(),
        )?;
        provider_rw.commit()?;

        let tx = block.transactions_recovered().next().unwrap();
        let input = ConvertReceiptInput {
            receipt,
            tx,
            gas_used: 60_000,
            next_log_index: 0,
            meta: TransactionMeta {
                block_hash: block.hash(),
                block_number: 1,
                ..Default::default()
            },
        };
        let provider = BlockchainProvider::new(factory.clone())?;
        let converter = TempoReceiptConverter::new(DEV.clone(), provider);
        let receipts = converter.convert_receipts_with_block(vec![input.clone()], &block)?;
        assert_eq!(receipts[0].inner.contract_address, Some(sender.create(0)));

        // Prune the history needed for the parent state but keep the block and its receipts.
        let provider_rw = factory.provider_rw()?;
        for segment in [PruneSegment::AccountHistory, PruneSegment::StorageHistory] {
            provider_rw.save_prune_checkpoint(segment, PruneCheckpoint::pruned_through(1))?;
        }
        provider_rw.commit()?;
        let receipts = converter.convert_receipts_with_block(vec![input.clone()], &block)?;
        assert_eq!(receipts[0].inner.contract_address, None);

        // Expire the body too, as a verified snapshot does, so looking up the block fails.
        let provider_rw = factory.provider_rw()?;
        provider_rw.write_metadata(keys::VERIFIED_SNAPSHOT_BODIES, Vec::new())?;
        provider_rw
            .save_prune_checkpoint(PruneSegment::Bodies, PruneCheckpoint::pruned_through(1))?;
        provider_rw.commit()?;
        let receipts = converter.convert_receipts(vec![input])?;
        assert_eq!(receipts[0].inner.contract_address, None);

        Ok(())
    }
}
