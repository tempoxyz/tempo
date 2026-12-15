use super::*;

use alloy_consensus::Header;
use alloy_genesis::Genesis;
use alloy_primitives::{Signature, address};
use alloy_rpc_types_engine::PayloadAttributes as EthPayloadAttributes;
use reth_primitives_traits::SealedHeader;
use reth_provider::test_utils::{ExtendedAccount, MockEthProvider};
use reth_tasks::Runtime;
use reth_transaction_pool::{
    Pool, TransactionOrigin, TransactionValidationTaskExecutor, blobstore::InMemoryBlobStore,
};
use std::sync::atomic::{AtomicBool, Ordering};
use tempo_chainspec::{hardfork::TempoHardfork, spec::DEV};
use tempo_contracts::{precompiles::ITIP20, zones::IZoneOutbox};
use tempo_evm::ResolvedFeeToken;
use tempo_precompiles::{
    PATH_USD_ADDRESS, TIP403_REGISTRY_ADDRESS,
    storage::{Handler as _, StorageCtx, StorageKey as _, hashmap::HashMapStorageProvider},
    tip20::{
        TIP20Token,
        slots::{PAUSED, TOTAL_SUPPLY},
    },
    tip403_registry::{ALLOW_ALL_POLICY_ID, TIP403Registry, tip403_registry_slots},
    zone_factory::ZonePortalStorage,
};
use tempo_primitives::TempoPrimitives;
use tempo_transaction_pool::{
    AA2dPool,
    amm::AmmLiquidityCache,
    ordering::TempoTipOrdering,
    validator::{
        DEFAULT_AA_VALID_AFTER_MAX_SECS, DEFAULT_MAX_TEMPO_AUTHORIZATIONS,
        TempoTransactionValidator,
    },
};
use zone_precompiles::tempo_state::slots::TEMPO_BLOCK_HASH;
use zone_primitives::constants::{TEMPO_STATE_ADDRESS, zone_chain_id};

const SENDER: Address = address!("0x00000000000000000000000000000000000a11ce");
const RECIPIENT: Address = address!("0x0000000000000000000000000000000000000b0b");

type Provider = MockEthProvider<TempoPrimitives, ZoneChainSpec>;

struct Fixture {
    builder: ZonePayloadBuilder<Provider>,
    payload: PayloadConfig<ZonePayloadAttributes, TempoHeader>,
}

impl Fixture {
    fn new() -> Self {
        let mut genesis: Genesis =
            serde_json::from_str(include_str!("../../../node/assets/zone-dev-genesis.json"))
                .unwrap();
        genesis.config.chain_id = zone_chain_id(DEV.chain_id(), 1).unwrap();
        let l1_parent = SealedHeader::seal_slow(TempoHeader::default());
        genesis
            .alloc
            .get_mut(&TEMPO_STATE_ADDRESS)
            .unwrap()
            .storage
            .as_mut()
            .unwrap()
            .insert(TEMPO_BLOCK_HASH.into(), l1_parent.hash());
        genesis
            .alloc
            .get_mut(&PATH_USD_ADDRESS)
            .unwrap()
            .storage
            .as_mut()
            .unwrap()
            .extend([
                (
                    B256::from(
                        TIP20Token::from_address_unchecked(PATH_USD_ADDRESS).balances[SENDER]
                            .slot(),
                    ),
                    B256::from(U256::from(1_000_000_000u64)),
                ),
                (
                    B256::from(TOTAL_SUPPLY),
                    B256::from(U256::from(1_000_000_000u64)),
                ),
            ]);
        genesis.alloc.entry(SENDER).or_default();
        let chain_spec = ZoneChainSpec::from_genesis(genesis).unwrap();
        let provider = MockEthProvider::<TempoPrimitives>::new()
            .with_chain_spec(chain_spec)
            .with_genesis_block();
        let chain_spec = provider.chain_spec();
        provider.extend_accounts(
            chain_spec
                .genesis()
                .alloc
                .iter()
                .map(|(&address, account)| {
                    let mut extended =
                        ExtendedAccount::new(account.nonce.unwrap_or_default(), account.balance);
                    if let Some(code) = &account.code {
                        extended = extended.with_bytecode(code.clone());
                    }
                    if let Some(storage) = &account.storage {
                        extended = extended.extend_storage(
                            storage.iter().map(|(&slot, &value)| (slot, value.into())),
                        );
                    }
                    (address, extended)
                }),
        );
        let evm_config = ZoneEvmConfig::new_without_l1(chain_spec.clone());
        let mut slots = HashMapStorageProvider::new_with_spec(1, TempoHardfork::T15);
        StorageCtx::enter(&mut slots, || {
            let mut portal = ZonePortalStorage::new(Address::ZERO);
            portal.token_configs[PATH_USD_ADDRESS].enabled.write(true)?;
            portal.pause_expiry.write(0)?;
            portal.is_access_enforced.write(false)?;
            portal.is_gateway_enforced.write(false)?;
            portal.identity_enforced.write(false)?;
            let mut registry = TIP403Registry::new();
            registry.set_token_transfer_policy(Address::ZERO, ALLOW_ALL_POLICY_ID)?;
            registry.set_token_transfer_policy(PATH_USD_ADDRESS, ALLOW_ALL_POLICY_ID)
        })
        .unwrap();
        {
            let mut cache = evm_config.l1_reader().cache().lock();
            cache.invalidate_and_set_anchor(1, []);
            for (address, slot, value) in slots.into_storage() {
                cache.set(address, slot.into(), 0, value.into());
            }
            cache.set(PATH_USD_ADDRESS, PAUSED.into(), 0, B256::ZERO);
            for address in [SENDER, RECIPIENT, Address::ZERO] {
                cache.set_commitment(address, 0, B256::ZERO);
            }
            // Internal outbox/fee transfers still enforce the recipient's Tempo policy.
            for recipient in [
                ZONE_OUTBOX_ADDRESS,
                zone_primitives::constants::ZONE_FEE_MANAGER_ADDRESS,
            ] {
                cache.set(
                    TIP403_REGISTRY_ADDRESS,
                    recipient
                        .mapping_slot(tip403_registry_slots::RECEIVE_POLICIES)
                        .into(),
                    0,
                    B256::ZERO,
                );
            }
        }

        let blob_store = InMemoryBlobStore::default();
        let validator =
            TransactionValidationTaskExecutor::eth_builder(provider.clone(), evm_config.clone())
                .disable_balance_check()
                .build::<TempoPooledTransaction, _>(blob_store.clone());
        let amm = AmmLiquidityCache::new(provider.clone()).unwrap();
        let validator = TempoTransactionValidator::new(
            validator,
            DEFAULT_AA_VALID_AFTER_MAX_SECS,
            DEFAULT_MAX_TEMPO_AUTHORIZATIONS,
            amm,
        )
        .with_disable_fee_amm_check(true);
        let (executor, validation_task) = TransactionValidationTaskExecutor::new(validator);
        tokio::spawn(validation_task.run());
        let pool = TempoTransactionPool::new(
            Pool::new(
                executor,
                TempoTipOrdering::default(),
                blob_store,
                Default::default(),
            ),
            AA2dPool::default(),
        );
        let builder = ZonePayloadBuilder {
            pool,
            provider,
            evm_config,
            task_executor: Runtime::test(),
            withdrawal_batch_interval_blocks: DEFAULT_WITHDRAWAL_BATCH_INTERVAL_BLOCKS,
            withdrawal_reveal_encryptor: None,
            transfer_allowlist: None,
            metrics: ZonePayloadBuilderMetrics::default(),
            virtual_address_keys: vec![],
        };
        let attrs = ZonePayloadAttributes {
            inner: EthPayloadAttributes {
                timestamp: chain_spec.genesis_header().timestamp() + 1,
                prev_randao: B256::ZERO,
                suggested_fee_recipient: Address::ZERO,
                withdrawals: Some(vec![]),
                parent_beacon_block_root: Some(B256::ZERO),
                slot_number: None,
                target_gas_limit: None,
            },
            timestamp_millis_part: 0,
            tempo_import: TempoImport::Full(Box::new(PreparedL1Block {
                header: SealedHeader::seal_slow(TempoHeader {
                    inner: Header {
                        number: 1,
                        parent_hash: l1_parent.hash(),
                        ..Default::default()
                    },
                    ..Default::default()
                }),
                enabled_tokens: vec![],
                queued_deposits: vec![],
                decryptions: vec![],
                recipients: vec![],
                follows_checkpoint_blocks: false,
            })),
            build_state: Default::default(),
        };
        let parent = SealedHeader::new(
            chain_spec.genesis_header().clone(),
            chain_spec.genesis_hash(),
        );
        let id = attrs.payload_id(&parent.hash());
        let payload = PayloadConfig::new(Arc::new(parent), attrs, id);
        Self { builder, payload }
    }

    async fn add(
        &self,
        nonce: u64,
        to: Address,
        input: impl Into<Bytes>,
        gas_price: u128,
    ) -> TxHash {
        let tx = TxLegacy {
            chain_id: Some(self.builder.provider.chain_spec().chain_id()),
            nonce,
            gas_price,
            gas_limit: 5_000_000,
            to: to.into(),
            value: U256::ZERO,
            input: input.into(),
        };
        let pooled = TempoPooledTransaction::new(Recovered::new_unchecked(
            tx.into_signed(Signature::test_signature()).into(),
            SENDER,
        ));
        pooled.set_resolved_fee_token(ResolvedFeeToken::Selected(PATH_USD_ADDRESS));
        let hash = *pooled.hash();
        tokio::time::timeout(
            std::time::Duration::from_secs(5),
            self.builder
                .pool
                .add_transaction(TransactionOrigin::External, pooled),
        )
        .await
        .unwrap()
        .expect("admit fixture transaction");
        hash
    }

    fn build(&self, best: Option<TempoBuiltPayload>) -> BuildOutcome<TempoBuiltPayload> {
        self.builder
            .try_build(BuildArguments::new(
                Default::default(),
                None,
                None,
                self.payload.clone(),
                Default::default(),
                best,
            ))
            .unwrap()
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn try_build_keeps_the_pool_prefix_and_finalizes_a_new_withdrawal_last() {
    let mut f = Fixture::new();
    // Force an empty batch on the first build so the rebuild must replace that finalizer.
    f.builder.withdrawal_batch_interval_blocks = 1;
    let empty = f.build(None).into_payload().unwrap();
    assert_eq!(empty.block().body().transactions.len(), 2);
    assert!(
        empty
            .block()
            .body()
            .transactions
            .iter()
            .all(TempoTxEnvelope::is_system_tx)
    );
    let approval = f
        .add(
            0,
            PATH_USD_ADDRESS,
            ITIP20::approveCall {
                spender: ZONE_OUTBOX_ADDRESS,
                amount: U256::MAX,
            }
            .abi_encode(),
            100_000_000_000,
        )
        .await;
    let first = f.build(Some(empty)).into_payload().unwrap();
    assert_eq!(first.block().body().transactions.len(), 3);
    assert_eq!(*first.block().body().transactions[1].tx_hash(), approval);

    let withdrawal = f
        .add(
            1,
            ZONE_OUTBOX_ADDRESS,
            IZoneOutbox::requestWithdrawal_0Call {
                token: PATH_USD_ADDRESS,
                to: RECIPIENT,
                amount: 10,
                memo: B256::ZERO,
                gasLimit: 0,
                zoneFallbackRecipient: SENDER,
                data: Bytes::new(),
                revealTo: Bytes::new(),
            }
            .abi_encode(),
            100_000_000_000,
        )
        .await;
    assert_eq!(f.builder.pool.pending_transactions().len(), 2);
    let rebuilt = f.build(Some(first.clone())).into_payload().unwrap();
    let txs = &rebuilt.block().body().transactions;
    assert_eq!(&txs[..2], &first.block().body().transactions[..2]);
    assert_eq!(*txs[2].tx_hash(), withdrawal);
    assert_eq!(txs.len(), 4);
    let finalize = IZoneOutbox::finalizeWithdrawalBatchCall::abi_decode(txs[3].input()).unwrap();
    assert!(txs[3].is_system_tx());
    assert_eq!(finalize.count, U256::ONE);
}

#[tokio::test(flavor = "multi_thread")]
async fn try_build_aborts_with_only_a_pinned_replacement_pending() {
    let f = Fixture::new();
    let hash = f.add(0, RECIPIENT, Bytes::new(), 100_000_000_000).await;
    let first = f.build(None).into_payload().unwrap();
    assert_eq!(*first.block().body().transactions[1].tx_hash(), hash);
    tokio::time::timeout(
        std::time::Duration::from_secs(1),
        f.payload
            .attributes
            .build_state
            .first_build_with_users
            .notified(),
    )
    .await
    .unwrap();
    let replacement = f.add(0, RECIPIENT, Bytes::new(), 200_000_000_000).await;
    assert_eq!(
        f.builder
            .pool
            .pending_transactions()
            .iter()
            .map(|tx| *tx.hash())
            .collect::<Vec<_>>(),
        [replacement]
    );

    // Any re-execution now fails L1 continuity before reaching the pinned transaction.
    f.builder
        .provider
        .add_account(TEMPO_STATE_ADDRESS, ExtendedAccount::new(0, U256::ZERO));
    assert!(matches!(f.build(Some(first)), BuildOutcome::Aborted { .. }));
}

#[derive(Debug, Default)]
struct ToggleAllowlist(AtomicBool);

impl TransferAllowlist for ToggleAllowlist {
    fn allows_all(&self, _addresses: &[Address]) -> bool {
        self.0.load(Ordering::Relaxed)
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn try_build_drops_revoked_pinned_transfer_even_without_new_pool_transactions() {
    let mut f = Fixture::new();
    let allowlist = Arc::new(ToggleAllowlist(AtomicBool::new(true)));
    f.builder.transfer_allowlist = Some(allowlist.clone());
    let hash = f
        .add(
            0,
            PATH_USD_ADDRESS,
            ITIP20::transferCall {
                to: RECIPIENT,
                amount: U256::ONE,
            }
            .abi_encode(),
            100_000_000_000,
        )
        .await;
    let first = f.build(None).into_payload().unwrap();
    assert_eq!(*first.block().body().transactions[1].tx_hash(), hash);
    allowlist.0.store(false, Ordering::Relaxed);

    let rebuilt = f.build(Some(first)).into_payload().unwrap();
    assert_eq!(rebuilt.block().body().transactions.len(), 1);
    assert!(rebuilt.block().body().transactions[0].is_system_tx());
}
