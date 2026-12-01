use crate::{TempoEvmConfig, TempoTxEnv};
use alloy_consensus::{
    crypto::RecoveryError,
    transaction::{Recovered, TxHashRef},
};
use alloy_primitives::Address;
use reth_evm::{
    BlockExecutorFactory, ConfigureEngineEvm, ConfigureEvm, EvmEnvFor, ExecutableTxIterator,
    ExecutableTxParts, ExecutionCtxFor, RecoveredTx, SenderRecoveryCache,
};
use reth_primitives_traits::{SealedOrRecoveredBlock, SignedTransaction};
use tempo_payload_types::TempoExecutionData;
use tempo_primitives::{Block, TempoTxEnvelope};

impl ConfigureEngineEvm<TempoExecutionData> for TempoEvmConfig {
    fn evm_env_for_payload(
        &self,
        payload: &TempoExecutionData,
    ) -> Result<EvmEnvFor<Self>, Self::Error> {
        self.evm_env(payload.block.header())
    }

    fn context_for_payload<'a>(
        &self,
        payload: &'a TempoExecutionData,
    ) -> Result<ExecutionCtxFor<'a, Self>, Self::Error> {
        let TempoExecutionData { block } = payload;
        self.context_for_block(block)
    }

    fn tx_iterator_for_payload(
        &self,
        payload: &TempoExecutionData,
    ) -> Result<impl ExecutableTxIterator<Self>, Self::Error> {
        let block = payload.block.clone();
        let sender_recovery_cache = self.sender_recovery_cache.clone();
        let parallel_ctx = if block.body().transactions.len() >= 32
            && let Some(provider_fn) = self.parallel_state_provider.clone()
            && let Ok(evm_env) = self.evm_env(block.header())
        {
            let mut evm_config = self.clone();
            evm_config.parallel_state_provider = None;
            let max_workers = std::thread::available_parallelism()
                .map_or(8, |n| n.get().clamp(1, MAX_PARALLEL_VERIFY_WORKERS));
            Some(std::sync::Arc::new(ParallelVerifyCtx {
                block_hash: block.hash(),
                parent_hash: alloy_consensus::BlockHeader::parent_hash(block.header()),
                evm_env,
                evm_config,
                provider_fn,
                read_cache: std::sync::Arc::new(VerifyReadCache::new()),
                providers: std::sync::Mutex::new(VerifyProviderPool {
                    available: Vec::with_capacity(max_workers),
                    created: 0,
                    max_workers,
                }),
                provider_ready: std::sync::Condvar::new(),
            }))
        } else {
            None
        };
        let mut transactions = Vec::with_capacity(block.body().transactions.len());
        let mut expiring_nonce_idx = 0;

        for (idx, tx) in block.body().transactions.iter().enumerate() {
            if tx.is_expiring_nonce() {
                transactions.push((idx, Some(expiring_nonce_idx)));
                expiring_nonce_idx += 1;
            } else {
                transactions.push((idx, None));
            }
        }

        Ok((transactions, move |(index, expiring_nonce_idx)| {
            RecoveredInBlock::new(
                block.clone(),
                index,
                expiring_nonce_idx,
                sender_recovery_cache.as_ref(),
                parallel_ctx.clone(),
            )
        }))
    }
}

const VERIFY_CACHE_SHARDS: usize = 64;

type VerifyAccountShard =
    std::sync::RwLock<alloy_primitives::map::AddressMap<Option<reth_evm::cached::AccountInfo>>>;
type VerifyStorageShard = std::sync::RwLock<
    alloy_primitives::map::HashMap<(Address, alloy_primitives::U256), alloy_primitives::U256>,
>;

struct VerifyReadCache {
    accounts: Box<[VerifyAccountShard]>,
    storage: Box<[VerifyStorageShard]>,
}

impl VerifyReadCache {
    fn new() -> Self {
        Self {
            accounts: (0..VERIFY_CACHE_SHARDS)
                .map(|_| std::sync::RwLock::new(Default::default()))
                .collect::<Vec<_>>()
                .into_boxed_slice(),
            storage: (0..VERIFY_CACHE_SHARDS)
                .map(|_| std::sync::RwLock::new(Default::default()))
                .collect::<Vec<_>>()
                .into_boxed_slice(),
        }
    }

    #[inline]
    fn addr_shard(addr: &Address) -> usize {
        (addr.as_slice()[19] as usize ^ ((addr.as_slice()[18] as usize) << 2))
            & (VERIFY_CACHE_SHARDS - 1)
    }

    #[inline]
    fn slot_shard(addr: &Address, slot: &alloy_primitives::U256) -> usize {
        let limbs = slot.as_limbs();
        ((limbs[0] as usize) ^ (addr.as_slice()[19] as usize)) & (VERIFY_CACHE_SHARDS - 1)
    }
}

type VerifyStateDb =
    reth_evm::database::StateProviderDatabase<reth_storage_api::EvmStateProviderBox>;

#[derive(Default)]
struct BorrowedVerifySlot {
    cache: Option<std::sync::Arc<VerifyReadCache>>,
    db: Option<VerifyStateDb>,
}

/// Per-worker database adapter whose parent state provider and block read cache are attached
/// only while a single transaction executes and returned to [`ParallelVerifyCtx`] immediately
/// afterward so no MDBX read transaction or block cache outlives the block.
struct BorrowedVerifyDb {
    slot: std::rc::Rc<core::cell::RefCell<BorrowedVerifySlot>>,
}

impl reth_evm::Database for BorrowedVerifyDb {
    type Error = reth_storage_api::errors::ProviderError;

    fn get_account(
        &mut self,
        address: &Address,
    ) -> Result<Option<reth_evm::cached::AccountInfo>, Self::Error> {
        let mut borrowed = self.slot.borrow_mut();
        let BorrowedVerifySlot { cache, db } = &mut *borrowed;
        let cache = cache.as_ref().ok_or_else(|| {
            reth_storage_api::errors::ProviderError::other(std::io::Error::other(
                "verify cache detached",
            ))
        })?;
        let shard = VerifyReadCache::addr_shard(address);
        if let Some(acc) = cache.accounts[shard]
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(address)
        {
            return Ok(acc.clone());
        }
        let db = db.as_mut().ok_or_else(|| {
            reth_storage_api::errors::ProviderError::other(std::io::Error::other(
                "verify db detached",
            ))
        })?;
        let acc = db.get_account(address)?;
        cache.accounts[shard]
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .entry(*address)
            .or_insert_with(|| acc.clone());
        Ok(acc)
    }

    fn get_code_by_hash(
        &mut self,
        code_hash: &alloy_primitives::B256,
    ) -> Result<reth_evm::cached::Bytecode, Self::Error> {
        static GLOBAL_VERIFY_CONTRACTS: std::sync::LazyLock<
            std::sync::RwLock<alloy_primitives::map::B256Map<reth_evm::cached::Bytecode>>,
        > = std::sync::LazyLock::new(|| std::sync::RwLock::new(Default::default()));
        if let Some(code) = GLOBAL_VERIFY_CONTRACTS
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(code_hash)
        {
            return Ok(code.clone());
        }
        let mut borrowed = self.slot.borrow_mut();
        let db = borrowed.db.as_mut().ok_or_else(|| {
            reth_storage_api::errors::ProviderError::other(std::io::Error::other(
                "verify db detached",
            ))
        })?;
        let code = db.get_code_by_hash(code_hash)?;
        let mut guard = GLOBAL_VERIFY_CONTRACTS
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if guard.len() < 16_384 {
            guard.entry(*code_hash).or_insert_with(|| code.clone());
        }
        Ok(code)
    }

    fn get_storage(
        &mut self,
        address: &Address,
        index: &alloy_primitives::U256,
    ) -> Result<alloy_primitives::U256, Self::Error> {
        let mut borrowed = self.slot.borrow_mut();
        let BorrowedVerifySlot { cache, db } = &mut *borrowed;
        let cache = cache.as_ref().ok_or_else(|| {
            reth_storage_api::errors::ProviderError::other(std::io::Error::other(
                "verify cache detached",
            ))
        })?;
        let shard = VerifyReadCache::slot_shard(address, index);
        if let Some(&val) = cache.storage[shard]
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(&(*address, *index))
        {
            return Ok(val);
        }
        let db = db.as_mut().ok_or_else(|| {
            reth_storage_api::errors::ProviderError::other(std::io::Error::other(
                "verify db detached",
            ))
        })?;
        let val = db.get_storage(address, index)?;
        cache.storage[shard]
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .entry((*address, *index))
            .or_insert(val);
        Ok(val)
    }

    fn get_block_hash(
        &mut self,
        number: &alloy_primitives::U256,
    ) -> Result<alloy_primitives::B256, Self::Error> {
        let mut borrowed = self.slot.borrow_mut();
        let db = borrowed.db.as_mut().ok_or_else(|| {
            reth_storage_api::errors::ProviderError::other(std::io::Error::other(
                "verify db detached",
            ))
        })?;
        db.get_block_hash(number)
    }
}

const MAX_PARALLEL_VERIFY_WORKERS: usize = 12;

struct VerifyProviderPool {
    available: Vec<VerifyStateDb>,
    created: usize,
    max_workers: usize,
}

struct ParallelVerifyCtx {
    block_hash: alloy_primitives::B256,
    parent_hash: alloy_primitives::B256,
    evm_env: crate::TempoEvmEnv,
    evm_config: TempoEvmConfig,
    provider_fn: crate::ParentStateProviderFn,
    read_cache: std::sync::Arc<VerifyReadCache>,
    /// Block-scoped bounded pool of parent state providers; drops automatically with `ParallelVerifyCtx`.
    providers: std::sync::Mutex<VerifyProviderPool>,
    provider_ready: std::sync::Condvar,
}

impl ParallelVerifyCtx {
    fn acquire_provider(&self) -> Option<VerifyStateDb> {
        let mut guard = self
            .providers
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        loop {
            if let Some(db) = guard.available.pop() {
                return Some(db);
            }
            if guard.created < guard.max_workers {
                guard.created += 1;
                drop(guard);
                match (self.provider_fn)(self.parent_hash) {
                    Some(provider) => {
                        return Some(reth_evm::database::StateProviderDatabase::new(provider));
                    }
                    None => {
                        let mut guard = self
                            .providers
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner);
                        guard.created = guard.created.saturating_sub(1);
                        self.provider_ready.notify_one();
                        return None;
                    }
                }
            }
            guard = self
                .provider_ready
                .wait(guard)
                .unwrap_or_else(std::sync::PoisonError::into_inner);
        }
    }
}

struct WorkerVerifyEvm {
    block_hash: alloy_primitives::B256,
    evm: crate::evm::TempoEvm<'static>,
    db_slot: std::rc::Rc<core::cell::RefCell<BorrowedVerifySlot>>,
}

thread_local! {
    static VERIFY_WORKER_EVM: core::cell::RefCell<Option<WorkerVerifyEvm>> =
        const { core::cell::RefCell::new(None) };
}

struct DetachVerifyDbGuard<'a> {
    ctx: &'a ParallelVerifyCtx,
    db_slot: &'a std::rc::Rc<core::cell::RefCell<BorrowedVerifySlot>>,
}

impl Drop for DetachVerifyDbGuard<'_> {
    fn drop(&mut self) {
        let mut borrowed = self.db_slot.borrow_mut();
        borrowed.cache = None;
        if let Some(db) = borrowed.db.take() {
            let mut guard = self
                .ctx
                .providers
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard.available.push(db);
            self.ctx.provider_ready.notify_one();
        }
    }
}

fn is_parallel_verify_candidate(
    tx: &TempoTxEnvelope,
    spec: tempo_chainspec::hardfork::TempoHardfork,
) -> bool {
    // Expiring-nonce replay hashes and 2D-nonce semantics changed at T1/T1B; keep historical
    // pre-T1B blocks on serial execution.
    if !spec.is_t1b() || tx.is_system_tx() {
        return false;
    }
    let is_payment = if spec.is_t15() {
        tx.is_payment_v3()
    } else if spec.is_t5() {
        tx.is_payment_v2()
    } else {
        tx.is_payment_v1()
    };
    is_payment && tx.nonce_key().is_some_and(|key| !key.is_zero())
}

fn speculative_replay_for_tx(
    ctx: &ParallelVerifyCtx,
    tx: &TempoTxEnvelope,
    tx_env: &Recovered<TempoTxEnv>,
) -> Option<crate::StorageActionReplay> {
    let spec = ctx.evm_env.spec;
    if !is_parallel_verify_candidate(tx, spec) {
        return None;
    }
    let db = ctx.acquire_provider()?;
    VERIFY_WORKER_EVM.with(|cell| {
        let mut slot = cell.borrow_mut();
        let needs_rebuild = match slot.as_mut() {
            Some(worker) if worker.block_hash == ctx.block_hash => false,
            Some(worker) if worker.evm.config_spec_id() == ctx.evm_env.spec => {
                let reset =
                    crate::reset_worker_evm_within_spec(&mut worker.evm, ctx.evm_env.clone());
                debug_assert!(reset);
                worker.block_hash = ctx.block_hash;
                false
            }
            _ => true,
        };
        if needs_rebuild {
            let db_slot = std::rc::Rc::new(core::cell::RefCell::new(BorrowedVerifySlot::default()));
            let mut evm = ctx.evm_config.evm_with_database(
                BorrowedVerifyDb {
                    slot: db_slot.clone(),
                },
                ctx.evm_env.clone(),
            );
            ctx.evm_config.record_storage_actions(&mut evm);
            *slot = Some(WorkerVerifyEvm {
                block_hash: ctx.block_hash,
                evm,
                db_slot,
            });
        }
        let worker = slot.as_mut()?;
        {
            let mut borrowed = worker.db_slot.borrow_mut();
            borrowed.cache = Some(ctx.read_cache.clone());
            borrowed.db = Some(db);
        }
        let _detach = DetachVerifyDbGuard {
            ctx,
            db_slot: &worker.db_slot,
        };
        let executed = match worker.evm.transact(tx_env).map(|e| e.detach()) {
            Ok(executed) => executed,
            Err(_) => {
                worker.evm.ext().actions.clear();
                return None;
            }
        };
        let actions = worker.evm.ext().actions.take_replay()?;
        let expiring_nonce = tx
            .is_expiring_nonce()
            .then(|| {
                let aa = tx.as_aa()?;
                let valid_before = aa.tx().valid_before?.get();
                let hash = tx_env.unique_tx_identifier();
                Some(crate::ExpiringNonceReplay { hash, valid_before })
            })
            .flatten();
        crate::StorageActionReplay::new(executed, actions, expiring_nonce, spec).ok()
    })
}

#[derive(Clone)]
struct RecoveredInBlock {
    block: SealedOrRecoveredBlock<Block>,
    index: usize,
    sender: Address,
    expiring_nonce_idx: Option<usize>,
    parallel_ctx: Option<std::sync::Arc<ParallelVerifyCtx>>,
}

impl RecoveredInBlock {
    fn new(
        block: SealedOrRecoveredBlock<Block>,
        index: usize,
        expiring_nonce_idx: Option<usize>,
        sender_recovery_cache: Option<&SenderRecoveryCache>,
        parallel_ctx: Option<std::sync::Arc<ParallelVerifyCtx>>,
    ) -> Result<Self, RecoveryError> {
        let recovered_sender = block
            .recovered_block()
            .and_then(|block| block.senders().get(index).copied());
        let tx = &block.body().transactions[index];
        let sender = if let Some(sender) = recovered_sender {
            sender
        } else if tx.is_system_tx() {
            tx.try_recover()?
        } else if let Some(cache) = sender_recovery_cache
            && !tx
                .as_aa()
                .is_some_and(|aa| aa.signature().is_keychain() || aa.has_configurable_approvals())
        {
            cache.recover(tx)?
        } else {
            tx.try_recover()?
        };
        Ok(Self {
            block,
            index,
            sender,
            expiring_nonce_idx,
            parallel_ctx,
        })
    }
}

impl RecoveredTx<TempoTxEnvelope> for RecoveredInBlock {
    fn tx(&self) -> &TempoTxEnvelope {
        &self.block.body().transactions[self.index]
    }

    fn signer(&self) -> &alloy_primitives::Address {
        &self.sender
    }
}

impl ExecutableTxParts<Recovered<TempoTxEnv>, TempoTxEnvelope> for RecoveredInBlock {
    type Recovered = Self;

    fn into_parts(mut self) -> (Recovered<TempoTxEnv>, Self::Recovered) {
        let signer = *self.signer();
        let _ = self.tx().tx_hash();
        let recovered = Recovered::new_unchecked(self.tx().clone(), signer);
        let mut tx_env = TempoTxEnv::from(recovered);
        tx_env.set_expiring_nonce_idx(self.expiring_nonce_idx);
        let parallel_ctx = self.parallel_ctx.take();
        let mut recovered_env = Recovered::new_unchecked(tx_env, signer);
        if self.index >= 16
            && let Some(ctx) = parallel_ctx.as_deref()
            && let Some(replay) = speculative_replay_for_tx(ctx, self.tx(), &recovered_env)
        {
            recovered_env.inner_mut().set_parallel_replay(replay);
        }
        (recovered_env, self)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy_consensus::{BlockHeader, SignableTransaction, TxLegacy, transaction::TxHashRef};
    use alloy_primitives::{B256, Bytes, Signature, TxKind, U256};
    use alloy_rlp::{Encodable, bytes::BytesMut};
    use alloy_signer::SignerSync;
    use alloy_signer_local::PrivateKeySigner;
    use rayon::iter::{IntoParallelIterator, ParallelIterator};
    use reth_chainspec::EthChainSpec;
    use reth_evm::{ConfigureEngineEvm, ConvertTx, ExecutableTxTuple};
    use reth_primitives_traits::SealedBlock;
    use std::sync::Arc;
    use tempo_chainspec::{TempoChainSpec, spec::MODERATO};
    use tempo_primitives::{
        AASigned, BlockBody, SubBlockMetadata, TempoHeader, TempoTransaction,
        transaction::{
            ConfigurableAccountConfig, ConfigurableAccountOwner, ConfigurableAccountSignature,
            KeychainSignature, PrimitiveSignature, TempoSignature, configurable_account_digest,
            envelope::TEMPO_SYSTEM_TX_SIGNATURE,
        },
    };

    fn create_legacy_tx() -> TempoTxEnvelope {
        let tx = TxLegacy {
            chain_id: Some(1),
            nonce: 0,
            gas_price: 1,
            gas_limit: 21000,
            to: TxKind::Call(Address::repeat_byte(0x01)),
            value: U256::ZERO,
            input: Bytes::new(),
        };
        TempoTxEnvelope::Legacy(tx.into_signed(Signature::test_signature()))
    }

    fn create_subblock_metadata_tx(chain_id: u64, block_number: u64) -> TempoTxEnvelope {
        let metadata: Vec<SubBlockMetadata> = vec![];
        let mut input = BytesMut::new();
        metadata.encode(&mut input);
        input.extend_from_slice(&U256::from(block_number).to_be_bytes::<32>());

        TempoTxEnvelope::Legacy(
            TxLegacy {
                chain_id: Some(chain_id),
                nonce: 0,
                gas_price: 0,
                gas_limit: 0,
                to: TxKind::Call(Address::ZERO),
                value: U256::ZERO,
                input: input.freeze().into(),
            }
            .into_signed(TEMPO_SYSTEM_TX_SIGNATURE),
        )
    }

    fn create_test_block(transactions: Vec<TempoTxEnvelope>) -> Arc<SealedBlock<Block>> {
        let header = TempoHeader {
            inner: alloy_consensus::Header {
                number: 1,
                timestamp: 1000,
                gas_limit: 30_000_000,
                parent_beacon_block_root: Some(B256::ZERO),
                ..Default::default()
            },
            general_gas_limit: 10_000_000,
            timestamp_millis_part: 500,
            shared_gas_limit: 3_000_000,
            ..Default::default()
        };

        let body = BlockBody {
            transactions,
            ommers: vec![],
            withdrawals: None,
        };

        let block = Block { header, body };
        Arc::new(SealedBlock::seal_slow(block))
    }

    #[test]
    fn test_tx_iterator_for_payload() {
        let chainspec = Arc::new(TempoChainSpec::from_genesis(MODERATO.genesis().clone()));
        let sender_recovery_cache = SenderRecoveryCache::new(4);
        let evm_config = TempoEvmConfig::new(chainspec.clone())
            .with_sender_recovery_cache(sender_recovery_cache.clone());

        let tx1 = create_legacy_tx();
        let tx2 = create_legacy_tx();
        let system_tx = create_subblock_metadata_tx(chainspec.chain_id(), 1);
        let tx_hash = *tx1.tx_hash();
        let system_tx_hash = *system_tx.tx_hash();

        let block = create_test_block(vec![tx1, tx2, system_tx]);

        let payload = TempoExecutionData {
            block: block.into(),
        };

        let result = evm_config.tx_iterator_for_payload(&payload);
        assert!(result.is_ok());

        let tuple = result.unwrap();
        let (iter, recover_fn) = tuple.into_parts();
        let items: Vec<_> = iter.into_par_iter().collect();

        // Should have 3 transactions
        assert_eq!(items.len(), 3);

        // Test the recovery function works on all items
        for item in items {
            let recovered = recover_fn.convert(item);
            let recovered = recovered.unwrap();
            let (env, _) = recovered.into_parts();
            assert!(matches!(
                env.execution_context(),
                crate::ExecutionContext::Transaction { .. }
            ));
        }

        assert!(sender_recovery_cache.get(&tx_hash).is_some());
        assert_eq!(sender_recovery_cache.get(&system_tx_hash), None);
    }

    #[test]
    fn test_context_for_payload() {
        let chainspec = Arc::new(TempoChainSpec::from_genesis(MODERATO.genesis().clone()));
        let evm_config = TempoEvmConfig::new(chainspec.clone());

        let system_tx = create_subblock_metadata_tx(chainspec.chain_id(), 1);
        let block = create_test_block(vec![system_tx]);
        let payload = TempoExecutionData {
            block: block.into(),
        };

        let result = evm_config.context_for_payload(&payload);
        assert!(result.is_ok());

        let context = result.unwrap();

        // Verify context fields
        assert_eq!(context.general_gas_limit, 10_000_000);
        assert_eq!(context.shared_gas_limit, 3_000_000);
    }

    #[test]
    fn test_evm_env_for_payload() {
        let chainspec = Arc::new(TempoChainSpec::from_genesis(MODERATO.genesis().clone()));
        let evm_config = TempoEvmConfig::new(chainspec.clone());

        let system_tx = create_subblock_metadata_tx(chainspec.chain_id(), 1);
        let block = create_test_block(vec![system_tx]);

        let payload = TempoExecutionData {
            block: block.clone().into(),
        };

        let result = evm_config.evm_env_for_payload(&payload);
        assert!(result.is_ok());

        let evm_env = result.unwrap();

        // Verify EVM environment fields
        assert_eq!(evm_env.block.number, U256::from(block.number()));
        assert_eq!(evm_env.block.timestamp, U256::from(block.timestamp()));
        assert_eq!(
            evm_env.block.gas_limit,
            U256::from(block.header().gas_limit())
        );
        assert_eq!(evm_env.block.ext.timestamp_millis_part, 500);
    }

    #[test]
    fn test_sender_cache_skipped_for_keychain_and_configurable_account() {
        let transaction = TempoTransaction {
            chain_id: 1,
            gas_limit: 1_000_000,
            ..Default::default()
        };
        let sig_hash = transaction.signature_hash();
        let signer = PrivateKeySigner::random();

        let holder = Address::repeat_byte(0x11);
        let keychain_tx = TempoTxEnvelope::AA(AASigned::new_unhashed(
            transaction.clone(),
            TempoSignature::Keychain(KeychainSignature::new(
                holder,
                PrimitiveSignature::Secp256k1(
                    signer
                        .sign_hash_sync(&KeychainSignature::signing_hash(sig_hash, holder))
                        .unwrap(),
                ),
            )),
        ));

        let config = ConfigurableAccountConfig {
            salt: B256::ZERO,
            version: 0,
            threshold: 1,
            owners: vec![ConfigurableAccountOwner {
                owner: signer.address(),
                weight: 1,
            }],
        };
        let account = config.derive_account().unwrap();
        let approval = signer
            .sign_hash_sync(&configurable_account_digest(sig_hash, account, 0))
            .unwrap();
        let configurable_tx = TempoTxEnvelope::AA(AASigned::new_unhashed(
            transaction,
            TempoSignature::ConfigurableAccount(
                ConfigurableAccountSignature::try_new(
                    account,
                    config,
                    vec![PrimitiveSignature::Secp256k1(approval)],
                )
                .unwrap(),
            ),
        ));
        let legacy_tx = create_legacy_tx();

        // Seed the cache with a sender none of the transactions recovers to.
        let cache = SenderRecoveryCache::new(4);
        let cached = Address::repeat_byte(0x22);
        for tx in [&keychain_tx, &configurable_tx, &legacy_tx] {
            assert_eq!(cache.recover_with(tx, |_| Ok(cached)).unwrap(), cached);
        }

        let block: SealedOrRecoveredBlock<Block> =
            create_test_block(vec![keychain_tx, configurable_tx, legacy_tx]).into();
        let sender = |index| {
            RecoveredInBlock::new(block.clone(), index, None, Some(&cache), None)
                .unwrap()
                .sender
        };

        assert_eq!(sender(0), holder);
        assert_eq!(sender(1), account);
        assert_eq!(sender(2), cached);
    }
}
