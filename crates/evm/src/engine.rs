use crate::{TempoEvmConfig, TempoTxEnv, transaction::ParallelReplayHandle};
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
use std::sync::{
    Arc, LazyLock, Mutex,
    atomic::{AtomicBool, AtomicU8, AtomicUsize, Ordering},
};
use tempo_payload_types::TempoExecutionData;
use tempo_primitives::{Block, TempoTxEnvelope};

/// Minimum block transaction count before spawning asynchronous speculative replay workers.
const MIN_PARALLEL_VERIFY_TXS: usize = 32;

/// Number of leading transactions skipped by workers so the main executor runs without waiting.
const PARALLEL_VERIFY_HEAD_START: usize = 24;

/// Number of transactions claimed per atomic cursor advance by each worker.
const PARALLEL_VERIFY_BATCH_SIZE: usize = 4;

/// Upper bound on validator speculative replay worker threads to keep cores available for
/// sequential commit, prewarming, sparse-trie hashing, and consensus.
const MAX_PARALLEL_VERIFY_WORKERS: usize = 8;

const SLOT_PENDING: u8 = 0;
const SLOT_READY_SOME: u8 = 1;
const SLOT_READY_NONE: u8 = 2;

/// Dedicated reusable thread pool for non-blocking validator speculative replay.
static VALIDATOR_REPLAY_POOL: LazyLock<Option<rayon::ThreadPool>> = LazyLock::new(|| {
    let cpus = std::thread::available_parallelism().map_or(4, |n| n.get());
    let num_threads = (cpus / 2).clamp(2, MAX_PARALLEL_VERIFY_WORKERS);
    rayon::ThreadPoolBuilder::new()
        .num_threads(num_threads)
        .thread_name(|i| format!("tempo-val-replay-{i}"))
        .build()
        .ok()
});

/// Stops the asynchronous speculative replay workers for a block once all executor/iterator
/// references are dropped or [`Self::stop_now`] is called.
pub(crate) struct ParallelVerifyStopGuard {
    stop: Arc<AtomicBool>,
}

impl ParallelVerifyStopGuard {
    fn new(stop: Arc<AtomicBool>) -> Self {
        Self { stop }
    }

    /// Signals all background workers for this block to exit immediately.
    pub(crate) fn stop_now(&self) {
        self.stop.store(true, Ordering::Release);
    }
}

impl Drop for ParallelVerifyStopGuard {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
    }
}

struct ReplaySlot {
    state: AtomicU8,
    replay: Mutex<Option<crate::StorageActionReplay>>,
}

impl ReplaySlot {
    const fn new() -> Self {
        Self {
            state: AtomicU8::new(SLOT_PENDING),
            replay: Mutex::new(None),
        }
    }

    #[inline]
    fn store_some(&self, replay: crate::StorageActionReplay) {
        let mut guard = self
            .replay
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        *guard = Some(replay);
        drop(guard);
        self.state.store(SLOT_READY_SOME, Ordering::Release);
    }

    #[inline]
    fn store_none(&self) {
        self.state.store(SLOT_READY_NONE, Ordering::Release);
    }

    #[inline]
    fn try_take(&self) -> Option<crate::StorageActionReplay> {
        if self.state.load(Ordering::Acquire) != SLOT_READY_SOME {
            return None;
        }
        self.replay
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take()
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
    cache: Option<Arc<VerifyReadCache>>,
    db: Option<VerifyStateDb>,
}

/// Per-worker database adapter whose parent state provider and block read cache are attached
/// only while a worker runs for a block and cleared immediately on exit so no MDBX read
/// transaction or block cache outlives the block.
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
        static GLOBAL_VERIFY_CONTRACTS: LazyLock<
            std::sync::RwLock<alloy_primitives::map::B256Map<reth_evm::cached::Bytecode>>,
        > = LazyLock::new(|| std::sync::RwLock::new(Default::default()));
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
    db_slot: &'a std::rc::Rc<core::cell::RefCell<BorrowedVerifySlot>>,
}

impl Drop for DetachVerifyDbGuard<'_> {
    fn drop(&mut self) {
        let mut borrowed = self.db_slot.borrow_mut();
        borrowed.cache = None;
        borrowed.db = None;
    }
}

/// Shared state for asynchronous non-blocking validator speculative replay of one block.
pub(crate) struct AsyncParallelVerify {
    block: SealedOrRecoveredBlock<Block>,
    block_hash: alloy_primitives::B256,
    parent_hash: alloy_primitives::B256,
    evm_env: crate::TempoEvmEnv,
    evm_config: TempoEvmConfig,
    provider_fn: crate::ParentStateProviderFn,
    sender_recovery_cache: Option<SenderRecoveryCache>,
    expiring_nonce_offsets: Box<[Option<usize>]>,
    read_cache: Arc<VerifyReadCache>,
    slots: Box<[ReplaySlot]>,
    next_idx: AtomicUsize,
    executor_idx: AtomicUsize,
    stop: Arc<AtomicBool>,
}

impl AsyncParallelVerify {
    #[inline]
    pub(crate) fn mark_executor_at(&self, index: usize) {
        self.executor_idx.store(index, Ordering::Relaxed);
    }

    #[inline]
    pub(crate) fn try_take_replay(&self, index: usize) -> Option<crate::StorageActionReplay> {
        self.slots.get(index)?.try_take()
    }

    fn claim_batch(&self, len: usize) -> Option<(usize, usize)> {
        let min_start = self
            .executor_idx
            .load(Ordering::Relaxed)
            .saturating_add(PARALLEL_VERIFY_HEAD_START);
        loop {
            let cur = self.next_idx.load(Ordering::Relaxed);
            let start = cur.max(min_start);
            if start >= len {
                return None;
            }
            let end = (start + PARALLEL_VERIFY_BATCH_SIZE).min(len);
            if self
                .next_idx
                .compare_exchange_weak(cur, end, Ordering::Relaxed, Ordering::Relaxed)
                .is_ok()
            {
                return Some((start, end));
            }
        }
    }

    fn run_worker(&self) {
        if self.stop.load(Ordering::Acquire) {
            return;
        }
        let Some(provider) = (self.provider_fn)(self.parent_hash) else {
            return;
        };
        let db = reth_evm::database::StateProviderDatabase::new(provider);
        let spec = self.evm_env.spec;
        let txs = &self.block.body().transactions;
        let len = txs.len();

        VERIFY_WORKER_EVM.with(|cell| {
            let mut slot = cell.borrow_mut();
            let needs_rebuild = match slot.as_mut() {
                Some(worker) if worker.block_hash == self.block_hash => false,
                Some(worker) if worker.evm.config_spec_id() == spec => {
                    let reset =
                        crate::reset_worker_evm_within_spec(&mut worker.evm, self.evm_env.clone());
                    debug_assert!(reset);
                    worker.block_hash = self.block_hash;
                    false
                }
                _ => true,
            };
            if needs_rebuild {
                let db_slot =
                    std::rc::Rc::new(core::cell::RefCell::new(BorrowedVerifySlot::default()));
                let mut evm = self.evm_config.evm_with_database(
                    BorrowedVerifyDb {
                        slot: db_slot.clone(),
                    },
                    self.evm_env.clone(),
                );
                self.evm_config.record_storage_actions(&mut evm);
                *slot = Some(WorkerVerifyEvm {
                    block_hash: self.block_hash,
                    evm,
                    db_slot,
                });
            }
            let Some(worker) = slot.as_mut() else {
                return;
            };
            {
                let mut borrowed = worker.db_slot.borrow_mut();
                borrowed.cache = Some(self.read_cache.clone());
                borrowed.db = Some(db);
            }
            let _detach = DetachVerifyDbGuard {
                db_slot: &worker.db_slot,
            };

            while !self.stop.load(Ordering::Acquire) {
                let Some((start, end)) = self.claim_batch(len) else {
                    break;
                };
                for idx in start..end {
                    if self.stop.load(Ordering::Acquire) {
                        return;
                    }
                    let tx = &txs[idx];
                    if !is_parallel_verify_candidate(tx, spec) {
                        self.slots[idx].store_none();
                        continue;
                    }
                    let Ok(sender) = recover_sender_for_tx(
                        &self.block,
                        idx,
                        self.sender_recovery_cache.as_ref(),
                    ) else {
                        self.slots[idx].store_none();
                        continue;
                    };
                    let recovered = Recovered::new_unchecked(tx.clone(), sender);
                    let mut tx_env = TempoTxEnv::from(recovered);
                    tx_env.set_expiring_nonce_idx(self.expiring_nonce_offsets[idx]);
                    let recovered_env = Recovered::new_unchecked(tx_env, sender);
                    let executed = match worker.evm.transact(&recovered_env).map(|e| e.detach()) {
                        Ok(executed) => executed,
                        Err(_) => {
                            worker.evm.ext().actions.clear();
                            self.slots[idx].store_none();
                            continue;
                        }
                    };
                    let Some(actions) = worker.evm.ext().actions.take_replay() else {
                        self.slots[idx].store_none();
                        continue;
                    };
                    let expiring_nonce = tx
                        .is_expiring_nonce()
                        .then(|| {
                            let aa = tx.as_aa()?;
                            let valid_before = aa.tx().valid_before?.get();
                            let hash = recovered_env.unique_tx_identifier();
                            Some(crate::ExpiringNonceReplay { hash, valid_before })
                        })
                        .flatten();
                    match crate::StorageActionReplay::new(executed, actions, expiring_nonce, spec) {
                        Ok(replay) => self.slots[idx].store_some(replay),
                        Err(_) => self.slots[idx].store_none(),
                    }
                }
            }
        });
    }
}

fn is_parallel_verify_candidate(
    tx: &TempoTxEnvelope,
    spec: tempo_chainspec::hardfork::TempoHardfork,
) -> bool {
    // Expiring-nonce replay hashes and 2D-nonce semantics changed at T1/T1B; keep historical
    // pre-T1B blocks on serial execution.
    if !spec.is_t1b() {
        return false;
    }
    let is_payment = if spec.is_t15() {
        tx.is_payment_v3()
    } else if spec.is_t5() {
        tx.is_payment_v2()
    } else {
        tx.is_payment_v1()
    };
    let has_auth_list = tx.authorization_list().is_some_and(|list| !list.is_empty())
        || tx
            .tempo_authorization_list()
            .is_some_and(|list| !list.is_empty());
    is_payment && !has_auth_list && tx.nonce_key().is_some_and(|key| !key.is_zero())
}

fn recover_sender_for_tx(
    block: &SealedOrRecoveredBlock<Block>,
    index: usize,
    sender_recovery_cache: Option<&SenderRecoveryCache>,
) -> Result<Address, RecoveryError> {
    let recovered_sender = block
        .recovered_block()
        .and_then(|block| block.senders().get(index).copied());
    let tx = &block.body().transactions[index];
    if let Some(sender) = recovered_sender {
        Ok(sender)
    } else if tx.is_system_tx() {
        tx.try_recover()
    } else if let Some(cache) = sender_recovery_cache
        && !tx
            .as_aa()
            .is_some_and(|aa| aa.signature().is_keychain() || aa.has_configurable_approvals())
    {
        cache.recover(tx)
    } else {
        tx.try_recover()
    }
}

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
        let tx_count = block.body().transactions.len();
        let mut transactions = Vec::with_capacity(tx_count);
        let mut expiring_nonce_offsets = Vec::with_capacity(tx_count);
        let mut expiring_nonce_idx = 0usize;

        for (idx, tx) in block.body().transactions.iter().enumerate() {
            if tx.is_expiring_nonce() {
                transactions.push((idx, Some(expiring_nonce_idx)));
                expiring_nonce_offsets.push(Some(expiring_nonce_idx));
                expiring_nonce_idx += 1;
            } else {
                transactions.push((idx, None));
                expiring_nonce_offsets.push(None);
            }
        }

        let async_verify = if tx_count >= MIN_PARALLEL_VERIFY_TXS
            && let Some(provider_fn) = self.parallel_state_provider.clone()
            && let Some(pool) = VALIDATOR_REPLAY_POOL.as_ref()
            && let Ok(evm_env) = self.evm_env(block.header())
        {
            let mut evm_config = self.clone().with_jit_support();
            evm_config.parallel_state_provider = None;
            let stop = Arc::new(AtomicBool::new(false));
            let guard = Arc::new(ParallelVerifyStopGuard::new(stop.clone()));
            let slots = (0..tx_count)
                .map(|_| ReplaySlot::new())
                .collect::<Vec<_>>()
                .into_boxed_slice();
            let ctx = Arc::new(AsyncParallelVerify {
                block: block.clone(),
                block_hash: block.hash(),
                parent_hash: alloy_consensus::BlockHeader::parent_hash(block.header()),
                evm_env,
                evm_config,
                provider_fn,
                sender_recovery_cache: sender_recovery_cache.clone(),
                expiring_nonce_offsets: expiring_nonce_offsets.into_boxed_slice(),
                read_cache: Arc::new(VerifyReadCache::new()),
                slots,
                next_idx: AtomicUsize::new(PARALLEL_VERIFY_HEAD_START),
                executor_idx: AtomicUsize::new(0),
                stop,
            });
            let num_workers = pool.current_num_threads().min(
                tx_count
                    .saturating_sub(PARALLEL_VERIFY_HEAD_START)
                    .div_ceil(PARALLEL_VERIFY_BATCH_SIZE)
                    .max(1),
            );
            for _ in 0..num_workers {
                let worker_ctx = ctx.clone();
                pool.spawn(move || worker_ctx.run_worker());
            }
            Some((ctx, guard))
        } else {
            None
        };

        Ok((transactions, move |(index, expiring_nonce_idx)| {
            RecoveredInBlock::new(
                block.clone(),
                index,
                expiring_nonce_idx,
                sender_recovery_cache.as_ref(),
                async_verify.clone(),
            )
        }))
    }
}

#[derive(Clone)]
struct RecoveredInBlock {
    block: SealedOrRecoveredBlock<Block>,
    index: usize,
    sender: Address,
    expiring_nonce_idx: Option<usize>,
    async_verify: Option<(Arc<AsyncParallelVerify>, Arc<ParallelVerifyStopGuard>)>,
}

impl RecoveredInBlock {
    fn new(
        block: SealedOrRecoveredBlock<Block>,
        index: usize,
        expiring_nonce_idx: Option<usize>,
        sender_recovery_cache: Option<&SenderRecoveryCache>,
        async_verify: Option<(Arc<AsyncParallelVerify>, Arc<ParallelVerifyStopGuard>)>,
    ) -> Result<Self, RecoveryError> {
        let sender = recover_sender_for_tx(&block, index, sender_recovery_cache)?;
        Ok(Self {
            block,
            index,
            sender,
            expiring_nonce_idx,
            async_verify,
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
        if self.index >= PARALLEL_VERIFY_HEAD_START
            && let Some((ctx, guard)) = self.async_verify.take()
        {
            tx_env.set_parallel_replay_handle(ParallelReplayHandle {
                ctx,
                guard,
                index: self.index,
            });
        }
        let recovered_env = Recovered::new_unchecked(tx_env, signer);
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

    #[test_case::test_case(tempo_chainspec::TempoHardfork::T1B, true, false ; "t1b_with_auth_list_rejected")]
    #[test_case::test_case(tempo_chainspec::TempoHardfork::T1B, false, true ; "t1b_without_auth_list_accepted")]
    #[test_case::test_case(tempo_chainspec::TempoHardfork::T5, true, false ; "t5_with_auth_list_rejected")]
    fn test_is_parallel_verify_candidate_rejects_authorization_list(
        spec: tempo_chainspec::TempoHardfork,
        with_auth: bool,
        expected: bool,
    ) {
        use alloy_primitives::{Bytes, TxKind};
        use tempo_primitives::transaction::{
            TempoSignedAuthorization,
            tempo_transaction::Call,
            tt_signature::{PrimitiveSignature, TempoSignature},
        };
        let tip20 = Address::from([
            0x20, 0xc0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1,
        ]);
        let calls = vec![Call {
            to: TxKind::Call(tip20),
            value: U256::ZERO,
            input: Bytes::new(),
        }];
        let auth_list = if with_auth {
            vec![TempoSignedAuthorization::new_unchecked(
                alloy_eips::eip7702::Authorization {
                    chain_id: U256::from(1),
                    address: Address::repeat_byte(0x42),
                    nonce: 0,
                },
                TempoSignature::Primitive(PrimitiveSignature::Secp256k1(
                    alloy_primitives::Signature::test_signature(),
                )),
            )]
        } else {
            Vec::new()
        };
        let tx = TempoTxEnvelope::AA(AASigned::new_unhashed(
            TempoTransaction {
                chain_id: 1,
                nonce_key: U256::from(1),
                gas_limit: 1_000_000,
                calls,
                tempo_authorization_list: auth_list,
                ..Default::default()
            },
            TempoSignature::Primitive(PrimitiveSignature::Secp256k1(
                alloy_primitives::Signature::test_signature(),
            )),
        ));
        assert_eq!(is_parallel_verify_candidate(&tx, spec), expected);
    }
}
