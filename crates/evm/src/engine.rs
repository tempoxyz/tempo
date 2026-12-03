use crate::{StorageActionReplay, TempoEvmConfig, TempoTxEnv, transaction::ParallelReplayHandle};
use alloy_consensus::{
    crypto::RecoveryError,
    transaction::{Recovered, TxHashRef},
};
use alloy_primitives::Address;
use reth_evm::{
    ConfigureEngineEvm, ConfigureEvm, EvmEnvFor, ExecutableTxIterator, ExecutableTxParts,
    ExecutionCtxFor, RecoveredTx, SenderRecoveryCache,
};
use reth_primitives_traits::{SealedOrRecoveredBlock, SignedTransaction};
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicU8, Ordering},
};
use tempo_chainspec::hardfork::TempoHardfork;
use tempo_payload_types::TempoExecutionData;
use tempo_primitives::{Block, TempoTxEnvelope};

/// Minimum block transaction count before allocating a shared prewarm replay table.
const MIN_PARALLEL_VERIFY_TXS: usize = 16;

const SLOT_PENDING: u8 = 0;
const SLOT_READY_SOME: u8 = 1;
const SLOT_READY_NONE: u8 = 2;

struct ReplaySlot {
    state: AtomicU8,
    replay: Mutex<Option<StorageActionReplay>>,
}

impl ReplaySlot {
    const fn new() -> Self {
        Self {
            state: AtomicU8::new(SLOT_PENDING),
            replay: Mutex::new(None),
        }
    }

    #[inline]
    fn store_some(&self, replay: StorageActionReplay) {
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
    fn try_take(&self) -> Option<StorageActionReplay> {
        if self.state.load(Ordering::Acquire) != SLOT_READY_SOME {
            return None;
        }
        self.replay
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take()
    }
}

/// Lock-free per-block replay table populated directly by Reth's parallel `PrewarmCacheTask`
/// workers and consumed opportunistically (zero blocking) by [`crate::TempoBlockExecutor`].
pub(crate) struct PrewarmReplayTable {
    slots: Box<[ReplaySlot]>,
    spec: TempoHardfork,
}

impl PrewarmReplayTable {
    pub(crate) fn new(tx_count: usize, spec: TempoHardfork) -> Self {
        let slots = (0..tx_count)
            .map(|_| ReplaySlot::new())
            .collect::<Vec<_>>()
            .into_boxed_slice();
        Self { slots, spec }
    }

    #[inline]
    pub(crate) const fn spec(&self) -> TempoHardfork {
        self.spec
    }

    #[inline]
    pub(crate) fn store(&self, index: usize, replay: StorageActionReplay) {
        if let Some(slot) = self.slots.get(index) {
            slot.store_some(replay);
        }
    }

    #[inline]
    pub(crate) fn store_none(&self, index: usize) {
        if let Some(slot) = self.slots.get(index) {
            slot.store_none();
        }
    }

    #[inline]
    pub(crate) fn try_take(&self, index: usize) -> Option<StorageActionReplay> {
        self.slots.get(index)?.try_take()
    }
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
        let mut expiring_nonce_idx = 0usize;

        for (idx, tx) in block.body().transactions.iter().enumerate() {
            if tx.is_expiring_nonce() {
                transactions.push((idx, Some(expiring_nonce_idx)));
                expiring_nonce_idx += 1;
            } else {
                transactions.push((idx, None));
            }
        }

        let replay_table = if self.parallel_validator
            && tx_count >= MIN_PARALLEL_VERIFY_TXS
            && let Ok(evm_env) = self.evm_env(block.header())
            && evm_env.spec.is_t1b()
        {
            Some(Arc::new(PrewarmReplayTable::new(tx_count, evm_env.spec)))
        } else {
            None
        };

        Ok((transactions, move |(index, expiring_nonce_idx)| {
            RecoveredInBlock::new(
                block.clone(),
                index,
                expiring_nonce_idx,
                sender_recovery_cache.as_ref(),
                replay_table.clone(),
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
    replay_table: Option<Arc<PrewarmReplayTable>>,
}

impl RecoveredInBlock {
    fn new(
        block: SealedOrRecoveredBlock<Block>,
        index: usize,
        expiring_nonce_idx: Option<usize>,
        sender_recovery_cache: Option<&SenderRecoveryCache>,
        replay_table: Option<Arc<PrewarmReplayTable>>,
    ) -> Result<Self, RecoveryError> {
        let sender = recover_sender_for_tx(&block, index, sender_recovery_cache)?;
        Ok(Self {
            block,
            index,
            sender,
            expiring_nonce_idx,
            replay_table,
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
        if self.index > 0
            && let Some(table) = self.replay_table.take()
        {
            tx_env.set_parallel_replay_handle(ParallelReplayHandle {
                table,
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

    #[test]
    fn unified_prewarm_cache_task_records_tip20_actions_bit_for_bit() {
        use crate::{TempoBlockEnv, test_utils::test_chainspec};
        use alloy_sol_types::SolCall;
        use evm2::evm::InMemoryDB;
        use reth_evm::{
            BlockExecutor as _, ConfigureEvm as _, Evm as _, EvmEnv as _,
            precompile_cache::PrecompileCacheMap,
        };
        use std::num::NonZeroU64;
        use tempo_contracts::precompiles::PATH_USD_ADDRESS;
        use tempo_precompiles::tip20::{ITIP20, TIP20Token};
        use tempo_primitives::transaction::TEMPO_EXPIRING_NONCE_KEY;

        let chainspec = test_chainspec();
        let spec = TempoHardfork::T15;
        use evm2::{bytecode::Bytecode, evm::AccountInfo};
        use tempo_contracts::precompiles::{NONCE_PRECOMPILE_ADDRESS, TIP_FEE_MANAGER_ADDRESS};
        let mut db = InMemoryDB::default();
        for addr in [
            NONCE_PRECOMPILE_ADDRESS,
            PATH_USD_ADDRESS,
            TIP_FEE_MANAGER_ADDRESS,
        ] {
            db.insert_account_info(
                &addr,
                AccountInfo::default().with_code(Bytecode::new_raw(Bytes::from_static(&[0xef]))),
            );
        }
        let path_usd = TIP20Token::from_address_unchecked(PATH_USD_ADDRESS);
        let usd = alloy_primitives::uint!(
            0x5553440000000000000000000000000000000000000000000000000000000006_U256
        );
        db.insert_account_storage(
            &PATH_USD_ADDRESS,
            &tempo_precompiles::tip20::slots::CURRENCY,
            &usd,
        );
        let allow_policy = alloy_primitives::uint!(
            0x0000000000000000000000010000000000000000000000000000000000000000_U256
        );
        db.insert_account_storage(
            &PATH_USD_ADDRESS,
            &tempo_precompiles::tip20::slots::TRANSFER_POLICY_ID,
            &allow_policy,
        );
        db.insert_account_storage(
            &PATH_USD_ADDRESS,
            &path_usd.balances[TIP_FEE_MANAGER_ADDRESS].slot(),
            &U256::from(1_000_000_000u64),
        );
        let fee_mgr = tempo_precompiles::tip_fee_manager::TipFeeManager::new();
        db.insert_account_storage(
            &TIP_FEE_MANAGER_ADDRESS,
            &fee_mgr.collected_fees[Address::ZERO][PATH_USD_ADDRESS].slot(),
            &U256::from(1_000_000_000u64),
        );
        for i in 1u8..=6 {
            db.insert_account_storage(
                &PATH_USD_ADDRESS,
                &path_usd.balances[Address::repeat_byte(i)].slot(),
                &U256::from(1_000_000_000_000u64),
            );
        }

        let txs: Vec<Recovered<TempoTxEnvelope>> = (0..6u64)
            .map(|i| {
                let sender = Address::repeat_byte((i + 1) as u8);
                let recip = Address::repeat_byte((i + 20) as u8);
                let input = ITIP20::transferCall {
                    to: recip,
                    amount: U256::from(100 + i),
                }
                .abi_encode()
                .into();
                let tx = TempoTransaction {
                    chain_id: 42431,
                    max_fee_per_gas: 10,
                    max_priority_fee_per_gas: 1,
                    gas_limit: 500_000,
                    calls: vec![tempo_primitives::transaction::Call {
                        to: TxKind::Call(PATH_USD_ADDRESS),
                        value: U256::ZERO,
                        input,
                    }],
                    nonce_key: TEMPO_EXPIRING_NONCE_KEY,
                    nonce: i + 1,
                    fee_token: Some(PATH_USD_ADDRESS),
                    valid_before: NonZeroU64::new(10),
                    ..Default::default()
                };
                let envelope = TempoTxEnvelope::AA(AASigned::new_unhashed(
                    tx,
                    TempoSignature::Primitive(PrimitiveSignature::Secp256k1(
                        Signature::test_signature(),
                    )),
                ));
                Recovered::new_unchecked(envelope, sender)
            })
            .collect();

        let evm_config = TempoEvmConfig::new(chainspec.clone()).with_parallel_validator(true);
        let mut version = tempo_chainspec::gas_params::version(evm2::SpecId::OSAKA, spec, false);
        version.chain_id = 42431;
        version.features.remove(evm2::EvmFeatures::BALANCE_CHECK);
        version.features.remove(evm2::EvmFeatures::BALANCE_TOP_UP);
        let prewarm_env = crate::TempoEvmEnv {
            spec,
            version,
            block: TempoBlockEnv {
                number: U256::from(1),
                gas_limit: U256::from(30_000_000),
                basefee: U256::ONE,
                ..Default::default()
            },
        }
        .with_nonce_check_disabled()
        .with_balance_check_disabled();

        let table = Arc::new(PrewarmReplayTable::new(txs.len(), spec));
        let mut prewarm_evm = evm_config.evm_with_precompile_cache(
            db.clone(),
            prewarm_env,
            PrecompileCacheMap::default(),
            false,
        );

        let mut envs = Vec::with_capacity(txs.len());
        for (idx, tx) in txs.iter().enumerate() {
            let mut tx_env = TempoTxEnv::from(tx.clone());
            tx_env.set_expiring_nonce_idx(Some(idx));
            tx_env.set_parallel_replay_handle(ParallelReplayHandle {
                table: table.clone(),
                index: idx,
            });
            let recovered_env = Recovered::new_unchecked(tx_env, tx.signer());
            prewarm_evm
                .transact_and_discard(&recovered_env, |_| ())
                .expect("prewarm transact_and_discard must succeed");
            envs.push(recovered_env);
        }

        let mut par_exec = crate::test_utils::TestExecutorBuilder::default()
            .with_spec(spec)
            .with_epoch_length(100)
            .build(db.clone(), &chainspec);
        for (idx, (env, tx)) in envs.into_iter().zip(txs.iter()).enumerate() {
            let replay = table
                .try_take(idx)
                .expect("prewarm must populate TIP-20 replay table slot");
            table.store(idx, replay);
            par_exec.execute_transaction((env, tx.clone())).unwrap();
        }
        let (par_out, _) = par_exec.finish_with_block_access_list().unwrap();

        let mut serial_exec = crate::test_utils::TestExecutorBuilder::default()
            .with_spec(spec)
            .with_epoch_length(100)
            .build(db, &chainspec);
        for tx in &txs {
            let env = Recovered::new_unchecked(TempoTxEnv::from(tx.clone()), tx.signer());
            serial_exec.execute_transaction((env, tx.clone())).unwrap();
        }
        let (serial_out, _) = serial_exec.finish_with_block_access_list().unwrap();

        assert_eq!(par_out.result.gas_used, serial_out.result.gas_used);
        assert_eq!(par_out.result.receipts, serial_out.result.receipts);
        assert_eq!(par_out.state, serial_out.state);
    }

    #[test]
    fn validator_replay_enforces_gas_limit_invalidates_nonce_cache_and_respects_commit_condition() {
        use crate::{PrecompileCacheMap, TempoBlockEnv, test_utils::test_chainspec};
        use alloy_primitives::{Signature, TxKind};
        use alloy_sol_types::SolCall;
        use evm2::{
            bytecode::Bytecode,
            evm::{AccountInfo, InMemoryDB},
        };
        use reth_evm::{BlockExecutor as _, CommitChanges, Evm as _, EvmEnv as _};
        use std::num::NonZeroU64;
        use tempo_contracts::precompiles::{
            NONCE_PRECOMPILE_ADDRESS, PATH_USD_ADDRESS, TIP_FEE_MANAGER_ADDRESS,
        };
        use tempo_precompiles::tip20::{ITIP20, TIP20Token};
        use tempo_primitives::{
            TempoTransaction,
            transaction::{AASigned, PrimitiveSignature, TEMPO_EXPIRING_NONCE_KEY, TempoSignature},
        };

        let chainspec = test_chainspec();
        let spec = TempoHardfork::T15;
        let mut db = InMemoryDB::default();
        for addr in [
            NONCE_PRECOMPILE_ADDRESS,
            PATH_USD_ADDRESS,
            TIP_FEE_MANAGER_ADDRESS,
        ] {
            db.insert_account_info(
                &addr,
                AccountInfo::default().with_code(Bytecode::new_raw(Bytes::from_static(&[0xef]))),
            );
        }
        let path_usd = TIP20Token::from_address_unchecked(PATH_USD_ADDRESS);
        let usd = alloy_primitives::uint!(
            0x5553440000000000000000000000000000000000000000000000000000000006_U256
        );
        db.insert_account_storage(
            &PATH_USD_ADDRESS,
            &tempo_precompiles::tip20::slots::CURRENCY,
            &usd,
        );
        let allow_policy = alloy_primitives::uint!(
            0x0000000000000000000000010000000000000000000000000000000000000000_U256
        );
        db.insert_account_storage(
            &PATH_USD_ADDRESS,
            &tempo_precompiles::tip20::slots::TRANSFER_POLICY_ID,
            &allow_policy,
        );
        db.insert_account_storage(
            &PATH_USD_ADDRESS,
            &path_usd.balances[TIP_FEE_MANAGER_ADDRESS].slot(),
            &U256::from(1_000_000_000u64),
        );
        let fee_mgr = tempo_precompiles::tip_fee_manager::TipFeeManager::new();
        db.insert_account_storage(
            &TIP_FEE_MANAGER_ADDRESS,
            &fee_mgr.collected_fees[Address::ZERO][PATH_USD_ADDRESS].slot(),
            &U256::from(1_000_000_000u64),
        );
        for i in 1u8..=4 {
            db.insert_account_storage(
                &PATH_USD_ADDRESS,
                &path_usd.balances[Address::repeat_byte(i)].slot(),
                &U256::from(1_000_000_000_000u64),
            );
        }

        let txs: Vec<Recovered<TempoTxEnvelope>> = (0..4u64)
            .map(|i| {
                let sender = Address::repeat_byte((i + 1) as u8);
                let recip = Address::repeat_byte((i + 20) as u8);
                let input = ITIP20::transferCall {
                    to: recip,
                    amount: U256::from(100 + i),
                }
                .abi_encode()
                .into();
                let tx = TempoTransaction {
                    chain_id: 42431,
                    max_fee_per_gas: 10,
                    max_priority_fee_per_gas: 1,
                    gas_limit: 500_000,
                    calls: vec![tempo_primitives::transaction::Call {
                        to: TxKind::Call(PATH_USD_ADDRESS),
                        value: U256::ZERO,
                        input,
                    }],
                    nonce_key: TEMPO_EXPIRING_NONCE_KEY,
                    nonce: i + 1,
                    fee_token: Some(PATH_USD_ADDRESS),
                    valid_before: NonZeroU64::new(10),
                    ..Default::default()
                };
                let envelope = TempoTxEnvelope::AA(AASigned::new_unhashed(
                    tx,
                    TempoSignature::Primitive(PrimitiveSignature::Secp256k1(
                        Signature::test_signature(),
                    )),
                ));
                Recovered::new_unchecked(envelope, sender)
            })
            .collect();

        let evm_config = TempoEvmConfig::new(chainspec.clone()).with_parallel_validator(true);
        let mut version = tempo_chainspec::gas_params::version(evm2::SpecId::OSAKA, spec, false);
        version.chain_id = 42431;
        version.features.remove(evm2::EvmFeatures::BALANCE_CHECK);
        version.features.remove(evm2::EvmFeatures::BALANCE_TOP_UP);
        let prewarm_env = crate::TempoEvmEnv {
            spec,
            version,
            block: TempoBlockEnv {
                number: U256::from(1),
                gas_limit: U256::from(30_000_000),
                basefee: U256::ONE,
                ..Default::default()
            },
        }
        .with_nonce_check_disabled()
        .with_balance_check_disabled();

        let prewarm_all = || {
            let table = Arc::new(PrewarmReplayTable::new(txs.len(), spec));
            let mut prewarm_evm = evm_config.evm_with_precompile_cache(
                db.clone(),
                prewarm_env.clone(),
                PrecompileCacheMap::default(),
                false,
            );
            let mut envs = Vec::with_capacity(txs.len());
            for (idx, tx) in txs.iter().enumerate() {
                let mut tx_env = TempoTxEnv::from(tx.clone());
                tx_env.set_expiring_nonce_idx(Some(idx));
                tx_env.set_parallel_replay_handle(ParallelReplayHandle {
                    table: table.clone(),
                    index: idx,
                });
                let recovered_env = Recovered::new_unchecked(tx_env, tx.signer());
                prewarm_evm
                    .transact_and_discard(&recovered_env, |_| ())
                    .unwrap();
                envs.push(recovered_env);
            }
            (table, envs)
        };

        // 1. Interleaved serial fallback invalidates cached expiring nonce ring pointer so
        //    later expiring-nonce replays still succeed and match serial execution bit-for-bit.
        let (table, envs) = prewarm_all();
        let _ = table.try_take(1);
        let mut par_exec = crate::test_utils::TestExecutorBuilder::default()
            .with_spec(spec)
            .with_epoch_length(100)
            .build(db.clone(), &chainspec);
        for (env, tx) in envs.into_iter().zip(txs.iter()) {
            par_exec.execute_transaction((env, tx.clone())).unwrap();
        }
        let (par_out, _) = par_exec.finish_with_block_access_list().unwrap();

        let mut serial_exec = crate::test_utils::TestExecutorBuilder::default()
            .with_spec(spec)
            .with_epoch_length(100)
            .build(db.clone(), &chainspec);
        for tx in &txs {
            let env = Recovered::new_unchecked(TempoTxEnv::from(tx.clone()), tx.signer());
            serial_exec.execute_transaction((env, tx.clone())).unwrap();
        }
        let (serial_out, _) = serial_exec.finish_with_block_access_list().unwrap();
        assert_eq!(par_out.result.gas_used, serial_out.result.gas_used);
        assert_eq!(par_out.result.receipts, serial_out.result.receipts);
        assert_eq!(par_out.state, serial_out.state);

        // 2. Ready replay enforces tx.gas_limit against remaining block gas.
        let (_table2, envs2) = prewarm_all();
        let mut tight_exec = crate::test_utils::TestExecutorBuilder::default()
            .with_spec(spec)
            .with_epoch_length(100)
            .with_gas_limit(600_000)
            .build(db.clone(), &chainspec);
        tight_exec
            .execute_transaction((envs2[0].clone(), txs[0].clone()))
            .unwrap();
        let err = tight_exec
            .execute_transaction((envs2[1].clone(), txs[1].clone()))
            .expect_err("second tx gas_limit exceeds remaining block gas");
        assert!(
            matches!(
                err,
                reth_evm::BlockExecutionError::Validation(
                    reth_evm::BlockValidationError::TransactionGasLimitMoreThanAvailableBlockGas { .. }
                )
            ),
            "unexpected error: {err:?}"
        );

        // 3. execute_transaction_with_commit_condition respects CommitChanges::No even when replay is ready.
        let (_table3, envs3) = prewarm_all();
        let mut cond_exec = crate::test_utils::TestExecutorBuilder::default()
            .with_spec(spec)
            .with_epoch_length(100)
            .build(db, &chainspec);
        let res = cond_exec
            .execute_transaction_with_commit_condition(
                (envs3[0].clone(), txs[0].clone()),
                |_, _| CommitChanges::No,
            )
            .unwrap();
        assert!(res.is_none());
        assert!(cond_exec.receipts().is_empty());
    }
}
