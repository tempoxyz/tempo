//! `tempo-zone corpus`: capture a zone archive range, with the Tempo L1 state each block reads,
//! into an object-store corpus, and replay it without a database or L1 access.

use crate::{ZoneConsensus, ZoneNode, cli::cli_l1_provider};
use alloy_primitives::{Address, B256};
use clap::{Parser, Subcommand};
use evm2::evm::Database;
use reth_cli::chainspec::ChainSpecParser;
use reth_cli_commands::common::{AccessRights, Environment, EnvironmentArgs};
use reth_cli_util::cancellation::CancellationToken;
use reth_evm::ConfigureEvm;
use reth_primitives_traits::RecoveredBlock;
use reth_tasks::Runtime;
use std::{collections::HashMap, num::NonZeroU32, sync::Arc, time::Duration};
use tempo_corpus::{
    cli::{FillOptions, GcCommand, ReplayOptions},
    exec::{
        chain::{Chain, Evm, Source},
        fill, replay,
    },
    types::{Input, L1Read, L1Reads},
};
use tempo_precompiles::zone_factory::portal_address;
use tempo_primitives::Block;
use zone_chainspec::{ZoneChainSpec, ZoneChainSpecParser};
use zone_evm::{
    RecordingL1StorageReader, TempoStorageRead, ZoneBlockExecutor, ZoneEvmConfig, ZoneExecutorState,
};
use zone_precompiles::{L1StateError, L1StorageReader};

/// Why replay refused an L1 read.
const UNRECORDED: &str = "not recorded in the corpus";

/// Historical execution corpus commands.
#[derive(Debug, Subcommand)]
pub enum CorpusCommand {
    /// Capture archive blocks and the L1 state they read into `--corpus s3://bucket/prefix`,
    /// appending to an existing corpus.
    Fill(Box<FillCommand>),
    /// Replay a corpus range without opening a database or reading L1.
    Replay(ReplayCommand),
    /// Delete the superseded checkpoints and unreferenced files of a complete corpus.
    Gc(GcCommand),
}

impl CorpusCommand {
    /// Runs the command; `runtime` opens the archive a fill reads.
    pub async fn execute(self, runtime: Runtime) -> eyre::Result<()> {
        match self {
            Self::Fill(cmd) => cmd.execute(runtime).await,
            Self::Replay(cmd) => cmd.execute().await,
            Self::Gc(cmd) => cmd.execute().await,
        }
    }
}

/// Capture archive blocks from a zone archive datadir up to a pinned exclusive end, appending
/// after the blocks a corpus already published. Every Tempo L1 read a block makes is read over
/// `L1_HTTP_RPC_URL` and stored with it.
#[derive(Debug, Parser)]
pub struct FillCommand {
    #[command(flatten)]
    env: EnvironmentArgs<ZoneChainSpecParser>,
    /// Tempo L1 HTTP RPC URL the L1 state blocks read is read from.
    #[arg(long = "l1.http-rpc-url", env = "L1_HTTP_RPC_URL")]
    l1_http_rpc_url: url::Url,
    /// RPC attempts per L1 read before the block's capture fails, such as when the RPC serves
    /// no historical state at the block's L1 anchor.
    #[arg(long = "l1.max-sync-attempts", default_value = "5")]
    l1_max_sync_attempts: NonZeroU32,
    /// Seconds one L1 RPC request may take, response included, before it counts as a failed
    /// attempt.
    #[arg(long = "l1.request-timeout-secs", default_value = "30")]
    l1_request_timeout_secs: u64,
    #[command(flatten)]
    options: FillOptions,
}

impl FillCommand {
    async fn execute(self, runtime: Runtime) -> eyre::Result<()> {
        let store = self.options.store().await?;
        let Environment {
            provider_factory, ..
        } = self.env.init::<ZoneNode>(AccessRights::RO, runtime)?;
        let chain = ZoneChain::new(self.env.chain.clone());
        let l1 = cli_l1_provider(
            chain.portal(),
            self.l1_http_rpc_url,
            Some(self.l1_max_sync_attempts),
            Duration::from_secs(self.l1_request_timeout_secs),
        );
        let source = ZoneSource::new(chain, l1);
        let consensus = ZoneConsensus::new(self.env.chain.clone());
        let args = self.options.args();
        let cancellation = CancellationToken::new();
        let _guard = cancellation.drop_guard();
        let handle = tokio::runtime::Handle::current();
        tokio::task::spawn_blocking(move || {
            fill::fill(
                provider_factory,
                store,
                &source,
                &consensus,
                args,
                &cancellation,
                handle,
            )
        })
        .await?
    }
}

/// Replay a published corpus range.
#[derive(Debug, Parser)]
pub struct ReplayCommand {
    /// The zone genesis the corpus was captured from.
    #[arg(long, value_name = "CHAIN_OR_PATH", value_parser = ZoneChainSpecParser::parser())]
    chain: Arc<ZoneChainSpec>,
    #[command(flatten)]
    options: ReplayOptions,
}

impl ReplayCommand {
    async fn execute(self) -> eyre::Result<()> {
        let (store, catalog) = self.options.open().await?;
        let request = self.options.request();
        let consensus = ZoneConsensus::new(self.chain.clone());
        let chain = ZoneChain::new(self.chain);
        let cancellation = CancellationToken::new();
        let _guard = cancellation.drop_guard();
        tokio::task::spawn_blocking(move || {
            replay::run_request(
                store,
                catalog,
                chain,
                consensus,
                request,
                cancellation,
                |_, _, _| Ok(()),
            )
        })
        .await?
    }
}

/// A zone whose blocks a corpus replays, each serving its L1 reads from the ones it recorded.
#[derive(Clone, Debug)]
struct ZoneChain {
    config: ZoneEvmConfig<RecordedReader>,
}

impl ZoneChain {
    fn new(chain_spec: Arc<ZoneChainSpec>) -> Self {
        let portal = portal_address(chain_spec.zone_id());
        Self {
            config: ZoneEvmConfig::new(chain_spec, RecordedReader(None), portal),
        }
    }

    /// The portal the zone ID in the chain spec derives.
    fn portal(&self) -> Address {
        self.config.portal_address()
    }
}

impl Chain for ZoneChain {
    type Evm = CorpusEvm<RecordedReader>;
    type Spec = ZoneChainSpec;

    fn chain_spec(&self) -> &ZoneChainSpec {
        self.config.chain_spec()
    }

    fn portal(&self) -> Option<Address> {
        Some(Self::portal(self))
    }

    fn replaying(&self, input: &Arc<Input>) -> eyre::Result<Self::Evm> {
        Ok(CorpusEvm(
            self.config
                .with_l1_reader(RecordedReader(Some(input.clone()))),
        ))
    }
}

/// A zone whose blocks a corpus captures, reading Tempo L1 state through `L1`.
#[derive(Clone, Debug)]
struct ZoneSource<L1> {
    chain: ZoneChain,
    config: ZoneEvmConfig<L1>,
}

impl<L1: L1StorageReader> ZoneSource<L1> {
    fn new(chain: ZoneChain, l1: L1) -> Self {
        let config = chain.config.with_l1_reader(l1);
        Self { chain, config }
    }
}

impl<L1: L1StorageReader + Unpin + 'static> Source for ZoneSource<L1> {
    type Chain = ZoneChain;
    type Capture = CorpusEvm<RecordingL1StorageReader<L1>>;

    fn chain(&self) -> &ZoneChain {
        &self.chain
    }

    fn capturing(&self) -> (Self::Capture, impl FnOnce() -> L1Reads + Send + 'static) {
        let (config, recorder) = self.config.with_l1_storage_recorder();
        (CorpusEvm(config), move || l1_reads(recorder.take_values()))
    }
}

/// Zone block execution over `config`'s L1 reader.
struct CorpusEvm<R>(ZoneEvmConfig<R>);

impl<R: L1StorageReader + Unpin> Evm for CorpusEvm<R> {
    type Executor<'a> = ZoneBlockExecutor<'a>;
    type Boundary = ZoneExecutorState;

    fn executor<'a, DB: Database + 'a>(
        &'a self,
        db: DB,
        block: &'a RecoveredBlock<Block>,
    ) -> eyre::Result<ZoneBlockExecutor<'a>> {
        Ok(self.0.executor_for_block(db, block.sealed_block())?)
    }

    fn boundary(executor: &ZoneBlockExecutor<'_>) -> ZoneExecutorState {
        executor.executor_state()
    }

    fn restore(executor: &mut ZoneBlockExecutor<'_>, boundary: ZoneExecutorState) {
        executor.with_executor_state(boundary);
    }
}

/// The corpus form of the L1 reads a block recorded, each with its anchor block and value.
fn l1_reads(values: HashMap<(TempoStorageRead, u64), B256>) -> L1Reads {
    L1Reads(
        values
            .into_iter()
            .map(|((read, block), value)| (l1_read(read.account, read.slot, block), value.0))
            .collect(),
    )
}

/// Serves Tempo L1 reads only from the ones a block's input recorded; any other read fails, as
/// does every read without an input.
#[derive(Clone, Debug)]
struct RecordedReader(Option<Arc<Input>>);

impl RecordedReader {
    fn get(&self, read: &L1Read) -> Option<B256> {
        let input = self.0.as_ref()?;
        input.l1.0.get(read).map(|value| B256::from(*value))
    }
}

impl L1StorageReader for RecordedReader {
    fn read_l1_storage(
        &self,
        account: Address,
        slot: B256,
        block_number: u64,
    ) -> Result<B256, L1StateError> {
        self.get(&l1_read(account, Some(slot), block_number))
            .ok_or_else(|| L1StateError::StorageUnavailable {
                account,
                slot,
                block_number,
                reason: UNRECORDED.into(),
            })
    }

    fn read_l1_commitment(
        &self,
        account: Address,
        block_number: u64,
    ) -> Result<B256, L1StateError> {
        self.get(&l1_read(account, None, block_number))
            .ok_or_else(|| L1StateError::AccountUnavailable {
                account,
                block_number,
                reason: UNRECORDED.into(),
            })
    }
}

/// The corpus key of a read of `account`'s `slot`, or of its commitment when `None`.
fn l1_read(account: Address, slot: Option<B256>, block: u64) -> L1Read {
    L1Read {
        block,
        account: account.into_array(),
        slot: slot.map(|slot| slot.0),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cli::{CliL1Access, ZoneCli, ZoneSubcommand};
    use alloy_consensus::{
        Header, Sealable, SignableTransaction, TxLegacy, TxReceipt,
        constants::{EMPTY_OMMER_ROOT_HASH, EMPTY_WITHDRAWALS},
        proofs::{calculate_receipt_root, calculate_transaction_root},
    };
    use alloy_eips::{eip2935::HISTORY_STORAGE_ADDRESS, eip7685::EMPTY_REQUESTS_HASH};
    use alloy_primitives::{Bloom, U256};
    use alloy_sol_types::SolCall;
    use evm2::evm::InMemoryDB;
    use reth_chainspec::EthChainSpec;
    use reth_db_api::models::{AccountBeforeTx, BlockNumberAddress};
    use reth_ethereum::cli::Commands;
    use reth_evm::execute::BlockExecutor;
    use reth_execution_types::BundleSource;
    use reth_primitives_traits::{Account, Recovered, SealedBlock, StorageEntry};
    use reth_provider::ProviderResult;
    use reth_storage_api::{ChangeSetReader, StorageChangeSetReader};
    use reth_trie_common::bundle_state::{AccountInfoRevert, RevertToSlot};
    use std::{collections::HashMap, ops::RangeBounds};
    use tempo_chainspec::spec::DEV;
    use tempo_contracts::zones::IZoneInbox;
    use tempo_corpus::{
        exec::capture,
        fuzz,
        store::{self, CaseRecord, Record},
    };
    use tempo_fuzz_types::{ChainSpecInput, ErrorClass, TempoHarnessOutcome, TxOutcome};
    use tempo_primitives::{
        BlockBody, TempoHeader, TempoTxEnvelope,
        transaction::envelope::{TEMPO_SYSTEM_TX_SENDER, TEMPO_SYSTEM_TX_SIGNATURE},
    };
    use zone_fuzz_harness::{L1Input, ZoneHarnessInput};
    use zone_precompiles::{
        tempo_state::{TEMPO_BLOCK_NUMBER_SLOT, slots::TEMPO_BLOCK_HASH},
        test_utils::MockL1Reader,
    };
    use zone_primitives::constants::{TEMPO_STATE_ADDRESS, ZONE_INBOX_ADDRESS, zone_chain_id};

    /// Blocks of the in-memory zone archive.
    const BLOCKS: u64 = 3;

    /// A zone archive: its blocks, the state after each block from genesis, and the historical
    /// changesets an archive database stores.
    struct Archive {
        blocks: Vec<RecoveredBlock<Block>>,
        states: Vec<InMemoryDB>,
        changesets: Changesets,
    }

    /// Per-block changesets, as an archive database returns them.
    #[derive(Default)]
    struct Changesets {
        accounts: HashMap<u64, Vec<AccountBeforeTx>>,
        storage: HashMap<u64, Vec<(BlockNumberAddress, StorageEntry)>>,
    }

    impl ChangeSetReader for Changesets {
        fn account_block_changeset(
            &self,
            block_number: u64,
        ) -> ProviderResult<Vec<AccountBeforeTx>> {
            Ok(self.accounts[&block_number].clone())
        }

        fn get_account_before_block(
            &self,
            _: u64,
            _: Address,
        ) -> ProviderResult<Option<AccountBeforeTx>> {
            unimplemented!("capture reads whole block changesets")
        }

        fn account_changesets_range(
            &self,
            _: impl RangeBounds<u64>,
        ) -> ProviderResult<Vec<(u64, AccountBeforeTx)>> {
            unimplemented!("capture reads whole block changesets")
        }
    }

    impl StorageChangeSetReader for Changesets {
        fn storage_changeset(
            &self,
            block_number: u64,
        ) -> ProviderResult<Vec<(BlockNumberAddress, StorageEntry)>> {
            Ok(self.storage[&block_number].clone())
        }

        fn get_storage_before_block(
            &self,
            _: u64,
            _: Address,
            _: B256,
        ) -> ProviderResult<Option<StorageEntry>> {
            unimplemented!("capture reads whole block changesets")
        }

        fn storage_changesets_range(
            &self,
            _: impl RangeBounds<u64>,
        ) -> ProviderResult<Vec<(BlockNumberAddress, StorageEntry)>> {
            unimplemented!("capture reads whole block changesets")
        }
    }

    fn chain() -> ZoneChain {
        let mut genesis = DEV.genesis().clone();
        genesis.config.chain_id = zone_chain_id(DEV.chain_id(), 1).unwrap();
        ZoneChain::new(Arc::new(ZoneChainSpec::from_genesis(genesis).unwrap()))
    }

    /// The sender of the transaction [`archive`] adds after a block's `advanceTempo`.
    const CALLER: Address = Address::repeat_byte(0x42);

    /// Builds [`BLOCKS`] zone blocks, each opening with the `advanceTempo` that imports the next
    /// Tempo block, so each reads the portal's L1 state at its own Tempo block. With `call`, block 1
    /// then calls `call` from [`CALLER`].
    fn archive(chain: &ZoneChain, l1: &MockL1Reader, call: Option<Address>) -> Archive {
        let mut tempo = TempoHeader::default();
        let mut state = InMemoryDB::default();
        state.insert_account_info(&TEMPO_STATE_ADDRESS, Default::default());
        state.insert_account_storage(
            &TEMPO_STATE_ADDRESS,
            &TEMPO_BLOCK_HASH,
            &tempo.hash_slow().into(),
        );
        state.insert_account_storage(&TEMPO_STATE_ADDRESS, &TEMPO_BLOCK_NUMBER_SLOT, &U256::ZERO);
        // A regular transaction pays its fee in the token the zone genesis deploys.
        if call.is_some() {
            let genesis: alloy_genesis::Genesis =
                serde_json::from_str(include_str!("../assets/zone-dev-genesis.json")).unwrap();
            for (address, account) in &genesis.alloc {
                state.insert_account_info(
                    address,
                    evm2::evm::AccountInfo {
                        balance: account.balance,
                        nonce: account.nonce.unwrap_or_default(),
                        code_hash: account.code.as_ref().map_or(
                            alloy_primitives::KECCAK256_EMPTY,
                            alloy_primitives::keccak256,
                        ),
                        code: account.code.clone().map(evm2::bytecode::Bytecode::new_raw),
                        ..Default::default()
                    },
                );
                for (slot, value) in account.storage.iter().flatten() {
                    state.insert_account_storage(address, &(*slot).into(), &(*value).into());
                }
            }
        }
        let config = chain.config.with_l1_reader(l1.clone());
        let mut archive = Archive {
            blocks: Vec::new(),
            states: vec![state.clone()],
            changesets: Changesets::default(),
        };
        let mut parent = chain.chain_spec().genesis_hash();
        for number in 1..=BLOCKS {
            tempo = TempoHeader {
                inner: Header {
                    parent_hash: tempo.hash_slow(),
                    number,
                    ..Default::default()
                },
                ..Default::default()
            };
            let advance = IZoneInbox::advanceTempoCall {
                header: alloy_rlp::encode(&tempo).into(),
                deposits: Vec::new(),
                decryptions: Vec::new(),
                enabledTokens: Vec::new(),
            };
            // A valid system transaction: zone consensus checks its chain ID, as the sequencer's.
            let tx = TempoTxEnvelope::Legacy(
                TxLegacy {
                    chain_id: Some(chain.chain_spec().chain_id()),
                    to: ZONE_INBOX_ADDRESS.into(),
                    input: advance.abi_encode().into(),
                    ..Default::default()
                }
                .into_signed(TEMPO_SYSTEM_TX_SIGNATURE),
            );
            let mut transactions = vec![tx];
            let mut senders = vec![TEMPO_SYSTEM_TX_SENDER];
            if let Some(to) = call.filter(|_| number == 1) {
                transactions.push(TempoTxEnvelope::Legacy(
                    TxLegacy {
                        chain_id: Some(chain.chain_spec().chain_id()),
                        gas_limit: 1_000_000,
                        to: to.into(),
                        input: B256::ZERO.0.to_vec().into(),
                        ..Default::default()
                    }
                    .into_signed(alloy_primitives::Signature::test_signature()),
                ));
                senders.push(CALLER);
            }
            let mut block = Block {
                header: TempoHeader {
                    inner: Header {
                        parent_hash: parent,
                        number,
                        timestamp: number,
                        gas_limit: 30_000_000,
                        base_fee_per_gas: Some(0),
                        ommers_hash: EMPTY_OMMER_ROOT_HASH,
                        transactions_root: calculate_transaction_root(&transactions),
                        withdrawals_root: Some(EMPTY_WITHDRAWALS),
                        parent_beacon_block_root: Some(B256::ZERO),
                        blob_gas_used: Some(0),
                        excess_blob_gas: Some(0),
                        requests_hash: Some(EMPTY_REQUESTS_HASH),
                        ..Default::default()
                    },
                    ..Default::default()
                },
                body: BlockBody {
                    transactions,
                    ommers: Vec::new(),
                    withdrawals: Some(Default::default()),
                },
            };
            // Execute once to fill in the header's execution outputs.
            let sealed = SealedBlock::seal_slow(block.clone());
            let mut executor = config.executor_for_block(&mut state, &sealed).unwrap();
            executor.apply_pre_execution_changes().unwrap();
            for (tx, sender) in sealed.body().transactions.iter().zip(&senders) {
                executor
                    .execute_transaction(Recovered::new_unchecked(tx, *sender))
                    .unwrap();
            }
            let output = executor.finish().unwrap();
            let receipts: Vec<_> = output
                .result
                .receipts
                .iter()
                .map(|receipt| receipt.with_bloom_ref())
                .collect();
            block.header.inner.receipts_root = calculate_receipt_root(&receipts);
            block.header.inner.logs_bloom = receipts
                .iter()
                .fold(Bloom::ZERO, |bloom, receipt| bloom | receipt.bloom());
            block.header.inner.gas_used = output.result.gas_used;

            let reverts = output.state.reverts.last().unwrap();
            archive.changesets.accounts.insert(
                number,
                reverts
                    .iter()
                    .filter_map(|(address, revert)| {
                        let info = match &revert.account {
                            AccountInfoRevert::DoNothing => return None,
                            AccountInfoRevert::DeleteIt => None,
                            AccountInfoRevert::RevertTo(info) => Some(Account::from(info)),
                        };
                        Some(AccountBeforeTx {
                            address: *address,
                            info,
                        })
                    })
                    .collect(),
            );
            archive.changesets.storage.insert(
                number,
                reverts
                    .iter()
                    .flat_map(|(address, revert)| {
                        revert.storage.iter().map(|(key, slot)| {
                            let value = match slot {
                                RevertToSlot::Some(value) => *value,
                                RevertToSlot::Destroyed => U256::ZERO,
                            };
                            (
                                BlockNumberAddress((number, *address)),
                                StorageEntry {
                                    key: B256::from(*key),
                                    value,
                                },
                            )
                        })
                    })
                    .collect(),
            );
            state.commit_source(&BundleSource(&output.state));
            archive.states.push(state.clone());
            let block = RecoveredBlock::new_unhashed(block, senders);
            parent = block.hash();
            archive.blocks.push(block);
        }
        archive
    }

    /// A block's published payload: its record, block payload and transaction payloads.
    struct Published {
        record: Record,
        bytes: Vec<u8>,
        cases: Vec<alloy_primitives::bytes::Bytes>,
    }

    /// Captures every block of a fresh archive and publishes it as a fill would.
    fn capture_archive() -> (ZoneChain, Vec<Published>) {
        capture_archive_calling(None).unwrap()
    }

    /// [`capture_archive`] of an archive whose block 1 also calls `call`.
    fn capture_archive_calling(call: Option<Address>) -> eyre::Result<(ZoneChain, Vec<Published>)> {
        let chain = chain();
        let l1 = MockL1Reader::default();
        let archive = archive(&chain, &l1, call);
        let source = ZoneSource::new(chain.clone(), l1);
        let consensus = ZoneConsensus::new(chain.config.chain_spec().clone());
        let published = archive
            .blocks
            .iter()
            .scan(0, |first_tx, block| {
                let captured = match capture::capture(
                    &source,
                    &consensus,
                    &archive.changesets,
                    |at| Ok(archive.states[at as usize].clone()),
                    block,
                    *first_tx,
                ) {
                    Ok(captured) => captured,
                    Err(error) => return Some(Err(error)),
                };
                let input = &captured.input;
                assert!(
                    !input.l1.0.is_empty(),
                    "block {} recorded no L1 reads",
                    input.number
                );
                let bytes = store::encode(input).unwrap();
                let cases: Vec<_> = captured
                    .cases()
                    .unwrap()
                    .iter()
                    .map(|case| store::encode_case(case).unwrap())
                    .collect();
                let record = Record {
                    number: input.number,
                    parent: input.parent,
                    hash: input.block.hash,
                    bytes: bytes.len() + cases.iter().map(Vec::len).sum::<usize>(),
                    block_bytes: bytes.len(),
                    transactions: cases.len() as u64,
                    gas: captured.executed.gas,
                    first_tx: *first_tx,
                    cases: cases
                        .iter()
                        .enumerate()
                        .map(|(index, case)| CaseRecord {
                            index: index as u64,
                            bytes: case.len(),
                        })
                        .collect(),
                };
                *first_tx += record.transactions;
                Some(Ok(Published {
                    record,
                    bytes,
                    cases: cases.into_iter().map(Into::into).collect(),
                }))
            })
            .collect::<eyre::Result<_>>()?;
        Ok((chain, published))
    }

    /// The block's pre-block EIP-2935 call loads the history-storage account before the block has
    /// an L1 anchor, so the block's own call to it reads no L1 commitment. A standalone run of that
    /// call has no pre-block call and reads one, so capture records it too.
    #[test]
    fn standalone_l1_reads_the_block_does_not_make_are_recorded() {
        let (chain, published) = capture_archive_calling(Some(HISTORY_STORAGE_ADDRESS))
            .unwrap_or_else(|error| panic!("{error:#}"));
        let consensus = ZoneConsensus::new(chain.config.chain_spec().clone());
        let Published {
            record,
            bytes,
            cases,
        } = &published[0];
        assert_eq!(cases.len(), 2, "block 1 holds advanceTempo and the call");
        let input = store::decode(bytes, record).unwrap();
        assert!(
            input
                .l1
                .0
                .contains_key(&l1_read(HISTORY_STORAGE_ADDRESS, None, record.number)),
            "{:?}",
            input.l1
        );
        replay::verify(&chain, &consensus, &input, cases, record).unwrap();
    }

    #[test]
    fn captured_zone_blocks_replay_from_their_recorded_l1_reads() {
        let (chain, published) = capture_archive();
        // The replaying chain has no L1 reader: every L1 read is served from the record.
        let consensus = ZoneConsensus::new(chain.config.chain_spec().clone());
        for Published {
            record,
            bytes,
            cases,
        } in &published
        {
            let input = store::decode(bytes, record).unwrap();
            assert!(
                input.l1.0.keys().all(|read| read.block == record.number),
                "block {} read L1 state outside its Tempo block",
                record.number
            );
            replay::verify(&chain, &consensus, &input, cases, record).unwrap();
        }
    }

    #[test]
    fn captured_zone_blocks_run_in_the_zone_fuzz_harness_on_their_recorded_l1() {
        let (chain, published) = capture_archive();
        let chain_spec = ChainSpecInput {
            chain_id: chain.chain_spec().chain_id(),
            hardforks: fuzz::listed_hardforks(&chain.chain_spec().display_hardforks().to_string())
                .unwrap(),
        };
        for Published { record, bytes, .. } in &published {
            let stored = store::decode(bytes, record).unwrap();
            let l1 = fuzz::recorded_l1(&stored).expect("a zone block reads L1");
            assert_eq!(
                l1.blocks.keys().copied().collect::<Vec<_>>(),
                [record.number],
                "block {} read L1 outside its Tempo block",
                record.number
            );
            let input = fuzz::harness_input(&stored, chain_spec.clone()).unwrap();
            let (outcome, rejection) = zone_fuzz_harness::run(ZoneHarnessInput {
                l1: L1Input::Recorded(l1),
                input,
                forged: Vec::new(),
                checkpoints: Vec::new(),
            });
            let TempoHarnessOutcome::Blockchain(outcome) = outcome else {
                panic!("a corpus block is a blockchain input");
            };
            assert_eq!(rejection, None, "block {}", record.number);
            assert_eq!(outcome.error, ErrorClass::None, "block {}", record.number);
            assert!(
                outcome.invariant_failures.is_empty(),
                "block {}: {:#?}",
                record.number,
                outcome.invariant_failures
            );
            // The block's own advanceTempo replays, as the node executed it.
            let outcomes: Vec<_> = outcome.receipts.iter().map(|r| r.outcome.clone()).collect();
            assert_eq!(outcomes, [TxOutcome::Success], "block {}", record.number);
        }
    }

    #[test]
    fn unrecorded_l1_read_fails_replay() {
        let (chain, published) = capture_archive();
        let consensus = ZoneConsensus::new(chain.config.chain_spec().clone());
        let Published {
            record,
            bytes,
            cases,
        } = &published[0];
        let mut input = store::decode(bytes, record).unwrap();
        Arc::get_mut(&mut input).unwrap().l1.0.pop_first().unwrap();
        let err = replay::verify(&chain, &consensus, &input, cases, record).unwrap_err();
        assert!(format!("{err:#}").contains(UNRECORDED), "{err:#}");
    }

    #[test]
    fn corpus_commands_parse_without_l1_access() {
        let genesis = serde_json::to_string(chain().chain_spec().genesis()).unwrap();
        let corpus = "s3://bucket/zone";
        let l1 = "http://127.0.0.1:8545";
        for args in [
            &[
                "fill",
                "--chain",
                &genesis,
                "--corpus",
                corpus,
                "--l1.http-rpc-url",
                l1,
            ][..],
            &["replay", "--chain", &genesis, "--corpus", corpus],
            &["gc", "--corpus", corpus],
        ] {
            let parsed = ZoneCli::try_parse_from(["tempo-zone", "corpus"].iter().chain(args))
                .unwrap_or_else(|err| panic!("{args:?}: {err}"));
            // Fill reads L1 through its own URL; replay and gc read none.
            let ZoneCli::Node {
                cli,
                l1_access: CliL1Access::Unused,
            } = parsed
            else {
                panic!("{args:?} parsed as another command");
            };
            assert!(matches!(
                cli.command,
                Commands::Ext(ZoneSubcommand::Corpus(_))
            ));
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn fill_l1_reads_fail_once_their_attempts_run_out() {
        // Nothing listens here, so every RPC attempt fails at once.
        let url: url::Url = "http://127.0.0.1:1".parse().unwrap();
        let reader = cli_l1_provider(
            Address::repeat_byte(1),
            url,
            NonZeroU32::new(2),
            Duration::from_secs(30),
        );
        let (sender, receiver) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let _ = sender.send(reader.read_l1_storage(Address::repeat_byte(2), B256::ZERO, 7));
        });
        let result = receiver
            .recv_timeout(std::time::Duration::from_secs(60))
            .expect("an L1 read with bounded attempts returns");
        assert!(
            matches!(&result, Err(L1StateError::StorageUnavailable { reason, .. }) if reason.contains("after 2 attempts")),
            "{result:?}"
        );
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn fill_l1_reads_fail_when_the_rpc_never_answers() {
        // Accepts every request and never answers it.
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url: url::Url = format!("http://{}", listener.local_addr().unwrap())
            .parse()
            .unwrap();
        std::thread::spawn(move || {
            let mut held = Vec::new();
            for stream in listener.incoming() {
                held.push(stream);
            }
        });
        let reader = cli_l1_provider(
            Address::repeat_byte(1),
            url,
            NonZeroU32::new(2),
            Duration::from_millis(200),
        );
        let (sender, receiver) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let _ = sender.send(reader.read_l1_storage(Address::repeat_byte(2), B256::ZERO, 7));
        });
        let result = receiver
            .recv_timeout(Duration::from_secs(60))
            .expect("an L1 read whose requests time out returns");
        assert!(
            matches!(&result, Err(L1StateError::StorageUnavailable { reason, .. }) if reason.contains("after 2 attempts")),
            "{result:?}"
        );
    }

    #[test]
    fn recorded_reader_serves_only_recorded_reads() {
        let account = Address::repeat_byte(1);
        let slot = B256::repeat_byte(2);
        let (_, published) = capture_archive();
        let Published { record, bytes, .. } = &published[0];
        let mut input = store::decode(bytes, record).unwrap();
        Arc::get_mut(&mut input).unwrap().l1 = L1Reads(
            [
                (l1_read(account, Some(slot), 7), [3; 32]),
                (l1_read(account, None, 7), [4; 32]),
            ]
            .into_iter()
            .collect(),
        );
        let reader = RecordedReader(Some(input));
        assert_eq!(
            reader.read_l1_storage(account, slot, 7).unwrap(),
            B256::repeat_byte(3)
        );
        assert_eq!(
            reader.read_l1_commitment(account, 7).unwrap(),
            B256::repeat_byte(4)
        );
        // The same slot at another L1 block was not recorded.
        assert!(matches!(
            reader.read_l1_storage(account, slot, 8),
            Err(L1StateError::StorageUnavailable { reason, .. }) if reason == UNRECORDED
        ));
        assert!(matches!(
            reader.read_l1_commitment(account, 8),
            Err(L1StateError::AccountUnavailable { reason, .. }) if reason == UNRECORDED
        ));
        // Without a block's input, nothing was recorded.
        assert!(matches!(
            RecordedReader(None).read_l1_commitment(account, 7),
            Err(L1StateError::AccountUnavailable { reason, .. }) if reason == UNRECORDED
        ));
    }
}
