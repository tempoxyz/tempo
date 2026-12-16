//! Corpus blocks as fuzz harness inputs. Each block, on the exact pre-state it read, becomes a
//! [`TempoHarnessInput::Blockchain`] on the corpus's chain. A zone corpus's block also brings the
//! Tempo L1 state it read, as an [`L1RecordedInput`] for the zone harness. A block list file names a
//! subset of a corpus, such as the blocks a minimizer kept.

use crate::{
    code,
    store::{self, Catalog, Lease, SLATEDB_RETRIES, Store},
    types::{ExtraPreState, Input},
};
use alloy_eips::Encodable2718;
use alloy_primitives::{Address, B256, Bytes, U256};
use futures::{StreamExt, TryStreamExt, stream};
use object_store::ObjectStore;
use reth_chainspec::{EthChainSpec, ForkCondition};
use slatedb::{DbReader, DbReaderMode, config::DbReaderOptions};
use std::{collections::BTreeMap, fs, iter, path::Path, sync::Arc};
use tempo_chainspec::{
    TempoChainSpec,
    hardfork::{TempoHardfork, TempoHardforks},
    spec::{MODERATO, PRESTO},
};
use tempo_fuzz_types::{
    AccountInput, BlockHeaderInput, ChainSpecInput, NonEmpty, PreState, StateInput, TempoBlock,
    TempoBlockchainInput, TempoHarnessInput,
    zone::{L1RecordedInput, ZoneHarnessInput},
};
use tempo_primitives::Block;
use tokio::{runtime::Runtime, sync::mpsc};
use tokio_util::task::AbortOnDropHandle;
use tracing::warn;

/// Worker threads of a corpus's runtime: they renew its lease and decode the blocks it reads ahead.
const WORKERS: usize = 4;

/// Stored block bytes [Corpus::windows] aims to read per window.
const WINDOW_BYTES: usize = 32 << 20;

/// Blocks of a window read and decoded at once.
const CONCURRENT_BLOCKS: usize = 32;

/// A window spanning at least this many corpus blocks per block it lists is read with point reads.
const SPARSE_SPAN: u64 = 4;

/// A run of neighbouring blocks shorter than this stays in a sparse window, where the window's
/// parallel point reads cover it, rather than getting a scan of its own.
const MIN_RUN: usize = 32;

/// A corpus, open at its published checkpoint. A fill extending it meanwhile does not change
/// what this reads.
pub struct Corpus {
    runtime: Runtime,
    store: Store,
    /// Keeps the snapshot readable while a fill extends the corpus; taken when dropped.
    lease: Option<Lease>,
    reader: Arc<DbReader>,
    /// The blocks' extra pre-state, `None` when not read.
    extra: Option<Arc<DbReader>>,
    catalog: Catalog,
    chain_spec: ChainSpecInput,
}

impl Corpus {
    /// Opens the published blocks of the corpus at `url` (`s3://bucket/prefix` or
    /// `file:///directory`), with S3 reads going to `endpoint` when given. Their inputs include
    /// the corpus's [`ExtraPreState`] when it has one.
    pub fn open(url: &str, endpoint: Option<&str>) -> eyre::Result<Self> {
        Self::init(url, endpoint, true)
    }

    /// Opens the corpus at `url` as [`Self::open`] does, without its [`ExtraPreState`].
    pub fn open_base(url: &str, endpoint: Option<&str>) -> eyre::Result<Self> {
        Self::init(url, endpoint, false)
    }

    fn init(url: &str, endpoint: Option<&str>, extra: bool) -> eyre::Result<Self> {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(WORKERS)
            .enable_all()
            .build()?;
        let (store, mut catalog) = runtime.block_on(async {
            let store = Store::open(url, endpoint).await?;
            let (catalog, _) = store
                .catalog()
                .await?
                .ok_or_else(|| eyre::eyre!("no corpus catalog at {url}"))?;
            eyre::Ok((store, catalog))
        })?;
        let lease = store.lease_published(&runtime, &mut catalog, || {})?;
        let (reader, extra, tip) = runtime.block_on(async {
            let reader = store.reader(&catalog).await?;
            let tip = store::tip_timestamp(&reader, &catalog.cursor).await?;
            // Followed without a checkpoint, so reading needs no write access. Widening never
            // collects garbage.
            let extra = if extra
                && store
                    .objects
                    .list(Some(&store.extra().join("manifest")))
                    .try_next()
                    .await?
                    .is_some()
            {
                let options = DbReaderOptions {
                    object_store_max_retries: SLATEDB_RETRIES,
                    ..Default::default()
                };
                let mode = DbReaderMode::FollowLatest;
                Some(Arc::new(
                    DbReader::open(store.extra(), store.objects.clone(), mode, options).await?,
                ))
            } else {
                None
            };
            eyre::Ok((reader, extra, tip))
        })?;
        let chain_spec = chain_spec_input(&catalog, tip)?;
        Ok(Self {
            runtime,
            store,
            lease: Some(lease),
            reader: Arc::new(reader),
            extra,
            catalog,
            chain_spec,
        })
    }

    /// The catalog of the published checkpoint this reads.
    pub fn catalog(&self) -> &Catalog {
        &self.catalog
    }

    /// Fails once the lease may expire, so reads through it must stop.
    fn ensure_leased(&self) -> eyre::Result<()> {
        eyre::ensure!(
            !self.lease.as_ref().is_some_and(Lease::expiring),
            "corpus lease expires before it can be renewed"
        );
        Ok(())
    }

    /// Whether this is a zone corpus, whose blocks come with the Tempo L1 state they read.
    pub fn is_zone(&self) -> bool {
        self.catalog.context.portal.is_some()
    }

    /// Read a block with its harness input, extra pre-state and any recorded L1 state.
    pub fn input(&self, block: u64) -> eyre::Result<BlockInput> {
        self.ensure_leased()?;
        let ((record, stored), extra) = self.runtime.block_on(async {
            tokio::try_join!(
                store::published(&self.reader, block),
                store::extra_pre_state(self.extra.as_deref(), block)
            )
        })?;
        BlockInput::new(
            &record,
            &stored,
            extra.as_ref(),
            self.chain_spec.clone(),
            self.is_zone(),
        )
    }

    /// Read each block in the order given.
    pub fn inputs(
        &self,
        blocks: impl IntoIterator<Item = u64>,
    ) -> impl Iterator<Item = eyre::Result<BlockInput>> {
        blocks.into_iter().map(|block| self.input(block))
    }

    /// Each of `blocks` once, in block order, with its stored size and harness input, in windows
    /// of up to `window` blocks and about `WINDOW_BYTES` stored bytes. Each window is read ahead
    /// on the corpus's runtime while the caller works on the one before. Stops after an error.
    pub fn windows(&self, mut blocks: Vec<u64>, window: usize) -> Windows<'_> {
        blocks.sort_unstable();
        blocks.dedup();
        let (sender, receiver) = mpsc::channel(1);
        let (reader, extra, chain_spec) = (
            self.reader.clone(),
            self.extra.clone(),
            self.chain_spec.clone(),
        );
        let is_zone = self.is_zone();
        let task = AbortOnDropHandle::new(self.runtime.spawn(async move {
            // Each window is sized from the stored bytes per block of the one before, starting
            // from one block, so heavy blocks come in fewer at a time.
            let (mut rest, mut target_len) = (&blocks[..], 1);
            while !rest.is_empty() {
                let (blocks, tail) = rest.split_at(window_len(rest, target_len, window as u64));
                rest = tail;
                let read = async {
                    // A dense window is scanned whole, yielding exactly `blocks` in order. A
                    // sparse one gets a point read per block in its task, which decompresses too.
                    let scanned = if dense(blocks) {
                        store::scan_blocks(&reader, blocks).await?
                    } else {
                        Vec::new()
                    };
                    let payloads = scanned
                        .into_iter()
                        .map(Some)
                        .chain(iter::repeat_with(|| None));
                    // Each block decodes in its own task, so a window decodes on every worker.
                    stream::iter(blocks.iter().copied().zip(payloads))
                        .map(|(block, payload)| {
                            let (reader, extra, chain_spec) =
                                (reader.clone(), extra.clone(), chain_spec.clone());
                            // Aborted when dropped, so a dropped or failed window stops its reads.
                            AbortOnDropHandle::new(tokio::spawn(async move {
                                let ((record, bytes), extra) = tokio::try_join!(
                                    async {
                                        match payload {
                                            Some(payload) => Ok(payload),
                                            None => store::published_payload(&reader, block).await,
                                        }
                                    },
                                    store::extra_pre_state(extra.as_deref(), block)
                                )?;
                                let stored = store::decode(&bytes, &record)?;
                                store::resolve_code(&*reader, &stored.code).await?;
                                BlockInput::new(
                                    &record,
                                    &stored,
                                    extra.as_ref(),
                                    chain_spec,
                                    is_zone,
                                )
                            }))
                        })
                        .buffered(CONCURRENT_BLOCKS)
                        .map(|joined| joined.unwrap_or_else(|error| Err(error.into())))
                        .try_fold(Vec::with_capacity(blocks.len()), |mut inputs, input| {
                            inputs.push(input);
                            async { Ok(inputs) }
                        })
                        .await
                }
                .await;
                if let Ok(inputs) = &read
                    && let Some(next) = (WINDOW_BYTES * inputs.len())
                        .checked_div(inputs.iter().map(|input| input.size).sum())
                {
                    target_len = next.clamp(1, window.max(1));
                }
                let failed = read.is_err();
                if sender.send(read).await.is_err() || failed {
                    break;
                }
            }
        }));
        Windows {
            corpus: self,
            receiver: Some(receiver),
            _task: task,
        }
    }
}

impl Drop for Corpus {
    fn drop(&mut self) {
        if let Some(lease) = self.lease.take()
            && let Err(error) = lease.release(&self.runtime, &self.store)
        {
            warn!(%error, "Releasing the corpus lease failed; it expires on its own");
        }
    }
}

/// A corpus block and its replay inputs.
pub struct BlockInput {
    /// The block's number.
    pub block: u64,
    /// Its stored input size in bytes.
    pub size: usize,
    /// Its harness input.
    pub input: TempoHarnessInput,
    /// Present for every zone block, even if it made no L1 reads.
    pub l1: Option<L1RecordedInput>,
}

impl BlockInput {
    /// Convert a captured zone block for replay against its recorded L1 reads.
    pub fn into_zone(self) -> eyre::Result<ZoneHarnessInput<L1RecordedInput>> {
        Ok(ZoneHarnessInput {
            input: self.input,
            l1: self
                .l1
                .ok_or_else(|| eyre::eyre!("block {} is not from a zone corpus", self.block))?,
        })
    }

    fn new(
        record: &store::Record,
        stored: &Input,
        extra: Option<&ExtraPreState>,
        chain_spec: ChainSpecInput,
        is_zone: bool,
    ) -> eyre::Result<Self> {
        Ok(Self {
            block: record.number,
            size: record.block_bytes,
            input: harness_input(stored, extra, chain_spec)?,
            l1: is_zone.then(|| recorded_l1(stored)),
        })
    }
}

/// Windows of a [Corpus]'s blocks, from [Corpus::windows]. Dropping it stops the reads running.
pub struct Windows<'a> {
    corpus: &'a Corpus,
    /// `None` once an error was returned.
    receiver: Option<mpsc::Receiver<eyre::Result<Vec<BlockInput>>>>,
    _task: AbortOnDropHandle<()>,
}

impl Iterator for Windows<'_> {
    type Item = eyre::Result<Vec<BlockInput>>;

    fn next(&mut self) -> Option<Self::Item> {
        let window = self.receiver.as_mut()?.blocking_recv()?;
        // Checked after the read, so a window read while the lease was expiring is not returned.
        let window = self.corpus.ensure_leased().and(window);
        if window.is_err() {
            self.receiver = None;
        }
        Some(window)
    }
}

/// Whether `blocks`, sorted, are close enough together to scan whole rather than read one by one.
fn dense(blocks: &[u64]) -> bool {
    blocks
        .first()
        .zip(blocks.last())
        .is_none_or(|(first, last)| last - first < SPARSE_SPAN * blocks.len() as u64)
}

/// How many of sorted `blocks` the next window takes, `target_len` unless cut short. A dense run
/// of `MIN_RUN` or more ends at the first gap longer than `window`, so its scan skips the gap.
/// Blocks before such a run are read alone, so the run starts the next window.
fn window_len(blocks: &[u64], target_len: usize, window: u64) -> usize {
    let cap = target_len.min(blocks.len());
    let near = |pair: &[u64]| pair[1] - pair[0] <= window;
    let long_run = |at: usize| {
        let head = &blocks[at..blocks.len().min(at + MIN_RUN)];
        head.len() == MIN_RUN && head.windows(2).all(near) && dense(head)
    };
    // Where each run ends: the blocks after a gap longer than `window`.
    let mut gaps = (1..cap).filter(|&at| !near(&blocks[at - 1..=at]));
    if long_run(0) {
        let end = gaps.next().unwrap_or(cap);
        return if dense(&blocks[..end]) { end } else { cap };
    }
    gaps.find(|&at| long_run(at)).unwrap_or(cap)
}

/// The harness chain of `catalog`'s corpus, taken from the known chain whose forks agree with it
/// up to its `tip` timestamp ([`store::forks_agree`]). Forks that never activate get `u64::MAX`.
/// A zone catalog stores only its genesis hash, not the config needed to rebuild a ZoneChainSpec.
/// There is no local schedule to compare with `forks_agree`, so require every activation through
/// the tip to be understood by this binary.
fn chain_spec_input(catalog: &Catalog, tip: u64) -> eyre::Result<ChainSpecInput> {
    let context = &catalog.context;
    if context.portal.is_some() {
        return Ok(ChainSpecInput {
            chain_id: context.chain_id,
            hardforks: listed_hardforks(&context.forks, tip)?,
        });
    }
    let spec: &TempoChainSpec = [&**PRESTO, &**MODERATO]
        .into_iter()
        .find(|spec| {
            context.chain_id == spec.chain_id()
                && context.genesis == spec.genesis_hash().to_string()
                && store::forks_agree(&context.forks, &spec.display_hardforks().to_string(), tip)
        })
        .ok_or_else(|| eyre::eyre!("corpus chain {} is not a known chain", context.chain_id))?;
    let hardforks = TempoHardfork::VARIANTS
        .iter()
        .map(|&fork| match spec.tempo_fork_activation(fork) {
            ForkCondition::Timestamp(at) => Ok((fork, at)),
            ForkCondition::Never => Ok((fork, u64::MAX)),
            condition => eyre::bail!("{fork:?} activates by {condition:?}, not by timestamp"),
        })
        .collect::<eyre::Result<_>>()?;
    Ok(ChainSpecInput {
        chain_id: spec.chain_id(),
        hardforks,
    })
}

/// The Tempo hardfork activations a [`display_hardforks`] listing schedules by timestamp. Forks
/// it does not list get `u64::MAX`. Unknown forks are safe only beyond the corpus tip.
///
/// [`display_hardforks`]: reth_chainspec::EthChainSpec::display_hardforks
fn listed_hardforks(listing: &str, tip: u64) -> eyre::Result<BTreeMap<TempoHardfork, u64>> {
    let mut hardforks: BTreeMap<_, _> = TempoHardfork::VARIANTS
        .iter()
        .map(|&fork| (fork, u64::MAX))
        .collect();
    for entry in store::listing_entries(listing) {
        let (name, at) = entry.map_err(|raw| eyre::eyre!("unsupported zone fork entry: {raw}"))?;
        let Ok(fork) = name.parse::<TempoHardfork>() else {
            eyre::ensure!(
                at > tip,
                "unknown Tempo fork {name} active at {at} (corpus tip {tip})"
            );
            continue;
        };
        hardforks.insert(fork, at);
    }
    Ok(hardforks)
}

/// Group a zone block's reads by their L1 anchor.
fn recorded_l1(stored: &Input) -> L1RecordedInput {
    let mut l1 = L1RecordedInput::default();
    for (read, value) in &stored.l1.0 {
        let state = l1.blocks.entry(read.block).or_default();
        let account = Address::from(read.account);
        match read.slot {
            Some(slot) => {
                state
                    .storage
                    .entry(account)
                    .or_default()
                    .insert(B256::from(slot), B256::from(*value));
            }
            None => {
                state.commitments.insert(account, B256::from(*value));
            }
        }
    }
    l1
}

/// The exact pre-state `stored`'s block read, with `extra` merged in. Its code must be resolved
/// ([`store::resolve_code`]).
pub(crate) fn pre_state(stored: &Input, extra: Option<&ExtraPreState>) -> eyre::Result<PreState> {
    if let Some(extra) = extra {
        eyre::ensure!(
            extra.hash == stored.block.hash,
            "extra pre-state of block {} is for another block",
            stored.number
        );
    }
    let mut accounts = stored
        .accounts
        .iter()
        .chain(extra.iter().flat_map(|extra| &extra.accounts))
        .map(|(address, info)| {
            let account = match info.as_ref().map(|info| info.account()) {
                Some(account) => AccountInput {
                    balance: account.balance,
                    nonce: account.nonce,
                    code: match account.bytecode_hash {
                        Some(hash) => code::code_bytes(&hash.0)
                            .ok_or_else(|| eyre::eyre!("unresolved corpus code {hash}"))?,
                        None => Bytes::new(),
                    },
                    storage: BTreeMap::new(),
                },
                None => AccountInput::default(),
            };
            Ok((Address::from(*address), account))
        })
        .collect::<eyre::Result<BTreeMap<_, _>>>()?;
    for ((address, slot), value) in stored
        .storage
        .iter()
        .chain(extra.iter().flat_map(|extra| &extra.storage))
    {
        accounts
            .entry(Address::from(*address))
            .or_default()
            .storage
            .insert(U256::from_be_bytes(*slot), U256::from_be_bytes(*value));
    }
    Ok(PreState::Exact {
        state: StateInput { accounts },
        block_hashes: stored
            .hashes
            .iter()
            .chain(extra.iter().flat_map(|extra| &extra.hashes))
            .map(|(n, hash)| (*n, B256::from(*hash)))
            .collect(),
    })
}

/// `stored`'s block on the exact pre-state it read, with `extra` merged in.
fn harness_input(
    stored: &Input,
    extra: Option<&ExtraPreState>,
    chain_spec: ChainSpecInput,
) -> eyre::Result<TempoHarnessInput> {
    let pre_state = pre_state(stored, extra)?;
    let block: Block = alloy_rlp::decode_exact(&stored.block.rlp)?;
    let block = TempoBlock {
        header: BlockHeaderInput::Rlp(alloy_rlp::encode(&block.header).into()),
        txs: block
            .body
            .transactions
            .iter()
            .map(|tx| tx.encoded_2718().into())
            .collect(),
        senders: stored
            .block
            .senders
            .iter()
            .copied()
            .map(Address::from)
            .collect(),
    };
    Ok(TempoHarnessInput::Blockchain(TempoBlockchainInput {
        chain_spec,
        pre_state,
        blocks: NonEmpty::try_from(vec![block]).map_err(|error| eyre::eyre!(error))?,
    }))
}

/// A block list section naming `catalog`'s corpus and `blocks` of it, one per line. A block list
/// file holds one section per corpus.
pub fn block_list(catalog: &Catalog, blocks: &[u64]) -> String {
    let context = &catalog.context;
    let header = format!(
        "# corpus {}..{} parent {} tip {} checkpoint {}\n",
        context.start,
        catalog.cursor.next,
        context.parent,
        B256::from(catalog.cursor.parent),
        catalog.checkpoint.as_deref().unwrap_or("none")
    );
    blocks
        .iter()
        .fold(header, |text, block| text + &format!("{block}\n"))
}

/// The blocks a block list file lists for `catalog`'s corpus: those under its section header, and
/// any before the first header. Fails if one of them is outside the corpus's range.
pub fn read_blocks(path: &Path, catalog: &Catalog) -> eyre::Result<Vec<u64>> {
    let context = &catalog.context;
    // A corpus grows at its tip, so a section names it by the parent of its first block. Sections
    // written before that name it by the tip it had then, which matches only an unextended corpus.
    let parent = format!(" parent {} ", context.parent);
    let tip = format!(" tip {} ", B256::from(catalog.cursor.parent));
    let (mut blocks, mut ours) = (Vec::new(), true);
    for line in fs::read_to_string(path)?.lines().map(str::trim) {
        if let Some(header) = line.strip_prefix('#') {
            ours = if header.contains(" parent ") {
                header.contains(&parent)
            } else {
                header.contains(&tip)
            };
        } else if ours && !line.is_empty() {
            let block: u64 = line.parse()?;
            eyre::ensure!(
                (context.start..catalog.cursor.next).contains(&block),
                "block {block} is outside the corpus"
            );
            blocks.push(block);
        }
    }
    Ok(blocks)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::{self, Info};
    use alloy_primitives::keccak256;
    use reth_primitives_traits::Account;
    use slatedb::{Db, WriteBatch};
    use std::collections::BTreeSet;

    #[tokio::test]
    async fn extra_pre_state_round_trips_into_the_pre_state() -> eyre::Result<()> {
        let (listed, extra_account, code) = ([1; 20], [2; 20], vec![0x60, 0x00]);
        let hash = keccak256(&code).0;
        let input = Input {
            stored: types::StoredInput {
                number: 5,
                parent: [0; 32],
                block: types::Block {
                    hash: [9; 32],
                    rlp: Vec::new(),
                    senders: Vec::new(),
                    changed_accounts: Vec::new(),
                    changed_storage: Vec::new(),
                },
                accounts: BTreeMap::from([(listed, None)]),
                storage: BTreeMap::new(),
                code: BTreeSet::new(),
                hashes: BTreeMap::from([(4, [4; 32])]),
                phases: None,
            },
            l1: Default::default(),
        };
        let account = Account {
            nonce: 1,
            balance: U256::from(2),
            bytecode_hash: Some(hash.into()),
            ..Default::default()
        };
        let extra = ExtraPreState {
            hash: input.block.hash,
            accounts: BTreeMap::from([(extra_account, Some(Info::capture(&account)))]),
            storage: BTreeMap::from([((extra_account, [0; 32]), [3; 32])]),
            code: BTreeSet::from([hash]),
            hashes: BTreeMap::from([(3, [3; 32])]),
        };
        let store = store::tests::in_memory("extra");
        let db = Db::open(store.extra(), store.objects.clone()).await?;
        let mut batch = WriteBatch::new();
        batch.put(store::code_key(&hash), &code);
        batch.put(
            store::key(5),
            wincode::config::serialize(&extra, store::WINCODE)?,
        );
        db.write(batch).await?;
        let read = store::extra_pre_state(Some(&db), 5).await?;
        assert!(store::extra_pre_state(Some(&db), 6).await?.is_none());
        db.close().await?;

        let PreState::Exact {
            state,
            block_hashes,
        } = pre_state(&input, read.as_ref())?
        else {
            panic!("a corpus block has an exact pre-state");
        };
        assert_eq!(
            block_hashes,
            BTreeMap::from([(3, B256::repeat_byte(3)), (4, B256::repeat_byte(4))])
        );
        assert_eq!(
            state.accounts[&Address::from(listed)],
            AccountInput::default()
        );
        assert_eq!(
            state.accounts[&Address::from(extra_account)],
            AccountInput {
                balance: U256::from(2),
                nonce: 1,
                code: code.into(),
                storage: BTreeMap::from([(U256::ZERO, U256::from_be_bytes([3; 32]))]),
            }
        );
        let other = ExtraPreState::default();
        assert_eq!(
            pre_state(&input, Some(&other)).unwrap_err().to_string(),
            "extra pre-state of block 5 is for another block"
        );
        Ok(())
    }

    #[test]
    fn window_len_cuts() {
        let runs: Vec<u64> = (0..40).chain(1_000..1_040).collect();
        let run_then_spread: Vec<u64> = (0..40).chain([1_000, 2_000]).collect();
        let spread: Vec<u64> = (0..20).map(|i| i * 1_000).collect();
        let short_runs: Vec<u64> = (0..20).flat_map(|i| [i * 1_000, i * 1_000 + 1]).collect();
        let before_run: Vec<u64> = [0, 1_000, 1_001, 2_000]
            .into_iter()
            .chain(5_000..5_040)
            .collect();
        let sparse_run: Vec<u64> = (0..40).map(|i| i * 50).chain([10_000]).collect();
        let sparse_tail: Vec<u64> = (0..32)
            .chain((1..=40).map(|i| 31 + i * 60))
            .chain([10_000])
            .collect();
        let contiguous: Vec<u64> = (0..100).collect();
        for (case, blocks, size, len) in [
            ("long run ends at gap", &runs[..], 128, 40),
            ("next long run ends at gap", &runs[40..], 128, 40),
            (
                "run ends before spread blocks",
                &run_then_spread[..],
                128,
                40,
            ),
            ("spread blocks stay together", &spread[..], 16, 16),
            ("short runs stay together", &short_runs[..], 32, 32),
            ("short runs stay together, offset", &short_runs[1..], 32, 32),
            ("blocks before long run go alone", &before_run[..], 128, 4),
            ("sparse run keeps across gap", &sparse_run[..], 128, 41),
            ("run with sparse tail keeps gap", &sparse_tail[..], 128, 73),
            ("long run respects size", &contiguous[..], 7, 7),
            ("fewer blocks than size", &contiguous[..3], 7, 3),
        ] {
            assert_eq!(window_len(blocks, size, 64), len, "{case}");
        }
    }
}
