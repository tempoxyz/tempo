//! The two QMDB databases, their unapplied per-block batches, and the thread that runs them.

use std::{
    collections::{BTreeMap, HashMap},
    num::{NonZeroU16, NonZeroU64, NonZeroUsize},
    path::PathBuf,
    sync::{
        Arc, Condvar, Mutex,
        atomic::{AtomicU64, AtomicUsize, Ordering},
        mpsc,
    },
    thread::JoinHandle,
    time::{Duration, Instant},
};

use alloy_primitives::B256;
use commonware_cryptography::{Hasher, Sha256};
use commonware_parallel::Rayon;
use commonware_runtime::{
    Runner as _, Spawner as _, Strategizer as _, Supervisor as _,
    buffer::paged::{self, CacheRef},
    tokio::{Config as RuntimeConfig, Context, Runner},
};
use commonware_storage::{
    journal::{
        self,
        authenticated::{Config as MerkleConfig, ResidentHeight},
        contiguous::{
            Contiguous as _,
            fixed::{self, Config as JournalConfig},
        },
    },
    merkle::{Location, mmb},
    qmdb::{
        self,
        any::{batch::Slot, ordered::fixed::Update},
        current::{
            batch::{MerkleizedBatch, PendingGraftSpeculation, Staged},
            ordered::fixed::partitioned,
        },
    },
    translator::EightCap,
};
use commonware_utils::sequence::FixedBytes;
use futures::{StreamExt as _, channel::mpsc as async_mpsc, try_join};
use tokio::sync::{RwLock, RwLockReadGuard};
use tracing::{Instrument, Span, debug, debug_span, error, warn};

use crate::{
    layout::{self, ACCOUNT_LEN, AccountValue, Key, SLOT_LEN, SlotValue, Write, Writes},
    record::{self, Call, Header, RecordOptions, Recorder},
};

type Family = mmb::Family;
/// Bitmap chunk size in bytes of the `current` layer.
const CHUNK: usize = 32;
/// Index partitions of the accounts database: the first two key bytes (65,536 partitions).
const ACCOUNT_PARTITION_BYTES: usize = 2;
/// Index partitions of the slots database: the first three key bytes (16.8M partitions, about
/// 0.8 GB of fixed memory). A partition that outgrows 512 entries converts to a `BTreeMap` with
/// a heap `Vec` per key, about 85 bytes per key against 16 inline, which two-byte partitions do
/// for every partition past about 33M keys; three-byte ones only past about 8.5B.
const SLOT_PARTITION_BYTES: usize = 3;
/// 4 KiB physical pages: random reads of single operations and Merkle nodes then cost one OS
/// page each, and the OS page cache holds four times more of them than with 16 KiB pages.
const PAGE_SIZE: NonZeroU16 = paged::page_size(4096);
/// The on-disk format the store writes into [FORMAT_FILE], bumped with every change to it.
///
/// 2: 4 KiB pages.
/// 3: commonware 2026.11.0, whose Merkle nodes live in memory rather than on disk.
const FORMAT: u32 = 3;
/// File in [`Config::directory`] holding the store's [FORMAT].
const FORMAT_FILE: &str = "FORMAT";
const ITEMS_PER_BLOB: NonZeroU64 = NonZeroU64::new(1 << 23).expect("non-zero");
const IO_BUFFER: NonZeroUsize = NonZeroUsize::new(2 << 20).expect("non-zero");
/// Encoded size of a [`Commit`]: number (8) ‖ hash (32) ‖ accounts size (8) ‖ slots size (8).
const COMMIT_LEN: usize = 56;
const COMMITS_PER_BLOB: NonZeroU64 = NonZeroU64::new(1 << 16).expect("non-zero");
const COMMITS_WRITE_BUFFER: NonZeroUsize = NonZeroUsize::new(4096).expect("non-zero");

type Db<const N: usize, const P: usize> =
    partitioned::Db<Family, Context, Key, FixedBytes<N>, Sha256, EightCap, P, CHUNK, Rayon>;
/// Configuration of either database.
type DbConfig = commonware_storage::qmdb::current::ordered::fixed::Config<EightCap, Rayon>;
type AccountsDb = Db<ACCOUNT_LEN, ACCOUNT_PARTITION_BYTES>;
type SlotsDb = Db<SLOT_LEN, SLOT_PARTITION_BYTES>;
type Batch<const N: usize> = Arc<
    MerkleizedBatch<Family, <Sha256 as Hasher>::Digest, Update<Key, FixedBytes<N>>, CHUNK, Rayon>,
>;
type Commits = fixed::Journal<Context, FixedBytes<COMMIT_LEN>>;
/// Whether staging also reads the predecessors of keys the block may create; set
/// `TEMPO_QMDB_WARM_PREDECESSORS=0` to stop it.
static WARM_PREDECESSORS: std::sync::LazyLock<bool> = std::sync::LazyLock::new(|| {
    std::env::var("TEMPO_QMDB_WARM_PREDECESSORS").map_or(true, |v| v != "0")
});
/// Floor-walk candidates staging reads ahead per staged key (`TEMPO_QMDB_FLOOR_PREFETCH`, 1 by
/// default); 0 reads none.
static FLOOR_PREFETCH: std::sync::LazyLock<usize> = std::sync::LazyLock::new(|| {
    std::env::var("TEMPO_QMDB_FLOOR_PREFETCH")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(1)
});
/// Whether staging hashes the grafted leaves its writes are predicted to change ahead of
/// merkleize; off unless `TEMPO_QMDB_GRAFT_SPECULATION=1`: it mispredicted about half the
/// chunks and slowed the walk more than it saved.
static GRAFT_SPECULATION: std::sync::LazyLock<bool> = std::sync::LazyLock::new(|| {
    std::env::var("TEMPO_QMDB_GRAFT_SPECULATION").is_ok_and(|v| v == "1")
});
/// Staged keys a speculation waits for before extending the previous one: at least this many,
/// and at least an eighth more than it covered.
const SPECULATION_MIN_KEYS: usize = 256;
/// Lowest Merkle node height kept in memory: the bitmap grafts at height 8 (256-bit chunks), so
/// nodes below it are only rebuilt for proofs. `TEMPO_QMDB_RESIDENT_HEIGHT` overrides it.
static RESIDENT_HEIGHT: std::sync::LazyLock<ResidentHeight> = std::sync::LazyLock::new(|| {
    std::env::var("TEMPO_QMDB_RESIDENT_HEIGHT")
        .ok()
        .and_then(|v| v.parse().ok())
        .and_then(ResidentHeight::new)
        .unwrap_or(ResidentHeight::new(ResidentHeight::MAX).expect("max is valid"))
});
/// Most open stages: opening another drops the oldest, whose block then builds without it.
const MAX_STAGES: usize = 32;
/// A database shared between the store thread, which alone writes it, and concurrent reads.
/// `None` only after a failed apply, import or rewind consumed it.
type Shared<D> = Arc<RwLock<Option<D>>>;
type Reply<T> = Box<dyn FnOnce(Result<T, Error>) + Send>;
/// The syncs that make a finalize's applied batches durable.
type FinalizeSync = std::pin::Pin<
    Box<dyn std::future::Future<Output = Result<((), ()), commonware_runtime::Error>> + Send>,
>;

/// Configuration of a [`Store`].
#[derive(Clone, Debug)]
pub struct Config {
    /// Directory holding the database files.
    pub directory: PathBuf,
    /// Threads that merkleize batches and rebuild the indexes on open.
    pub threads: NonZeroUsize,
    /// Pages of each database's own page cache, each 16 KiB.
    pub page_cache_pages: NonZeroUsize,
    /// Most unapplied batches kept in memory. Building another fails with
    /// [`Error::TooManyPending`] until finalization applies some.
    pub max_pending: NonZeroUsize,
}

/// The block a batch belongs to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BlockRef {
    /// Block number, committed as the batch's metadata.
    pub number: u64,
    /// Block hash, which later batches name as their parent.
    pub hash: B256,
    /// Hash of the parent block.
    pub parent_hash: B256,
}

/// A block's merkleized QMDB batches, one per database, not yet applied to disk.
///
/// Cheap to clone. The engine carries it on the block as its reth `BlockExt`, so the
/// persistence hook applies exactly the batches the block was validated with.
#[derive(Clone)]
pub struct QmdbBatch {
    number: u64,
    parent_hash: B256,
    accounts: Batch<ACCOUNT_LEN>,
    slots: Batch<SLOT_LEN>,
    /// A chunked block's chunk batches, unapplied ancestors of its own that must outlive it so
    /// children can still build on it.
    chunks: Arc<Vec<(Batch<ACCOUNT_LEN>, Batch<SLOT_LEN>)>>,
}

impl QmdbBatch {
    /// Number of the block the batch belongs to.
    pub const fn number(&self) -> u64 {
        self.number
    }

    /// State root of the block.
    pub fn root(&self) -> B256 {
        layout::state_root(
            digest_to_b256(self.accounts.root()),
            digest_to_b256(self.slots.root()),
        )
    }
}

impl std::fmt::Debug for QmdbBatch {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("QmdbBatch")
            .field("number", &self.number)
            .field("parent_hash", &self.parent_hash)
            .field("root", &self.root())
            .finish()
    }
}

/// Snapshot of a [`Store`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Status {
    /// Number of the last block applied to disk, `None` before the import.
    pub applied: Option<u64>,
    /// Hash of the last applied block, `None` when the commit journal has no record of it and
    /// neither [`Store::set_base`], an import nor a finalization bound it since opening.
    pub base: Option<B256>,
    /// Root of the applied state: the state root of block `applied`.
    pub root: B256,
    /// Unapplied batches held in memory.
    pub pending: usize,
}

/// Error of a [`Store`] operation.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// A database failed.
    #[error("qmdb failed")]
    Qmdb(#[from] qmdb::Error<Family>),
    /// Persisting an applied batch failed.
    #[error("syncing a database failed")]
    Sync(#[from] commonware_runtime::Error),
    /// The commit journal failed.
    #[error("the commit journal failed")]
    Journal(#[from] journal::Error),
    /// The parent of a block has neither a batch nor is the applied block.
    #[error("parent {parent_hash} of block {number} ({hash}) has no batch")]
    UnknownParent {
        /// Number of the block.
        number: u64,
        /// Hash of the block.
        hash: B256,
        /// Hash of its parent.
        parent_hash: B256,
    },
    /// No batch exists for a block.
    #[error("block {0} has no batch")]
    UnknownBlock(B256),
    /// The commit journal holds no record of an applied block to rewind to.
    #[error("block {0} has no recorded commit")]
    UnknownCommit(u64),
    /// A batch was built for a block at or below the applied block.
    #[error("block {number} is at or below the applied block {applied}")]
    AlreadyApplied {
        /// Number of the block.
        number: u64,
        /// Number of the applied block.
        applied: u64,
    },
    /// [`Config::max_pending`] unapplied batches are held already.
    #[error("{0} unapplied batches are held, the configured bound")]
    TooManyPending(usize),
    /// The commit journal's latest record is not of the block being rebound.
    #[error("the latest recorded block is {latest:?}, not block {number}")]
    NotLatestRecord {
        /// Block being rebound.
        number: u64,
        /// Block of the latest record, `None` when the journal is empty.
        latest: Option<u64>,
    },
    /// A snapshot was imported into a database that already holds state.
    #[error("the database already holds state up to block {0}")]
    NotEmpty(u64),
    /// A block was built before the applied block's hash was bound.
    #[error("the applied block's hash is not bound; call set_base first")]
    NoBase,
    /// A chunked block was built before its execution stream ended, so its chunks are unknown.
    #[error("the block's execution stream did not end, so its chunks are unknown")]
    ChunksUnsealed,
    /// The two databases end at different blocks and the commit journal has no block both can
    /// rewind to, such as after a crash during the import.
    #[error("the accounts database is at block {accounts:?} and the slots database at {slots:?}")]
    OutOfStep {
        /// Block the accounts database ends at.
        accounts: Option<u64>,
        /// Block the slots database ends at.
        slots: Option<u64>,
    },
    /// The store thread stopped, so the operation did not run.
    #[error("the store thread stopped")]
    Stopped,
    /// The directory holds a store of another on-disk format, such as one written before the
    /// format was recorded.
    #[error("the directory holds QMDB format {found:?}, expected {FORMAT}")]
    Format {
        /// Format recorded in the directory, or `None` when it holds files but no format.
        found: Option<String>,
    },
    /// Reading or writing the format file failed.
    #[error("reading or writing the QMDB format file failed")]
    FormatIo(#[from] std::io::Error),
    /// Copying the snapshot or creating the recording failed.
    #[error("starting the QMDB recording failed")]
    Record(#[source] std::io::Error),
}

/// Handle to the QMDB state, run on its own commonware runtime thread.
///
/// Blocks build on their parents' unapplied batches in memory. [`Self::finalize`] applies them
/// to disk and drops the batches of forks that can no longer become canonical.
#[derive(Debug)]
pub struct Store {
    commands: async_mpsc::UnboundedSender<Command>,
    thread: Option<JoinHandle<()>>,
    readers: Readers,
    next_stage: AtomicU64,
    /// The latest stage the payload builder opened on each parent, which
    /// [`Self::build_unregistered`] builds with.
    builder_stages: Mutex<HashMap<B256, StageId>>,
    /// Transactions per chunk of a chunked build, 0 when blocks build in one batch. See
    /// [`Self::set_chunk_txs`].
    chunk_txs: AtomicUsize,
    /// Each open stage's chunks, in order, and whether its execution stream ended.
    chunk_logs: Mutex<HashMap<StageId, ChunkLog>>,
    /// Signalled when a chunk log is sealed.
    chunk_sealed: Condvar,
    /// The block each validation stage executes, see [`Self::open_block_stage`].
    stage_blocks: Mutex<HashMap<StageId, B256>>,
    /// The sealed chunks of recently executed blocks, by block hash, for validations that reuse an
    /// earlier execution of the block and so never see its execution stream.
    block_chunks: Mutex<HashMap<B256, Vec<Writes>>>,
    /// Records the store's calls, see [`crate::record`].
    recorder: Option<Arc<Recorder>>,
}

impl Store {
    /// Opens or creates the databases in [`Config::directory`] and starts their thread.
    ///
    /// Binds the applied block's hash from the commit journal when its latest record is the
    /// applied block, so [`Self::set_base`] is only needed when the journal lacks it. A crash
    /// between committing the two databases leaves them at different blocks: opening rewinds both
    /// to the latest recorded block.
    ///
    /// Records the store's calls when [`record::RECORD_ENV`] is set, see
    /// [`RecordOptions::from_env`].
    pub fn open(config: Config) -> Result<Self, Error> {
        Self::open_recording(config, RecordOptions::from_env())
    }

    /// Like [`Self::open`], recording the store's calls as `record` says, see [`crate::record`].
    pub fn open_recording(config: Config, record: Option<RecordOptions>) -> Result<Self, Error> {
        if let Some(snapshot) = record.as_ref().and_then(|record| record.snapshot.as_ref()) {
            record::copy_snapshot(&config.directory, snapshot).map_err(Error::Record)?;
        }
        let recorded_config = (
            config.threads.get() as u64,
            config.page_cache_pages.get() as u64,
            config.max_pending.get() as u64,
        );
        let mut store = Self::open_unrecorded(config)?;
        if let Some(record) = record {
            let origin = Instant::now();
            let status = store.status()?;
            let header = Header {
                applied: status.applied,
                base: status.base,
                root: status.root,
                threads: recorded_config.0,
                page_cache_pages: recorded_config.1,
                max_pending: recorded_config.2,
            };
            let recorder = Recorder::create(&record, origin, &header).map_err(Error::Record)?;
            store.recorder = Some(Arc::new(recorder));
        }
        Ok(store)
    }

    fn open_unrecorded(config: Config) -> Result<Self, Error> {
        check_format(&config.directory, true)?;
        let (commands, receiver) = async_mpsc::unbounded();
        let (opened_tx, opened_rx) = mpsc::channel();
        // State reads run as concurrent tasks, so the runtime gets a worker per configured thread.
        let runtime = RuntimeConfig::new()
            .with_storage_directory(config.directory.clone())
            .with_worker_threads(config.threads.get());
        // The actor sends itself the end of each finalize's sync, so it keeps serving builds meanwhile.
        let finalized_tx = commands.clone();
        let thread = std::thread::Builder::new()
            .name("qmdb-state".into())
            .spawn(move || {
                Runner::new(runtime).start(|context| async move {
                    match Actor::init(context, &config).await {
                        Ok(actor) => {
                            let readers = Readers {
                                runtime: tokio::runtime::Handle::current(),
                                accounts: actor.accounts.clone(),
                                slots: actor.slots.clone(),
                            };
                            if opened_tx.send(Ok(readers)).is_ok() {
                                actor.run(receiver, finalized_tx).await;
                            }
                        }
                        Err(err) => {
                            // The receiver only disconnects if `open` already returned.
                            if let Err(mpsc::SendError(Err(err))) = opened_tx.send(Err(err)) {
                                error!(%err, "QMDB failed to open after its caller gave up");
                            }
                        }
                    }
                })
            })
            .expect("spawning a thread only fails when the OS is out of resources");
        let readers = opened_rx.recv().map_err(|_| Error::Stopped)??;
        Ok(Self {
            commands,
            thread: Some(thread),
            readers,
            next_stage: AtomicU64::new(0),
            builder_stages: Mutex::new(HashMap::new()),
            chunk_txs: AtomicUsize::new(0),
            chunk_logs: Mutex::new(HashMap::new()),
            chunk_sealed: Condvar::new(),
            stage_blocks: Mutex::new(HashMap::new()),
            block_chunks: Mutex::new(HashMap::new()),
            recorder: None,
        })
    }

    /// Rebinds block `number`, the latest recorded block, to `hash` in the commit journal of the
    /// closed store in [`Config::directory`], without opening the databases.
    ///
    /// For when the block's header changed but its state did not, such as a regenesis that only
    /// rewrites the genesis header: once reopened, the store serves blocks that build on `hash`.
    /// Returns whether the record changed. Fails with [`Error::NotLatestRecord`] when the latest
    /// record is of another block.
    pub fn rebind_recorded(config: &Config, number: u64, hash: B256) -> Result<bool, Error> {
        check_format(&config.directory, false)?;
        let runtime = RuntimeConfig::new().with_storage_directory(config.directory.clone());
        let page_cache_pages = config.page_cache_pages;
        // Its own thread, like `Self::open`'s, since a runtime cannot start inside the caller's.
        let rebind = move || {
            Runner::new(runtime).start(|context| async move {
                let page_cache = CacheRef::new(PAGE_SIZE, page_cache_pages);
                let commits =
                    Commits::init(context.child("commits"), commits_config(page_cache.clone()))
                        .await?;
                let size = commits.size();
                let latest = if size > commits.bounds().start {
                    Some(Commit::decode(&commits.read(size - 1).await?))
                } else {
                    None
                };
                let Some(latest) = latest.filter(|commit| commit.number == number) else {
                    return Err(Error::NotLatestRecord {
                        number,
                        latest: latest.map(|commit| commit.number),
                    });
                };
                if latest.hash == hash {
                    return Ok(false);
                }
                drop(commits);
                let commits = Commits::init_at_most(
                    context.child("commits"),
                    commits_config(page_cache),
                    size - 1,
                )
                .await?;
                let (commits, _) = commits.append(&Commit { hash, ..latest }.encode()).await?;
                commits.commit().await?;
                Ok(true)
            })
        };
        std::thread::Builder::new()
            .name("qmdb-rebind".into())
            .spawn(rebind)
            .expect("spawning a thread only fails when the OS is out of resources")
            .join()
            .map_err(|_| Error::Stopped)?
    }

    /// Returns the applied block, its root and the number of unapplied batches.
    pub fn status(&self) -> Result<Status, Error> {
        self.call(|reply| Command::Status { reply })
    }

    /// Binds `hash` as the hash of the applied block, so blocks can build on it.
    ///
    /// Only needed when [`Status::base`] is `None` after opening, with the canonical hash of
    /// [`Status::applied`]: the commit journal had no record of it.
    pub fn set_base(&self, hash: B256) -> Result<(), Error> {
        let start = Instant::now();
        let result = self.call(|reply| Command::SetBase { hash, reply });
        self.record(start, || Call::SetBase { hash });
        result
    }

    /// Builds the batch of `block` from its sorted `writes`, registers it under the block's hash,
    /// and returns it.
    ///
    /// Blocks until both databases' batches are merkleized, which runs in parallel. Building a
    /// block again replaces its batch.
    pub fn build(&self, block: BlockRef, writes: Writes) -> Result<QmdbBatch, Error> {
        self.build_staged(block, writes, None)
    }

    /// Like [`Self::build`], merkleizing with the reads of `stage` when it is still open on the
    /// block's parent and no read into it is running, and without them otherwise.
    pub fn build_staged(
        &self,
        block: BlockRef,
        writes: Writes,
        stage: Option<StageId>,
    ) -> Result<QmdbBatch, Error> {
        // A validation that reuses an earlier execution of the block sees no execution stream;
        // that execution's chunks are kept by the block's hash.
        let known = self
            .block_chunks
            .lock()
            .expect("never poisoned")
            .get(&block.hash)
            .cloned();
        let chunks = match known {
            Some(chunks) => {
                if let Some(stage) = stage {
                    self.chunk_logs
                        .lock()
                        .expect("never poisoned")
                        .remove(&stage);
                }
                chunks
            }
            None => match self.take_chunks(stage) {
                Ok(chunks) => chunks,
                // The block was built already, by an execution whose job finished.
                Err(Error::ChunksUnsealed) => {
                    return match self.call(|reply| Command::Pending {
                        hash: block.hash,
                        reply,
                    })? {
                        Some(batch) => Ok(batch),
                        None => Err(Error::ChunksUnsealed),
                    };
                }
                Err(err) => return Err(err),
            },
        };
        let start = Instant::now();
        let recorded = self.recorder.as_ref().map(|_| writes.clone());
        let result = self.call(|reply| Command::Build {
            block,
            writes,
            stage,
            chunks,
            reply,
        });
        if let Some(writes) = recorded {
            self.record(start, || Call::Build {
                block,
                writes,
                stage: stage.map(|stage| stage.0),
                root: result.as_ref().ok().map(QmdbBatch::root),
            });
        }
        result
    }

    /// Builds the batch of a block whose hash is not known yet, without registering it.
    ///
    /// The payload builder needs the root to assemble the header, which fixes the hash; it then
    /// calls [`Self::register`] so children can build on the block.
    pub fn build_unregistered(
        &self,
        number: u64,
        parent_hash: B256,
        writes: Writes,
    ) -> Result<QmdbBatch, Error> {
        let stage = self
            .builder_stages
            .lock()
            .expect("never poisoned")
            .remove(&parent_hash);
        let chunks = self.take_chunks(stage)?;
        let start = Instant::now();
        let recorded = self.recorder.as_ref().map(|_| writes.clone());
        let result = self.call(|reply| Command::BuildUnregistered {
            number,
            parent_hash,
            writes,
            stage,
            chunks,
            span: Span::current(),
            sent: start,
            reply,
        });
        if let Some(writes) = recorded {
            self.record(start, || Call::BuildUnregistered {
                number,
                parent_hash,
                writes,
                root: result.as_ref().ok().map(QmdbBatch::root),
            });
        }
        result
    }

    /// Registers `batch` as the batch of block `hash`, replacing any earlier one.
    pub fn register(&self, hash: B256, batch: QmdbBatch) -> Result<(), Error> {
        let start = Instant::now();
        let root = self.recorder.as_ref().map(|_| batch.root());
        let result = self.call(|reply| Command::Register { hash, batch, reply });
        if let Some(root) = root {
            self.record(start, || Call::Register { hash, root });
        }
        result
    }

    /// Like [`Self::build`], but returns at once and passes the outcome to `on_done` on the store
    /// thread. Blocks build in the order they are sent.
    pub fn build_detached(
        &self,
        block: BlockRef,
        writes: Writes,
        on_done: impl FnOnce(Result<B256, Error>) + Send + 'static,
    ) -> Result<(), Error> {
        let start = Instant::now();
        let recorded = self
            .recorder
            .as_ref()
            .map(|recorder| (recorder.clone(), writes.clone()));
        self.send(Command::Build {
            block,
            writes,
            stage: None,
            chunks: Vec::new(),
            reply: Box::new(move |result| {
                let root = result.map(|batch| batch.root());
                if let Some((recorder, writes)) = recorded {
                    recorder.record(
                        start,
                        Call::Build {
                            block,
                            writes,
                            stage: None,
                            root: root.as_ref().ok().copied(),
                        },
                    );
                }
                on_done(root);
            }),
        })
    }

    /// Returns the state root of an unapplied block, or of the applied block, if known.
    pub fn root(&self, hash: B256) -> Result<Option<B256>, Error> {
        self.call(|reply| Command::Root { hash, reply })
    }

    /// Applies the batches up to block `hash` to disk, commits them, records each applied block
    /// in the commit journal, and drops batches that do not descend from it.
    ///
    /// The records are durable when this returns. Finalizing the applied block again does nothing.
    pub fn finalize(&self, hash: B256) -> Result<(), Error> {
        let start = Instant::now();
        let result = self.call(|reply| Command::Finalize { hash, reply });
        self.record(start, || Call::Finalize { hash });
        result
    }

    /// Applies one chunk of a snapshot import directly to disk.
    ///
    /// Each database's writes must be sorted and above every key of its earlier chunks. The final
    /// chunk passes `end`, the snapshot block's number and hash, which commits both databases at
    /// that block, binds its hash as [`Status::base`] and records it in the commit journal.
    /// Fails with [`Error::NotEmpty`] once a block is applied.
    pub fn import_chunk(&self, writes: Writes, end: Option<(u64, B256)>) -> Result<(), Error> {
        self.call(|reply| Command::Import { writes, end, reply })
    }

    /// Rewinds the applied state to block `number`, an earlier finalized or imported block.
    ///
    /// Drops every unapplied batch, binds the block's recorded hash as [`Status::base`] and
    /// forgets the records above it, durably before returning. Rewinding to the applied block
    /// does nothing. Fails with [`Error::UnknownCommit`] when the commit journal has no record of
    /// `number`, such as a block above the applied one.
    pub fn rewind_to(&self, number: u64) -> Result<(), Error> {
        let start = Instant::now();
        let result = self.call(|reply| Command::RewindTo { number, reply });
        self.record(start, || Call::RewindTo { number });
        result
    }

    /// Returns the value of account `key` in the applied state, ignoring unapplied batches.
    pub fn get_account(&self, key: Key) -> Result<Option<AccountValue>, Error> {
        Ok(self.get_accounts(vec![key])?.pop().flatten())
    }

    /// Returns the values of account `keys` in the applied state, in the same order, ignoring
    /// unapplied batches.
    pub fn get_accounts(&self, keys: Vec<Key>) -> Result<Vec<Option<AccountValue>>, Error> {
        let start = Instant::now();
        let result = self.readers.read(&self.readers.accounts, "accounts", &keys);
        if self.records_reads() {
            self.record(start, || Call::ReadAccounts { keys });
        }
        result
    }

    /// Returns the value of slot `key` in the applied state, ignoring unapplied batches.
    pub fn get_slot(&self, key: Key) -> Result<Option<SlotValue>, Error> {
        Ok(self.get_slots(vec![key])?.pop().flatten())
    }

    /// Returns the values of slot `keys` in the applied state, in the same order, ignoring
    /// unapplied batches.
    pub fn get_slots(&self, keys: Vec<Key>) -> Result<Vec<Option<SlotValue>>, Error> {
        let start = Instant::now();
        let result = self.readers.read(&self.readers.slots, "slots", &keys);
        if self.records_reads() {
            self.record(start, || Call::ReadSlots { keys });
        }
        result
    }

    /// Reads from disk what building a batch that writes account keys `accounts` and slot keys
    /// `slots` will read, so that building it finds it cached: each key's operation, the
    /// predecessors of new keys, and the Merkle nodes their activity-bitmap chunks graft onto.
    ///
    /// Reads only the applied state, concurrently with other reads, and returns once the reads
    /// finish. It changes nothing, so callers may pass keys that end up not being written.
    pub fn prefetch(&self, accounts: Vec<Key>, slots: Vec<Key>) -> Result<(), Error> {
        let start = Instant::now();
        let recorded = self
            .recorder
            .as_ref()
            .map(|_| (accounts.clone(), slots.clone()));
        let result = self.call(|reply| Command::Prefetch {
            accounts,
            slots,
            reply,
        });
        if let Some((accounts, slots)) = recorded {
            self.record(start, || Call::Prefetch { accounts, slots });
        }
        result
    }

    /// Like [`Self::open_stage`], for the validation of block `block_hash`: its chunks are kept by
    /// the block's hash once sealed, so a later validation of the same block that reuses this
    /// execution builds with them.
    pub fn open_block_stage(&self, parent_hash: B256, block_hash: B256) -> Result<StageId, Error> {
        let stage = self.open_stage(parent_hash, false)?;
        if self.chunk_txs() > 0 {
            self.stage_blocks
                .lock()
                .expect("never poisoned")
                .insert(stage, block_hash);
        }
        Ok(stage)
    }

    /// Builds blocks in chunks of `txs` transactions, 0 for one batch per block.
    ///
    /// A chunked block's batch is a chain: each chunk's writes, the latest value of every key its
    /// transactions changed, merkleized on the previous chunk while the block executes, then the
    /// writes that bring the chain to the block's state at finish. Its root differs from the
    /// root of the same block built in one batch, so every node of a chain must use the same
    /// `txs`. The chunks come from the block's execution stream through [`Self::chunk`] and
    /// [`Self::seal_chunks`]; a block built without that stream, as by [`Self::build`], builds in
    /// one batch.
    pub fn set_chunk_txs(&self, txs: usize) {
        self.chunk_txs.store(txs, Ordering::Relaxed);
    }

    /// Transactions per chunk, see [`Self::set_chunk_txs`].
    pub fn chunk_txs(&self) -> usize {
        self.chunk_txs.load(Ordering::Relaxed)
    }

    /// Appends the next chunk of the block `stage` is open for, and starts merkleizing it.
    pub fn chunk(&self, stage: StageId, writes: Writes) {
        let index = {
            let mut logs = self.chunk_logs.lock().expect("never poisoned");
            let Some(log) = logs.get_mut(&stage) else {
                return;
            };
            log.chunks.push(writes.clone());
            log.chunks.len() - 1
        };
        if self
            .send(Command::Chunk {
                stage,
                index,
                writes,
            })
            .is_err()
        {
            debug!("QMDB store stopped before a chunk");
        }
    }

    /// Records that the execution stream of the block `stage` is open for ended, so its
    /// chunks are complete.
    pub fn seal_chunks(&self, stage: StageId) {
        let block = self
            .stage_blocks
            .lock()
            .expect("never poisoned")
            .remove(&stage);
        if let Some(log) = self
            .chunk_logs
            .lock()
            .expect("never poisoned")
            .get_mut(&stage)
        {
            log.sealed = true;
            if let Some(block) = block {
                let mut blocks = self.block_chunks.lock().expect("never poisoned");
                while blocks.len() >= MAX_CHUNK_LOGS {
                    let any = *blocks.keys().next().expect("not empty");
                    blocks.remove(&any);
                }
                blocks.insert(block, log.chunks.clone());
            }
        }
        self.chunk_sealed.notify_all();
    }

    /// Takes the chunks of `stage`'s block once its execution stream ended; none when the
    /// block builds in one batch.
    fn take_chunks(&self, stage: Option<StageId>) -> Result<Vec<Writes>, Error> {
        let Some(stage) = stage else {
            return Ok(Vec::new());
        };
        let logs = self.chunk_logs.lock().expect("never poisoned");
        if !logs.contains_key(&stage) {
            return Ok(Vec::new());
        }
        let (mut logs, _) = self
            .chunk_sealed
            .wait_timeout_while(logs, CHUNK_SEAL_TIMEOUT, |logs| {
                logs.get(&stage).is_some_and(|log| !log.sealed)
            })
            .expect("never poisoned");
        match logs.remove(&stage) {
            Some(log) if log.sealed => Ok(log.chunks),
            Some(_) => Err(Error::ChunksUnsealed),
            // Dropped while waiting, by stages opened after it.
            None => Err(Error::ChunksUnsealed),
        }
    }

    /// Opens a stage for a block on `parent_hash`: [`Self::stage`] reads keys into it while
    /// the block executes, so building the block resolves them without reading them again.
    ///
    /// A `builder` stage, the payload builder's, replaces its earlier one on the same parent and
    /// is the one [`Self::build_unregistered`] builds with; others are passed to
    /// [`Self::build_staged`]. A stage on an unknown parent stays closed.
    pub fn open_stage(&self, parent_hash: B256, builder: bool) -> Result<StageId, Error> {
        let start = Instant::now();
        let id = StageId(self.next_stage.fetch_add(1, Ordering::Relaxed));
        if self.chunk_txs() > 0 {
            let mut logs = self.chunk_logs.lock().expect("never poisoned");
            // Stages whose block was never built, such as replaced payload jobs, are dropped.
            while logs.len() >= MAX_CHUNK_LOGS {
                let oldest = *logs.keys().min().expect("not empty");
                logs.remove(&oldest);
            }
            logs.insert(id, ChunkLog::default());
        }
        self.send(Command::OpenStage { id, parent_hash })?;
        if builder {
            self.builder_stages
                .lock()
                .expect("never poisoned")
                .insert(parent_hash, id);
        }
        self.record(start, || Call::OpenStage {
            stage: id.0,
            parent_hash,
            builder,
        });
        Ok(id)
    }

    /// Reads account keys `accounts` and slot keys `slots` into `stage`, then prefetches
    /// the rest of what building the block reads for them like [`Self::prefetch`], which is all
    /// it does once the stage is closed.
    pub fn stage(&self, stage: StageId, accounts: Vec<Key>, slots: Vec<Key>) -> Result<(), Error> {
        let start = Instant::now();
        let recorded = self
            .recorder
            .as_ref()
            .map(|_| (accounts.clone(), slots.clone()));
        let result = self.call(|reply| Command::Stage {
            stage,
            accounts,
            slots,
            reply,
        });
        if let Some((accounts, slots)) = recorded {
            self.record(start, || Call::Stage {
                stage: stage.0,
                accounts,
                slots,
            });
        }
        result
    }

    /// Records a call that started at `start` and returns now, when recording.
    fn record(&self, start: Instant, call: impl FnOnce() -> Call) {
        if let Some(recorder) = &self.recorder {
            recorder.record(start, call());
        }
    }

    /// Whether state reads are recorded.
    fn records_reads(&self) -> bool {
        self.recorder
            .as_ref()
            .is_some_and(|recorder| recorder.reads())
    }

    fn call<T: Send + 'static>(
        &self,
        command: impl FnOnce(Reply<T>) -> Command,
    ) -> Result<T, Error> {
        let (tx, rx) = mpsc::channel();
        self.send(command(Box::new(move |result| {
            // The caller is blocked on `rx` below, so it is only gone if it panicked.
            if tx.send(result).is_err() {
                debug!("QMDB caller went away before its reply");
            }
        })))?;
        rx.recv().map_err(|_| Error::Stopped)?
    }

    fn send(&self, command: Command) -> Result<(), Error> {
        self.commands
            .unbounded_send(command)
            .map_err(|_| Error::Stopped)
    }
}

impl Drop for Store {
    fn drop(&mut self) {
        self.commands.close_channel();
        if let Some(thread) = self.thread.take()
            && thread.join().is_err()
        {
            error!("QMDB store thread panicked");
        }
    }
}

/// Reads the applied state on the calling thread, concurrently with one another and with every
/// command but the actor's applies, imports and rewinds, which they wait for and then see.
///
/// Execution and prewarming read through it, so it never waits on the actor's command queue.
struct Readers {
    /// The store thread's runtime, whose blocking pool serves reads that miss the page cache.
    runtime: tokio::runtime::Handle,
    accounts: Shared<AccountsDb>,
    slots: Shared<SlotsDb>,
}

impl Readers {
    fn read<D: Readable>(
        &self,
        db: &Shared<D>,
        name: &'static str,
        keys: &[Key],
    ) -> Result<Vec<Option<D::Value>>, Error> {
        // Reads the page cache serves complete on the calling thread, without waiting on the
        // lock, the runtime or another pool. Only a finalize's apply holds the lock exclusively.
        if let Ok(guard) = db.try_read()
            && let Some(db) = guard.as_ref()
            && let Some(values) = db.try_read_cached(keys)
        {
            return Ok(values);
        }
        // A rayon worker that waits on the database's pool runs other jobs of its own pool
        // meanwhile, such as a prewarming job that re-enters state the waiting one borrows:
        // such callers read on the runtime's blocking pool instead.
        if rayon::current_thread_index().is_some() {
            let (runtime, db, keys) = (self.runtime.clone(), db.clone(), keys.to_vec());
            let read = self
                .runtime
                .spawn_blocking(move || read_shared_db(&runtime, &db, name, &keys));
            return futures::executor::block_on(tokio::task::unconstrained(read))
                .map_err(|_| Error::Stopped)?;
        }
        read_shared_db(&self.runtime, db, name, keys)
    }
}

/// Reads `keys` from `db` on the calling thread, which must not be a rayon worker.
fn read_shared_db<D: Readable>(
    runtime: &tokio::runtime::Handle,
    db: &Shared<D>,
    name: &'static str,
    keys: &[Key],
) -> Result<Vec<Option<D::Value>>, Error> {
    let _runtime = runtime.enter();
    // Blocking here never returns to a calling tokio task's scheduler, so its budget could
    // never refill: once spent, the lock would stay pending, its wakeup deferred until then.
    futures::executor::block_on(tokio::task::unconstrained(async {
        let start = Instant::now();
        let db = db.read().await;
        metrics::histogram!("qmdb_state_read_lock_wait_seconds", "db" => name)
            .record(start.elapsed());
        match db.as_ref() {
            Some(db) => db.read_many(keys).await,
            None => Err(Error::Stopped),
        }
    }))
}

impl std::fmt::Debug for Readers {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Readers").finish_non_exhaustive()
    }
}

enum Command {
    Status {
        reply: Reply<Status>,
    },
    /// Sent by a finalize's sync task once the applied batches are durable.
    Synced {
        result: Result<(), Error>,
        records: Vec<Commit>,
        reply: Reply<()>,
    },
    SetBase {
        hash: B256,
        reply: Reply<()>,
    },
    Build {
        block: BlockRef,
        writes: Writes,
        stage: Option<StageId>,
        chunks: Vec<Writes>,
        reply: Reply<QmdbBatch>,
    },
    BuildUnregistered {
        number: u64,
        parent_hash: B256,
        writes: Writes,
        stage: Option<StageId>,
        chunks: Vec<Writes>,
        /// The caller's span, which the build's span joins so it shows in the caller's trace.
        span: Span,
        /// When the command was sent, to report how long it queued behind others.
        sent: Instant,
        reply: Reply<QmdbBatch>,
    },
    Register {
        hash: B256,
        batch: QmdbBatch,
        reply: Reply<()>,
    },
    Root {
        hash: B256,
        reply: Reply<Option<B256>>,
    },
    Pending {
        hash: B256,
        reply: Reply<Option<QmdbBatch>>,
    },
    Finalize {
        hash: B256,
        reply: Reply<()>,
    },
    Import {
        writes: Writes,
        end: Option<(u64, B256)>,
        reply: Reply<()>,
    },
    RewindTo {
        number: u64,
        reply: Reply<()>,
    },
    Prefetch {
        accounts: Vec<Key>,
        slots: Vec<Key>,
        reply: Reply<()>,
    },
    OpenStage {
        id: StageId,
        parent_hash: B256,
    },
    Stage {
        stage: StageId,
        accounts: Vec<Key>,
        slots: Vec<Key>,
        reply: Reply<()>,
    },
    Chunk {
        stage: StageId,
        index: usize,
        writes: Writes,
    },
}

/// Stages whose chunk logs are kept; older ones belong to blocks that were never built.
const MAX_CHUNK_LOGS: usize = 64;

/// How long a chunked build waits for its block's execution stream to end.
const CHUNK_SEAL_TIMEOUT: Duration = Duration::from_secs(10);

/// One stage's chunks, see [`Store::chunk`].
#[derive(Debug, Default)]
struct ChunkLog {
    chunks: Vec<Writes>,
    sealed: bool,
}

/// What building a block takes from its stage: the reads staged on its newest chunk, or on its
/// parent before any chunk, and the chunks merkleized so far, in order.
struct Taken {
    reads: Option<(StagedDb<ACCOUNT_LEN>, StagedDb<SLOT_LEN>)>,
    heads: Vec<(Batch<ACCOUNT_LEN>, Batch<SLOT_LEN>)>,
}

/// Identifies a block's stage, opened with [`Store::open_stage`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct StageId(u64);

/// One database's staged reads, and the read index of each key read.
struct StagedDb<const N: usize> {
    staged: Staged<Family, Sha256, Update<Key, FixedBytes<N>>, CHUNK, Rayon>,
    index: alloy_primitives::map::HashMap<Key, usize>,
    /// Floor-walk candidates already read ahead for this stage.
    floor_read: usize,
    /// The latest grafted-leaf speculation on the staged reads, which merkleize then hashes only
    /// the mispredicted chunks of.
    speculation: Option<PendingGraftSpeculation<Family, <Sha256 as Hasher>::Digest, Rayon, CHUNK>>,
    /// The staged keys when `speculation` started.
    speculated: usize,
}

impl<const N: usize> StagedDb<N> {
    fn new(staged: Staged<Family, Sha256, Update<Key, FixedBytes<N>>, CHUNK, Rayon>) -> Self {
        Self {
            staged,
            index: Default::default(),
            floor_read: 0,
            speculation: None,
            speculated: 0,
        }
    }
}

/// The staged reads of a block on `parent_hash`.
struct Stage {
    parent_hash: B256,
    /// The applied block when the stage opened on the applied state rather than on a batch:
    /// applying any block since invalidates its reads.
    on_applied: Option<Option<u64>>,
    /// `None` once reading into it failed.
    reads: Option<(StagedDb<ACCOUNT_LEN>, StagedDb<SLOT_LEN>)>,
    /// The parent's batches, `None` on the applied state.
    parent: Option<QmdbBatch>,
    /// The block's chunks merkleized so far, in order, each on the one before.
    heads: Vec<(Batch<ACCOUNT_LEN>, Batch<SLOT_LEN>)>,
}

type SharedStage = Arc<tokio::sync::Mutex<Stage>>;

struct Actor {
    context: Context,
    /// Shared by both databases and the commit journal.
    page_cache: CacheRef,
    /// Threads that merkleize and rebuild the indexes.
    threads: NonZeroUsize,
    /// Always `Some` between commands: applying and committing consume the databases. Reads
    /// share it; the actor locks it exclusively only to apply, import or rewind.
    accounts: Shared<AccountsDb>,
    /// Shared and locked like `accounts`.
    slots: Shared<SlotsDb>,
    /// Applied blocks in ascending order. Always `Some` between commands, like `accounts`.
    commits: Option<Commits>,
    applied: Option<u64>,
    base: Option<B256>,
    pending: HashMap<B256, QmdbBatch>,
    max_pending: usize,
    stages: BTreeMap<StageId, SharedStage>,
    /// Whether a finalize's sync is still running; finalizes, rewinds and imports wait for it.
    syncing: bool,
    /// Commands that arrived while a sync was running, in arrival order.
    deferred: std::collections::VecDeque<Command>,
}

impl Actor {
    async fn init(context: Context, config: &Config) -> Result<Self, Error> {
        let page_cache = CacheRef::new(PAGE_SIZE, config.page_cache_pages);
        let db_config = |name: &str| db_config(&context, config.threads, &page_cache, name);
        let (mut accounts, mut slots) = try_join!(
            AccountsDb::init(context.child("accounts"), db_config("accounts"), None),
            SlotsDb::init(context.child("slots"), db_config("slots"), None),
        )?;
        let mut commits =
            Commits::init(context.child("commits"), commits_config(page_cache.clone())).await?;
        let accounts_applied = applied_block(&accounts).await?;
        let slots_applied = applied_block(&slots).await?;
        let applied = accounts_applied.min(slots_applied);

        // A crash between applying blocks to the databases and recording them leaves the journal
        // behind them; one during a rewind leaves records above them.
        let sizes = (*accounts.bounds().end, *slots.bounds().end);
        let mut kept = commits.size();
        let mut latest = None;
        while kept > commits.bounds().start {
            let commit = Commit::decode(&commits.read(kept - 1).await?);
            if commit.accounts_size <= sizes.0
                && commit.slots_size <= sizes.1
                && applied.is_some_and(|applied| commit.number <= applied)
            {
                latest = Some(commit);
                break;
            }
            kept -= 1;
        }
        if kept < commits.size() {
            drop(commits);
            commits = Commits::init_at_most(
                context.child("commits"),
                commits_config(page_cache.clone()),
                kept,
            )
            .await?;
        }

        // A crash between committing the two databases leaves one a block ahead.
        let mut applied = applied;
        if accounts_applied != slots_applied {
            let Some(commit) = latest else {
                return Err(Error::OutOfStep {
                    accounts: accounts_applied,
                    slots: slots_applied,
                });
            };
            warn!(
                accounts = ?accounts_applied,
                slots = ?slots_applied,
                to = commit.number,
                "QMDB databases are out of step, rewinding both to the latest recorded block"
            );
            (accounts, slots) = try_join!(
                rewind_db(
                    accounts,
                    commit.accounts_size,
                    context.child("accounts"),
                    db_config("accounts")
                ),
                rewind_db(
                    slots,
                    commit.slots_size,
                    context.child("slots"),
                    db_config("slots")
                ),
            )?;
            applied = Some(commit.number);
        }

        let sizes = (*accounts.bounds().end, *slots.bounds().end);
        let base = latest
            .filter(|commit| {
                Some(commit.number) == applied && (commit.accounts_size, commit.slots_size) == sizes
            })
            .map(|commit| commit.hash);

        Ok(Self {
            context,
            page_cache,
            threads: config.threads,
            accounts: Arc::new(RwLock::new(Some(accounts))),
            slots: Arc::new(RwLock::new(Some(slots))),
            commits: Some(commits),
            applied,
            base,
            pending: HashMap::new(),
            max_pending: config.max_pending.get(),
            stages: BTreeMap::new(),
            syncing: false,
            deferred: std::collections::VecDeque::new(),
        })
    }

    async fn run(
        mut self,
        mut commands: async_mpsc::UnboundedReceiver<Command>,
        finalized_tx: async_mpsc::UnboundedSender<Command>,
    ) {
        loop {
            let command = match (!self.syncing).then(|| self.deferred.pop_front()).flatten() {
                Some(command) => command,
                None => match commands.next().await {
                    Some(command) => command,
                    None => break,
                },
            };
            if self.syncing
                && matches!(
                    command,
                    Command::Finalize { .. } | Command::RewindTo { .. } | Command::Import { .. }
                )
            {
                self.deferred.push_back(command);
                continue;
            }
            match command {
                Command::Synced {
                    result,
                    records,
                    reply,
                } => {
                    self.syncing = false;
                    let result = match result {
                        Ok(()) => self.record(records).await,
                        Err(err) => Err(err),
                    };
                    reply(result);
                }
                Command::Status { reply } => reply(Ok(self.status())),
                Command::SetBase { hash, reply } => {
                    self.base = Some(hash);
                    reply(Ok(()));
                }
                Command::Build {
                    block,
                    writes,
                    stage,
                    chunks,
                    reply,
                } => {
                    let taken = self.take_stage(stage, block.parent_hash).await;
                    reply(self.build(block, writes, taken, chunks).await)
                }
                Command::BuildUnregistered {
                    number,
                    parent_hash,
                    writes,
                    stage,
                    chunks,
                    span,
                    sent,
                    reply,
                } => {
                    let span = debug_span!(
                        parent: &span,
                        "qmdb_build_unregistered",
                        number,
                        queue_us = sent.elapsed().as_micros() as u64,
                        staged = tracing::field::Empty,
                    );
                    let taken = self.take_stage(stage, parent_hash).await;
                    span.record("staged", taken.as_ref().is_some_and(|t| t.reads.is_some()));
                    reply(
                        self.merkleize(number, parent_hash, writes, taken, chunks)
                            .instrument(span)
                            .await,
                    )
                }
                Command::Register { hash, batch, reply } => reply(self.register(hash, batch)),
                Command::Root { hash, reply } => reply(Ok(self.root(hash))),
                Command::Pending { hash, reply } => reply(Ok(self.pending.get(&hash).cloned())),
                Command::Finalize { hash, reply } => match self.finalize(hash).await {
                    Ok(None) => reply(Ok(())),
                    Ok(Some((records, syncs))) => {
                        // The applied state is visible to builds now; only the reply waits for
                        // it to be durable, so builds queued behind this finalize go first.
                        self.syncing = true;
                        let tx = finalized_tx.clone();
                        self.context
                            .child("finalize_sync")
                            .spawn(move |_| async move {
                                let syncing = Instant::now();
                                let result = syncs.await.map(|_| ()).map_err(Error::from);
                                metrics::histogram!("qmdb_state_finalize_sync_seconds")
                                    .record(syncing.elapsed());
                                if let Err(async_mpsc::TrySendError { .. }) =
                                    tx.unbounded_send(Command::Synced {
                                        result,
                                        records,
                                        reply,
                                    })
                                {
                                    debug!("QMDB store stopped before a finalize synced");
                                }
                            });
                    }
                    Err(err) => reply(Err(err)),
                },
                Command::Import { writes, end, reply } => reply(self.import(writes, end).await),
                Command::RewindTo { number, reply } => reply(self.rewind_to(number).await),
                Command::Prefetch {
                    accounts,
                    slots,
                    reply,
                } => self.spawn_prefetch(accounts, slots, reply),
                Command::OpenStage { id, parent_hash } => {
                    if let Err(err) = self.open_stage(id, parent_hash).await {
                        debug!(%err, %parent_hash, "failed opening a QMDB stage");
                    }
                }
                Command::Stage {
                    stage,
                    accounts,
                    slots,
                    reply,
                } => match self.stages.get(&stage) {
                    Some(stage) => self.spawn_stage(stage.clone(), accounts, slots, reply),
                    None => self.spawn_prefetch(accounts, slots, reply),
                },
                Command::Chunk {
                    stage,
                    index,
                    writes,
                } => {
                    if let Some(stage) = self.stages.get(&stage) {
                        self.spawn_chunk(stage.clone(), index, writes);
                    }
                }
            }
        }
        if let Some(db) = self.accounts.write().await.take()
            && let Err(err) = db.sync().await
        {
            error!(%err, "failed syncing the QMDB accounts on shutdown");
        }
        if let Some(db) = self.slots.write().await.take()
            && let Err(err) = db.sync().await
        {
            error!(%err, "failed syncing the QMDB slots on shutdown");
        }
        if let Some(commits) = self.commits.take()
            && let Err(err) = commits.sync().await
        {
            error!(%err, "failed syncing the QMDB commit journal on shutdown");
        }
    }

    fn accounts(&self) -> RwLockReadGuard<'_, AccountsDb> {
        read_shared(&self.accounts)
    }

    fn slots(&self) -> RwLockReadGuard<'_, SlotsDb> {
        read_shared(&self.slots)
    }

    /// Serves a prefetch on its own task, so it runs concurrently with other commands.
    fn spawn_prefetch(&self, accounts: Vec<Key>, slots: Vec<Key>, reply: Reply<()>) {
        let (accounts_db, slots_db) = (self.accounts.clone(), self.slots.clone());
        self.context.child("prefetch").spawn(move |_| async move {
            // Lock in the order finalize takes its write locks, accounts then slots: holding
            // slots while waiting for accounts deadlocks against a finalize that holds accounts.
            let accounts_db = accounts_db.read().await;
            let slots_db = slots_db.read().await;
            reply(match (accounts_db.as_ref(), slots_db.as_ref()) {
                (Some(accounts_db), Some(slots_db)) => try_join!(
                    async { Ok::<_, Error>(accounts_db.get_many(&accounts).await.map(drop)?) },
                    async { Ok::<_, Error>(slots_db.get_many(&slots).await.map(drop)?) },
                )
                .map(|_| ()),
                _ => Err(Error::Stopped),
            });
        });
    }

    /// Opens stage `id` on block `parent_hash`'s batches, or on the applied state, dropping the
    /// oldest stage past [`MAX_STAGES`]. Leaves it closed when the parent is unknown.
    async fn open_stage(&mut self, id: StageId, parent_hash: B256) -> Result<(), Error> {
        let parent = if self.base == Some(parent_hash) {
            None
        } else {
            let Some(parent) = self.pending.get(&parent_hash) else {
                return Ok(());
            };
            Some(parent)
        };
        let (accounts_db, slots_db) = (self.accounts(), self.slots());
        let accounts = match parent {
            Some(parent) => parent.accounts.new_batch::<Sha256>(),
            None => accounts_db.new_batch(),
        };
        let slots = match parent {
            Some(parent) => parent.slots.new_batch::<Sha256>(),
            None => slots_db.new_batch(),
        };
        let ((accounts, _), (slots, _)) = try_join!(
            async { Ok::<_, Error>(accounts.stage(&[] as &[Key], &*accounts_db).await?) },
            async { Ok::<_, Error>(slots.stage(&[] as &[Key], &*slots_db).await?) },
        )?;
        drop((accounts_db, slots_db));
        while self.stages.len() >= MAX_STAGES {
            self.stages.pop_first();
        }
        let parent_batch = parent.cloned();
        let stage = Stage {
            parent_hash,
            parent: parent_batch,
            heads: Vec::new(),
            on_applied: parent.is_none().then_some(self.applied),
            reads: Some((
                StagedDb {
                    staged: accounts,
                    index: Default::default(),
                    floor_read: 0,
                    speculation: None,
                    speculated: 0,
                },
                StagedDb {
                    staged: slots,
                    index: Default::default(),
                    floor_read: 0,
                    speculation: None,
                    speculated: 0,
                },
            )),
        };
        self.stages
            .insert(id, Arc::new(tokio::sync::Mutex::new(stage)));
        Ok(())
    }

    /// Closes stage `id` and returns its reads when they still hold for a block on
    /// `parent_hash`, after waiting for a read into them that is still running.
    ///
    /// The block's execution streams its last keys into the stage while the block finishes, so
    /// a read is often still running when the block's batch is built. Waiting for it costs at
    /// most that read, while building without the stage resolves every key again.
    async fn take_stage(&mut self, id: Option<StageId>, parent_hash: B256) -> Option<Taken> {
        let stage = self.stages.remove(&id?)?;
        // The stage's reader locks the stage before the databases, and nothing here holds a
        // database lock, so this cannot deadlock with it.
        let mut stage = stage.lock().await;
        let holds = stage.parent_hash == parent_hash
            && match stage.on_applied {
                Some(applied) => applied == self.applied && self.base == Some(parent_hash),
                // A batch's reads hold once its ancestors, or it, are applied.
                None => self.pending.contains_key(&parent_hash) || self.base == Some(parent_hash),
            };
        holds.then(|| Taken {
            reads: stage.reads.take(),
            heads: std::mem::take(&mut stage.heads),
        })
    }

    /// Merkleizes chunk `index` of `stage`'s block on its previous chunk, with the reads
    /// staged since, on its own task, then stages further reads on it. Skips a chunk whose
    /// predecessor is missing; building the block merkleizes it then.
    fn spawn_chunk(&self, stage: SharedStage, index: usize, writes: Writes) {
        let (accounts_db, slots_db) = (self.accounts.clone(), self.slots.clone());
        self.context.child("chunk").spawn(move |_| async move {
            // Take what the chunk builds on, then release the stage while it merkleizes, so
            // staging reads and the block's build never wait on it. Reads arriving meanwhile
            // only prefetch.
            let (accounts_parent, slots_parent, reads) = {
                let mut stage = stage.lock().await;
                if stage.heads.len() != index {
                    return;
                }
                let (accounts_parent, slots_parent) = match stage.heads.last() {
                    Some((accounts, slots)) => (Some(accounts.clone()), Some(slots.clone())),
                    None => (
                        stage.parent.as_ref().map(|parent| parent.accounts.clone()),
                        stage.parent.as_ref().map(|parent| parent.slots.clone()),
                    ),
                };
                (accounts_parent, slots_parent, stage.reads.take())
            };
            // The databases, released before the stage is locked again: a staging read holds the
            // stage while it waits for the databases.
            let (accounts, slots, fresh) = {
                let accounts_guard = accounts_db.read().await;
                let slots_guard = slots_db.read().await;
                let (Some(accounts_db), Some(slots_db)) =
                    (accounts_guard.as_ref(), slots_guard.as_ref())
                else {
                    return;
                };
                let (accounts_reads, slots_reads) = reads.unzip();
                let started = Instant::now();
                let merkleized = try_join!(
                    merkleize_db(
                        accounts_db,
                        accounts_parent.as_ref(),
                        accounts_reads,
                        writes.accounts,
                        None
                    ),
                    merkleize_db(
                        slots_db,
                        slots_parent.as_ref(),
                        slots_reads,
                        writes.slots,
                        None
                    ),
                );
                let (accounts, slots) = match merkleized {
                    Ok(heads) => heads,
                    Err(err) => {
                        debug!(%err, index, "failed merkleizing a QMDB chunk");
                        return;
                    }
                };
                metrics::histogram!("qmdb_state_chunk_seconds").record(started.elapsed());
                let fresh = try_join!(
                    async {
                        Ok::<_, Error>(
                            accounts
                                .new_batch::<Sha256>()
                                .stage(&[] as &[Key], accounts_db)
                                .await?,
                        )
                    },
                    async {
                        Ok::<_, Error>(
                            slots
                                .new_batch::<Sha256>()
                                .stage(&[] as &[Key], slots_db)
                                .await?,
                        )
                    },
                );
                (accounts, slots, fresh)
            };
            let mut stage = stage.lock().await;
            if stage.heads.len() != index {
                return;
            }
            stage.reads = fresh
                .ok()
                .map(|((accounts, _), (slots, _))| (StagedDb::new(accounts), StagedDb::new(slots)));
            stage.heads.push((accounts, slots));
        });
    }

    /// Reads `accounts` and `slots` into `stage` on its own task, then prefetches what
    /// building the block reads for them, like [`Self::spawn_prefetch`].
    fn spawn_stage(
        &self,
        stage: SharedStage,
        accounts: Vec<Key>,
        slots: Vec<Key>,
        reply: Reply<()>,
    ) {
        let (accounts_db, slots_db) = (self.accounts.clone(), self.slots.clone());
        self.context.child("stage").spawn(move |_| async move {
            // The stage before the databases, which finalize never waits on with a database
            // locked, and the databases in finalize's order, like `spawn_prefetch`.
            let mut stage = stage.lock().await;
            let accounts_db = accounts_db.read().await;
            let slots_db = slots_db.read().await;
            let (Some(accounts_db), Some(slots_db)) = (accounts_db.as_ref(), slots_db.as_ref())
            else {
                return reply(Err(Error::Stopped));
            };
            let mut floor = (Vec::new(), Vec::new());
            if let Some((staged_accounts, staged_slots)) = stage.reads.take() {
                match try_join!(
                    stage_db(accounts_db, staged_accounts, &accounts),
                    stage_db(slots_db, staged_slots, &slots),
                ) {
                    Ok(((accounts, accounts_floor), (slots, slots_floor))) => {
                        stage.reads = Some((accounts, slots));
                        floor = (accounts_floor, slots_floor);
                    }
                    Err(err) => debug!(%err, "failed staging QMDB reads"),
                }
            }
            drop(stage);
            reply(
                try_join!(
                    async { Ok::<_, Error>(accounts_db.get_many(&accounts).await.map(drop)?) },
                    async { Ok::<_, Error>(slots_db.get_many(&slots).await.map(drop)?) },
                )
                .map(|_| ()),
            );
            // Read the floor walk's candidates after replying, so execution never waits on them.
            if let Err(err) = try_join!(
                accounts_db.prefetch_ops(&floor.0),
                slots_db.prefetch_ops(&floor.1),
            ) {
                debug!(%err, "failed reading QMDB floor candidates ahead");
            }
        });
    }

    fn applied_root(&self) -> B256 {
        layout::state_root(
            digest_to_b256(self.accounts().root()),
            digest_to_b256(self.slots().root()),
        )
    }

    fn status(&self) -> Status {
        Status {
            applied: self.applied,
            base: self.base,
            root: self.applied_root(),
            pending: self.pending.len(),
        }
    }

    fn root(&self, hash: B256) -> Option<B256> {
        if self.base == Some(hash) {
            return Some(self.applied_root());
        }
        self.pending.get(&hash).map(QmdbBatch::root)
    }

    async fn build(
        &mut self,
        block: BlockRef,
        writes: Writes,
        taken: Option<Taken>,
        chunks: Vec<Writes>,
    ) -> Result<QmdbBatch, Error> {
        let batch = self
            .merkleize(block.number, block.parent_hash, writes, taken, chunks)
            .await
            .map_err(|err| match err {
                Error::UnknownParent {
                    number,
                    parent_hash,
                    ..
                } => Error::UnknownParent {
                    number,
                    hash: block.hash,
                    parent_hash,
                },
                err => err,
            })?;
        self.register(block.hash, batch.clone())?;
        Ok(batch)
    }

    /// Merkleizes block `number`'s `writes` on its parent's batches, or on the applied state,
    /// resolving the keys `reads` staged on the same parent from it.
    async fn merkleize(
        &self,
        number: u64,
        parent_hash: B256,
        writes: Writes,
        taken: Option<Taken>,
        chunks: Vec<Writes>,
    ) -> Result<QmdbBatch, Error> {
        let base = self.base.ok_or(Error::NoBase)?;
        if let Some(applied) = self.applied
            && number <= applied
        {
            return Err(Error::AlreadyApplied { number, applied });
        }
        let parent = if parent_hash == base {
            None
        } else {
            Some(self.pending.get(&parent_hash).ok_or(Error::UnknownParent {
                number,
                hash: B256::ZERO,
                parent_hash,
            })?)
        };
        let (accounts_db, slots_db) = (self.accounts(), self.slots());
        let (mut reads, mut heads) = match taken {
            Some(Taken { reads, heads }) => (reads, heads),
            None => (None, Vec::new()),
        };
        if !chunks.is_empty() {
            // Reads hold only when staged on the newest chunk, after every chunk merkleized.
            if heads.len() > chunks.len() {
                heads.clear();
            }
            if heads.len() != chunks.len() {
                reads = None;
            }
            for chunk in &chunks[heads.len()..] {
                let (accounts_parent, slots_parent) = match heads.last() {
                    Some((accounts, slots)) => (Some(accounts), Some(slots)),
                    None => (
                        parent.map(|parent| &parent.accounts),
                        parent.map(|parent| &parent.slots),
                    ),
                };
                let head = try_join!(
                    merkleize_db(
                        &accounts_db,
                        accounts_parent,
                        None,
                        chunk.accounts.clone(),
                        None
                    ),
                    merkleize_db(&slots_db, slots_parent, None, chunk.slots.clone(), None),
                )?;
                heads.push(head);
            }
        }
        let writes = if chunks.is_empty() {
            writes
        } else {
            let (accounts, slots) = try_join!(
                reconcile(
                    &accounts_db,
                    parent.map(|parent| &parent.accounts),
                    chunks.iter().map(|chunk| &chunk.accounts),
                    writes.accounts,
                ),
                reconcile(
                    &slots_db,
                    parent.map(|parent| &parent.slots),
                    chunks.iter().map(|chunk| &chunk.slots),
                    writes.slots,
                ),
            )?;
            Writes { accounts, slots }
        };
        let (accounts_on, slots_on) = match heads.last() {
            Some((accounts, slots)) => (Some(accounts), Some(slots)),
            None => (
                parent.map(|parent| &parent.accounts),
                parent.map(|parent| &parent.slots),
            ),
        };
        let (staged_accounts, staged_slots) = reads.unzip();
        let (accounts, slots) = try_join!(
            merkleize_db(
                &accounts_db,
                accounts_on,
                staged_accounts,
                writes.accounts,
                Some(number),
            ),
            merkleize_db(
                &slots_db,
                slots_on,
                staged_slots,
                writes.slots,
                Some(number)
            ),
        )?;
        Ok(QmdbBatch {
            number,
            parent_hash,
            accounts,
            slots,
            chunks: Arc::new(heads),
        })
    }

    fn register(&mut self, hash: B256, batch: QmdbBatch) -> Result<(), Error> {
        if !self.pending.contains_key(&hash) && self.pending.len() >= self.max_pending {
            return Err(Error::TooManyPending(self.pending.len()));
        }
        self.pending.insert(hash, batch);
        Ok(())
    }

    /// Applies the batches up to block `hash` and makes the applied state current, returning
    /// the commit records and the sync that makes them durable, or `None` when `hash` is already
    /// applied.
    async fn finalize(&mut self, hash: B256) -> Result<Option<(Vec<Commit>, FinalizeSync)>, Error> {
        if self.base == Some(hash) {
            return Ok(None);
        }
        let pending = self.pending.get(&hash).ok_or(Error::UnknownBlock(hash))?;
        let (number, accounts_batch, slots_batch) = (
            pending.number,
            pending.accounts.clone(),
            pending.slots.clone(),
        );
        // Applying a batch applies its unapplied ancestors too: record each of them.
        let mut applied = Vec::new();
        let mut next = Some((hash, pending));
        while let Some((hash, pending)) = next {
            applied.push(Commit {
                number: pending.number,
                hash,
                accounts_size: *pending.accounts.bounds().tip.size,
                slots_size: *pending.slots.bounds().tip.size,
            });
            next = if Some(pending.parent_hash) == self.base {
                None
            } else {
                self.pending
                    .get(&pending.parent_hash)
                    .map(|parent| (pending.parent_hash, parent))
            };
        }
        let (mut accounts_lock, mut slots_lock) = (
            self.accounts.clone().write_owned().await,
            self.slots.clone().write_owned().await,
        );
        let locked = Instant::now();
        let accounts = accounts_lock.take().expect("restored after every command");
        let slots = slots_lock.take().expect("restored after every command");
        // Applying consumes the databases: on failure they are gone and the store must be
        // reopened, so every later command fails until then.
        let ((accounts, accounts_sync), (slots, slots_sync)) = try_join!(
            apply_db_start_sync(accounts, accounts_batch),
            apply_db_start_sync(slots, slots_batch),
        )?;
        *accounts_lock = Some(accounts);
        *slots_lock = Some(slots);
        drop((accounts_lock, slots_lock));
        metrics::histogram!("qmdb_state_finalize_lock_held_seconds").record(locked.elapsed());
        // Readers and builds see the applied state while it persists: only the commit journal,
        // which reopening trusts, waits until it is durable, recorded once the sync ends.
        self.applied = Some(number);
        self.base = Some(hash);
        let syncs: FinalizeSync = Box::pin(async move { try_join!(accounts_sync, slots_sync) });

        let descends = |mut hash: B256, pending: &HashMap<B256, QmdbBatch>| loop {
            if hash == self.base.expect("set above") {
                return true;
            }
            match pending.get(&hash) {
                Some(entry) => hash = entry.parent_hash,
                None => return false,
            }
        };
        let keep: Vec<B256> = self
            .pending
            .iter()
            .filter(|(_, entry)| {
                entry.number > number && descends(entry.parent_hash, &self.pending)
            })
            .map(|(hash, _)| *hash)
            .collect();
        self.pending.retain(|hash, _| keep.contains(hash));
        // Applying moved the committed state under every open stage: look up their reads again
        // while their blocks still execute.
        for stage in self.stages.values() {
            self.spawn_stage(stage.clone(), Vec::new(), Vec::new(), Box::new(|_| {}));
        }
        applied.reverse();
        Ok(Some((applied, syncs)))
    }

    async fn import(&mut self, writes: Writes, end: Option<(u64, B256)>) -> Result<(), Error> {
        if let Some(applied) = self.applied {
            return Err(Error::NotEmpty(applied));
        }
        let number = end.map(|(number, _)| number);
        // A database without writes in a chunk only takes the final, committing batch.
        let (accounts_batch, slots_batch) = try_join!(
            async {
                match writes.accounts.is_empty() && end.is_none() {
                    true => Ok(None),
                    false => merkleize_db(&self.accounts(), None, None, writes.accounts, number)
                        .await
                        .map(Some),
                }
            },
            async {
                match writes.slots.is_empty() && end.is_none() {
                    true => Ok(None),
                    false => merkleize_db(&self.slots(), None, None, writes.slots, number)
                        .await
                        .map(Some),
                }
            },
        )?;
        let (mut accounts_lock, mut slots_lock) = (
            self.accounts.clone().write_owned().await,
            self.slots.clone().write_owned().await,
        );
        let accounts = accounts_lock.take().expect("restored after every command");
        let slots = slots_lock.take().expect("restored after every command");
        // Committing every chunk flushes the Merkle nodes the chunk added out of memory, which
        // otherwise stay resident until the import ends: about 64 bytes per imported key.
        let (accounts, slots) = try_join!(
            async {
                match accounts_batch {
                    Some(batch) => apply_db(accounts, batch).await,
                    None => Ok(accounts),
                }
            },
            async {
                match slots_batch {
                    Some(batch) => apply_db(slots, batch).await,
                    None => Ok(slots),
                }
            },
        )?;
        let Some((number, hash)) = end else {
            *accounts_lock = Some(accounts);
            *slots_lock = Some(slots);
            return Ok(());
        };
        let (accounts, slots) = try_join!(accounts.sync(), slots.sync())?;
        let commit = Commit {
            number,
            hash,
            accounts_size: *accounts.bounds().end,
            slots_size: *slots.bounds().end,
        };
        *accounts_lock = Some(accounts);
        *slots_lock = Some(slots);
        drop((accounts_lock, slots_lock));
        self.applied = Some(number);
        self.base = Some(hash);
        self.record([commit]).await
    }

    async fn rewind_to(&mut self, number: u64) -> Result<(), Error> {
        if self.applied == Some(number) {
            return Ok(());
        }
        let (position, commit) = self
            .find_commit(number)
            .await?
            .ok_or(Error::UnknownCommit(number))?;
        // Batches built on the current state cannot apply to the rewound one.
        self.pending.clear();
        let (mut accounts_lock, mut slots_lock) = (
            self.accounts.clone().write_owned().await,
            self.slots.clone().write_owned().await,
        );
        let accounts = accounts_lock.take().expect("restored after every command");
        let slots = slots_lock.take().expect("restored after every command");
        // Like applying, a failed rewind consumes the databases until the store is reopened.
        let (accounts, slots) = try_join!(
            rewind_db(
                accounts,
                commit.accounts_size,
                self.context.child("accounts"),
                db_config(&self.context, self.threads, &self.page_cache, "accounts"),
            ),
            rewind_db(
                slots,
                commit.slots_size,
                self.context.child("slots"),
                db_config(&self.context, self.threads, &self.page_cache, "slots"),
            ),
        )?;
        *accounts_lock = Some(accounts);
        *slots_lock = Some(slots);
        drop((accounts_lock, slots_lock));
        self.applied = Some(commit.number);
        self.base = Some(commit.hash);
        let commits = self.commits.take().expect("restored after every command");
        drop(commits);
        self.commits = Some(
            Commits::init_at_most(
                self.context.child("commits"),
                commits_config(self.page_cache.clone()),
                position + 1,
            )
            .await?,
        );
        Ok(())
    }

    /// Finds the record of block `number` and its position in the commit journal.
    async fn find_commit(&self, number: u64) -> Result<Option<(u64, Commit)>, Error> {
        let commits = self.commits.as_ref().expect("restored after every command");
        // Records are in ascending block order.
        let (mut low, mut high) = (commits.bounds().start, commits.size());
        while low < high {
            let middle = low + (high - low) / 2;
            let commit = Commit::decode(&commits.read(middle).await?);
            match commit.number.cmp(&number) {
                std::cmp::Ordering::Less => low = middle + 1,
                std::cmp::Ordering::Greater => high = middle,
                std::cmp::Ordering::Equal => return Ok(Some((middle, commit))),
            }
        }
        Ok(None)
    }

    /// Appends `records` to the commit journal and makes them durable.
    async fn record(&mut self, records: impl IntoIterator<Item = Commit>) -> Result<(), Error> {
        let mut commits = self.commits.take().expect("restored after every command");
        for record in records {
            (commits, _) = commits.append(&record.encode()).await?;
        }
        self.commits = Some(commits.commit().await?);
        Ok(())
    }
}

/// Returns the block a database's last commit ended at, `None` before the import.
async fn applied_block<const N: usize, const P: usize>(
    db: &Db<N, P>,
) -> Result<Option<u64>, Error> {
    Ok(db
        .get_metadata()
        .await?
        .as_ref()
        .map(layout::decode_block_metadata))
}

/// Returns the writes that take a chunked block's chain from its chunks' values to the block's
/// state: `writes`, the block's net changes, less those the chunks already left in place, plus
/// the pre-block value of every key the chunks changed that the block leaves unchanged, read on
/// `parent` or the applied state. Sorted by key.
async fn reconcile<'a, const N: usize, const P: usize>(
    db: &Db<N, P>,
    parent: Option<&Batch<N>>,
    chunks: impl Iterator<Item = &'a Vec<Write<FixedBytes<N>>>>,
    writes: Vec<Write<FixedBytes<N>>>,
) -> Result<Vec<Write<FixedBytes<N>>>, Error> {
    let mut chunked: HashMap<Key, Option<FixedBytes<N>>> = HashMap::new();
    for chunk in chunks {
        for write in chunk {
            chunked.insert(write.key.clone(), write.value.clone());
        }
    }
    let mut tail = Vec::with_capacity(writes.len());
    for write in writes {
        match chunked.remove(&write.key) {
            Some(value) if value == write.value => {}
            _ => tail.push(write),
        }
    }
    if !chunked.is_empty() {
        let keys: Vec<Key> = chunked.keys().cloned().collect();
        let originals = match parent {
            Some(parent) => parent.new_batch::<Sha256>().get_many(&keys, db).await?,
            None => db.get_many(&keys).await?,
        };
        for (key, original) in keys.into_iter().zip(originals) {
            if chunked.get(&key) != Some(&original) {
                tail.push(Write {
                    key,
                    value: original,
                });
            }
        }
        tail.sort_unstable_by(|a, b| a.key.cmp(&b.key));
    }
    Ok(tail)
}

/// Merkleizes `writes` on `parent`, or on the database's applied state, committing to block
/// `number` as metadata when given.
///
/// With `staged`, read on the same parent, the keys it read are not resolved again.
async fn merkleize_db<const N: usize, const P: usize>(
    db: &Db<N, P>,
    parent: Option<&Batch<N>>,
    staged: Option<StagedDb<N>>,
    writes: Vec<Write<FixedBytes<N>>>,
    number: Option<u64>,
) -> Result<Batch<N>, Error> {
    if let Some(StagedDb {
        staged,
        index,
        speculation,
        ..
    }) = staged
    {
        let staged = match speculation {
            Some(speculation) => staged.with_graft_speculation(speculation),
            None => staged,
        };
        let mut slots: Vec<Slot<FixedBytes<N>>> = std::iter::repeat_with(|| Slot::Keep)
            .take(staged.len())
            .collect();
        let mut unstaged = Vec::new();
        for write in writes {
            match index.get(&write.key) {
                Some(&slot) if slot < slots.len() => {
                    slots[slot] = match write.value {
                        Some(value) => Slot::Put(value),
                        None => Slot::Delete,
                    };
                }
                _ => unstaged.push((write.key, write.value)),
            }
        }
        return Ok(staged
            .with_metadata(number.map(layout::block_metadata::<N>))
            .merkleize(slots, unstaged, db)
            .await?);
    }
    let mut batch = match parent {
        Some(parent) => parent.new_batch::<Sha256>(),
        None => db.new_batch(),
    };
    for write in writes {
        batch = batch.write(write.key, write.value);
    }
    Ok(batch
        .with_metadata(number.map(layout::block_metadata::<N>))
        .merkleize(db)
        .await?)
}

/// Reads the keys of `keys` that `staged` has not read yet into it.
async fn stage_db<const N: usize, const P: usize>(
    db: &Db<N, P>,
    staged: StagedDb<N>,
    keys: &[Key],
) -> Result<(StagedDb<N>, Vec<u64>), Error> {
    let StagedDb {
        staged,
        mut index,
        mut floor_read,
        mut speculation,
        mut speculated,
    } = staged;
    let mut new = Vec::new();
    for key in keys {
        if !index.contains_key(key) {
            index.insert(key.clone(), usize::MAX);
            new.push(key);
        }
    }
    if new.is_empty() {
        return Ok((
            StagedDb {
                staged,
                index,
                floor_read,
                speculation,
                speculated,
            },
            Vec::new(),
        ));
    }
    let (staged, range, values) = staged.expand(&new, db).await?;
    // Creating a key rewrites its predecessor, whose operation merkleize then reads: read it now,
    // while the block executes, so building the block finds it cached.
    if *WARM_PREDECESSORS {
        let spans = new
            .iter()
            .zip(&values)
            .filter(|(_, value)| value.is_none())
            .map(|(key, _)| db.get_span(key));
        futures::future::try_join_all(spans).await?;
    }
    for (key, slot) in new.into_iter().zip(range) {
        index.insert(key.clone(), slot);
    }
    // The floor walk moves about one active operation per key the block writes: read the
    // candidates for every staged key now, only those past what earlier reads covered.
    // The floor walk moves about one active operation per key the block writes: find the
    // candidates for every staged key now, past what earlier calls found, for the caller to read
    // once it has replied.
    let floor_target = index.len().saturating_mul(*FLOOR_PREFETCH);
    let mut floor = Vec::new();
    if floor_target > floor_read {
        floor = staged.floor_candidates(floor_read, floor_target - floor_read);
        floor_read = floor_target;
    }
    // Hash the grafted leaves the staged writes will change while the block still executes,
    // extending the previous speculation once it finished and enough keys have arrived since.
    if *GRAFT_SPECULATION && index.len() >= speculated + SPECULATION_MIN_KEYS.max(speculated / 8) {
        let previous = match speculation.take().map(PendingGraftSpeculation::try_resolve) {
            None => Some(None),
            Some(Ok(done)) => Some(Some(done)),
            Some(Err(running)) => {
                speculation = Some(running);
                None
            }
        };
        if let Some(previous) = previous {
            speculation = Some(staged.speculate_grafts(db, previous));
            speculated = index.len();
        }
    }
    Ok((
        StagedDb {
            staged,
            index,
            floor_read,
            speculation,
            speculated,
        },
        floor,
    ))
}

/// Applies `batch` to `db` and commits it, which also flushes its Merkle nodes out of memory.
async fn apply_db<const N: usize, const P: usize>(
    db: Db<N, P>,
    batch: Batch<N>,
) -> Result<Db<N, P>, Error> {
    let db = db.apply_batch(batch).await?;
    Ok(db.commit().await?)
}

/// Applies `batch` to `db` and starts persisting it: awaiting the handle makes it as durable
/// as [`apply_db`]'s commit, without holding the database meanwhile.
async fn apply_db_start_sync<const N: usize, const P: usize>(
    db: Db<N, P>,
    batch: Batch<N>,
) -> Result<(Db<N, P>, commonware_runtime::Handle<()>), Error> {
    let db = db.apply_batch(batch).await?;
    Ok(db.start_sync().await?)
}

/// Locks `shared` for reading from the actor, which never waits: only the actor writes, and
/// never while it reads.
fn read_shared<D>(shared: &Shared<D>) -> RwLockReadGuard<'_, D> {
    RwLockReadGuard::map(
        shared
            .try_read()
            .expect("only the actor writes the databases, never while it reads them"),
        |db| db.as_ref().expect("restored after every command"),
    )
}

/// A database whose applied state [`Readers::read`] reads.
trait Readable: Send + Sync + 'static {
    type Value: Send + 'static;

    fn read_many(
        &self,
        keys: &[Key],
    ) -> impl Future<Output = Result<Vec<Option<Self::Value>>, Error>> + Send;

    /// Reads `keys` from the page cache on the calling thread, or `None` if any misses.
    fn try_read_cached(&self, keys: &[Key]) -> Option<Vec<Option<Self::Value>>>;
}

impl<const N: usize, const P: usize> Readable for Db<N, P> {
    type Value = FixedBytes<N>;

    async fn read_many(&self, keys: &[Key]) -> Result<Vec<Option<FixedBytes<N>>>, Error> {
        let keys: Vec<&Key> = keys.iter().collect();
        Ok(self.get_many(&keys).await?)
    }

    fn try_read_cached(&self, keys: &[Key]) -> Option<Vec<Option<FixedBytes<N>>>> {
        self.try_get_many_cached(keys)
    }
}

/// Checks that `directory` holds no store or one of [FORMAT], and records [FORMAT] in a new one
/// when `create` is set.
fn check_format(directory: &std::path::Path, create: bool) -> Result<(), Error> {
    let path = directory.join(FORMAT_FILE);
    match std::fs::read_to_string(&path) {
        Ok(found) if found.trim() == FORMAT.to_string() => Ok(()),
        Ok(found) => Err(Error::Format {
            found: Some(found.trim().to_owned()),
        }),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            let holds_files = match std::fs::read_dir(directory) {
                Ok(mut entries) => entries.next().is_some(),
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => false,
                Err(err) => return Err(err.into()),
            };
            if holds_files {
                return Err(Error::Format { found: None });
            }
            if create {
                std::fs::create_dir_all(directory)?;
                std::fs::write(&path, format!("{FORMAT}\n"))?;
            }
            Ok(())
        }
        Err(err) => Err(err.into()),
    }
}

/// Returns the configuration of the commit journal.
fn commits_config(page_cache: CacheRef) -> JournalConfig {
    JournalConfig {
        partition: "state-commits".into(),
        items_per_blob: COMMITS_PER_BLOB,
        page_cache,
        write_buffer: COMMITS_WRITE_BUFFER,
        replay_buffer: IO_BUFFER,
    }
}

/// Rewinds `db` to `size` operations and commits the rewind.
///
/// Reopening the database with at most `size` operations discards the later ones durably.
async fn rewind_db<const N: usize, const P: usize>(
    db: Db<N, P>,
    size: u64,
    context: Context,
    config: DbConfig,
) -> Result<Db<N, P>, Error> {
    drop(db.commit().await?);
    Ok(Db::<N, P>::init(context, config, Some(Location::new(size))).await?)
}

/// Returns the configuration of the database `name`.
fn db_config(
    context: &Context,
    threads: NonZeroUsize,
    page_cache: &CacheRef,
    name: &str,
) -> DbConfig {
    DbConfig {
        merkle: MerkleConfig {
            partition: format!("{name}-merkle"),
            resident_height: *RESIDENT_HEIGHT,
            replay_buffer: IO_BUFFER,
            strategy: context.strategy(threads),
        },
        log: JournalConfig {
            partition: format!("{name}-log"),
            items_per_blob: ITEMS_PER_BLOB,
            page_cache: page_cache.clone(),
            write_buffer: IO_BUFFER,
            replay_buffer: IO_BUFFER,
        },
        grafted_metadata_partition: format!("{name}-grafted-metadata"),
        translator: EightCap,
        init_cache: None,
        init_buffer: IO_BUFFER,
        init_concurrency: threads,
    }
}

/// The commit journal's record of an applied block.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Commit {
    number: u64,
    hash: B256,
    /// Operations in the accounts database right after the block's commit, its rewind target.
    accounts_size: u64,
    /// Operations in the slots database right after the block's commit, its rewind target.
    slots_size: u64,
}

impl Commit {
    fn encode(&self) -> FixedBytes<COMMIT_LEN> {
        let mut out = [0u8; COMMIT_LEN];
        out[..8].copy_from_slice(&self.number.to_be_bytes());
        out[8..40].copy_from_slice(self.hash.as_slice());
        out[40..48].copy_from_slice(&self.accounts_size.to_be_bytes());
        out[48..].copy_from_slice(&self.slots_size.to_be_bytes());
        FixedBytes::new(out)
    }

    fn decode(bytes: &FixedBytes<COMMIT_LEN>) -> Self {
        let word = |range: std::ops::Range<usize>| {
            u64::from_be_bytes(bytes[range].try_into().expect("8 bytes"))
        };
        Self {
            number: word(0..8),
            hash: B256::from_slice(&bytes[8..40]),
            accounts_size: word(40..48),
            slots_size: word(48..56),
        }
    }
}

fn digest_to_b256(digest: <Sha256 as Hasher>::Digest) -> B256 {
    B256::from_slice(digest.as_ref())
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy_primitives::U256;

    fn config(directory: &std::path::Path, max_pending: usize) -> Config {
        Config {
            directory: directory.to_path_buf(),
            threads: NonZeroUsize::new(2).unwrap(),
            page_cache_pages: NonZeroUsize::new(64).unwrap(),
            max_pending: NonZeroUsize::new(max_pending).unwrap(),
        }
    }

    fn write(key: u8, value: Option<u64>) -> Write<SlotValue> {
        Write {
            key: Key::new([key; 32]),
            value: value.map(|value| layout::slot_value(U256::from(value))),
        }
    }

    impl From<Vec<Write<SlotValue>>> for Writes {
        fn from(slots: Vec<Write<SlotValue>>) -> Self {
            Self {
                accounts: Vec::new(),
                slots,
            }
        }
    }

    fn block(number: u64, hash: u8, parent: u8) -> BlockRef {
        BlockRef {
            number,
            hash: B256::repeat_byte(hash),
            parent_hash: B256::repeat_byte(parent),
        }
    }

    /// Opens a store holding keys 1..=3 as the state of block 0, with hash 0x00.
    fn imported(directory: &std::path::Path, max_pending: usize) -> Store {
        let store = Store::open(config(directory, max_pending)).unwrap();
        store
            .import_chunk(
                vec![write(1, Some(1)), write(2, Some(2)), write(3, Some(3))].into(),
                Some((0, B256::ZERO)),
            )
            .unwrap();
        store
    }

    fn wide(key: u32, value: Option<u64>) -> Write<SlotValue> {
        let mut bytes = [0xaa; 32];
        bytes[..4].copy_from_slice(&key.to_be_bytes());
        Write {
            key: Key::new(bytes),
            value: value.map(|value| layout::slot_value(U256::from(value))),
        }
    }

    #[test]
    fn speculated_builds_match_plain_builds() {
        let (dir, plain_dir) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        let open = |path: &std::path::Path| {
            let store = Store::open(config(path, 8)).unwrap();
            let slots = (0..4096u32)
                .map(|i| wide(i, Some(i.into())))
                .collect::<Vec<_>>();
            store
                .import_chunk(slots.into(), Some((0, B256::ZERO)))
                .unwrap();
            store
        };
        let (store, plain) = (open(dir.path()), open(plain_dir.path()));

        // Rounds large enough to start and extend speculations, with a third of the staged keys
        // left unwritten, some deleted, and unstaged creates.
        let stage = store.open_stage(B256::ZERO, false).unwrap();
        for round in 0..4u32 {
            let keys = (round * 600..(round + 1) * 600)
                .map(|i| wide(i, None).key)
                .collect();
            store.stage(stage, Vec::new(), keys).unwrap();
        }
        let writes = || -> Writes {
            (0..2400u32)
                .filter(|i| i % 3 != 0)
                .map(|i| wide(i, (i % 7 != 0).then(|| u64::from(i) + 1)))
                .chain((5000..5100).map(|i| wide(i, Some(1))))
                .collect::<Vec<_>>()
                .into()
        };
        assert_eq!(
            store
                .build_staged(block(1, 1, 0), writes(), Some(stage))
                .unwrap()
                .root(),
            plain.build(block(1, 1, 0), writes()).unwrap().root()
        );
    }

    /// Builds two blocks in chunks on `store`, block 2 on block 1's unapplied batch, and returns
    /// their roots. `evict` evicts each stage before its chunks merkleize, so the build replays
    /// them all.
    fn chunked_roots(store: &Store, evict: bool) -> (B256, B256) {
        let mut roots = Vec::new();
        for (number, chunks, writes) in [
            (
                1u64,
                vec![
                    vec![write(1, Some(10)), write(4, Some(40))],
                    vec![write(2, Some(20)), write(4, None), write(5, Some(50))],
                ],
                // Key 2 went back to its value, key 4 was created and deleted.
                vec![write(1, Some(10)), write(5, Some(50)), write(6, Some(60))],
            ),
            (
                2u64,
                vec![vec![write(3, None), write(7, Some(70))]],
                vec![write(1, None), write(3, None), write(7, Some(71))],
            ),
        ] {
            let parent = number as u8 - 1;
            let stage = store.open_stage(B256::repeat_byte(parent), false).unwrap();
            store
                .stage(
                    stage,
                    Vec::new(),
                    (1..8).map(|key| Key::new([key; 32])).collect(),
                )
                .unwrap();
            if evict {
                for _ in 0..MAX_STAGES {
                    store.open_stage(B256::repeat_byte(parent), false).unwrap();
                }
            }
            for chunk in chunks {
                store.chunk(stage, chunk.into());
            }
            store.seal_chunks(stage);
            let batch = store
                .build_staged(
                    block(number, number as u8, parent),
                    writes.into(),
                    Some(stage),
                )
                .unwrap_or_else(|err| panic!("evict={evict} number={number}: {err:?}"));
            roots.push(batch.root());
        }
        (roots[0], roots[1])
    }

    #[test]
    fn reused_executions_build_with_the_first_executions_chunks() {
        let dirs: Vec<_> = (0..2).map(|_| tempfile::tempdir().unwrap()).collect();
        let (first, reused) = (imported(dirs[0].path(), 8), imported(dirs[1].path(), 8));
        let chunks = || vec![vec![write(1, Some(10)), write(4, Some(40))]];
        let writes = || vec![write(1, Some(10)), write(5, Some(50))];
        let hash = B256::repeat_byte(1);
        for store in [&first, &reused] {
            store.set_chunk_txs(2);
        }

        let stage = first.open_block_stage(B256::ZERO, hash).unwrap();
        for chunk in chunks() {
            first.chunk(stage, chunk.into());
        }
        first.seal_chunks(stage);
        let root = first
            .build_staged(block(1, 1, 0), writes().into(), Some(stage))
            .unwrap()
            .root();

        // The execution that streamed the chunks never builds; a later validation of the same
        // block reuses it and sees no stream, so its stage never seals.
        let executed = reused.open_block_stage(B256::ZERO, hash).unwrap();
        for chunk in chunks() {
            reused.chunk(executed, chunk.into());
        }
        reused.seal_chunks(executed);
        let validating = reused.open_block_stage(B256::ZERO, hash).unwrap();
        let started = Instant::now();
        let batch = reused
            .build_staged(block(1, 1, 0), writes().into(), Some(validating))
            .unwrap();
        assert_eq!(batch.root(), root);
        assert!(started.elapsed() < CHUNK_SEAL_TIMEOUT);
    }

    #[test]
    fn chunked_builds_agree_and_reach_the_block_state() {
        let dirs: Vec<_> = (0..3).map(|_| tempfile::tempdir().unwrap()).collect();
        let eager = imported(dirs[0].path(), 8);
        let replayed = imported(dirs[1].path(), 8);
        let plain = imported(dirs[2].path(), 8);
        eager.set_chunk_txs(2);
        replayed.set_chunk_txs(2);

        let replayed_roots = chunked_roots(&replayed, true);
        let eager_roots = chunked_roots(&eager, false);
        assert_eq!(eager_roots, replayed_roots);

        plain
            .build(
                block(1, 1, 0),
                vec![write(1, Some(10)), write(5, Some(50)), write(6, Some(60))].into(),
            )
            .unwrap();
        plain
            .build(
                block(2, 2, 1),
                vec![write(1, None), write(3, None), write(7, Some(71))].into(),
            )
            .unwrap();
        assert_ne!(
            eager_roots.1,
            plain.root(B256::repeat_byte(2)).unwrap().unwrap()
        );

        let keys: Vec<Key> = (1..9).map(|key| Key::new([key; 32])).collect();
        for store in [&eager, &replayed, &plain] {
            store.finalize(B256::repeat_byte(2)).unwrap();
        }
        let state = plain.get_slots(keys.clone()).unwrap();
        assert_eq!(eager.get_slots(keys.clone()).unwrap(), state);
        assert_eq!(replayed.get_slots(keys).unwrap(), state);
        assert_eq!(eager.status().unwrap().root, eager_roots.1);
    }

    #[test]
    fn chained_blocks_build_on_unapplied_parents() {
        let dir = tempfile::tempdir().unwrap();
        let store = imported(dir.path(), 8);
        let genesis_root = store.status().unwrap().root;

        let root1 = store
            .build(block(1, 1, 0), vec![write(2, Some(20))].into())
            .unwrap()
            .root();
        let root2 = store
            .build(block(2, 2, 1), vec![write(3, None)].into())
            .unwrap()
            .root();
        assert_ne!(root1, genesis_root);
        assert_ne!(root2, root1);
        assert_eq!(store.root(B256::repeat_byte(2)).unwrap(), Some(root2));
        // Nothing is applied before finalization.
        assert_eq!(store.status().unwrap().applied, Some(0));
        assert_eq!(store.status().unwrap().root, genesis_root);

        store.finalize(B256::repeat_byte(2)).unwrap();
        let status = store.status().unwrap();
        assert_eq!(status.applied, Some(2));
        assert_eq!(status.root, root2);
        assert_eq!(status.pending, 0);
    }

    #[test]
    fn prefetch_changes_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let store = imported(dir.path(), 8);
        let writes = || vec![write(2, Some(20)), write(4, Some(4))];
        let expected = {
            let other = tempfile::tempdir().unwrap();
            imported(other.path(), 8)
                .build(block(1, 1, 0), writes().into())
                .unwrap()
                .root()
        };
        let status = store.status().unwrap();

        // Existing, new and absent keys, in both databases.
        let keys = vec![Key::new([2; 32]), Key::new([4; 32]), Key::new([9; 32])];
        store.prefetch(keys.clone(), keys).unwrap();

        assert_eq!(store.status().unwrap(), status);
        assert_eq!(
            store.build(block(1, 1, 0), writes().into()).unwrap().root(),
            expected
        );
    }

    #[test]
    fn staged_builds_match_plain_builds() {
        let (dir, plain_dir) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        let (store, plain) = (imported(dir.path(), 8), imported(plain_dir.path(), 8));
        let keys = |keys: &[u8]| {
            keys.iter()
                .map(|key| Key::new([*key; 32]))
                .collect::<Vec<_>>()
        };

        // On the applied state: staged updates, a staged key read twice, an unstaged delete,
        // staged and unstaged new keys, and a staged key left unwritten.
        let stage = store.open_stage(B256::ZERO, false).unwrap();
        store
            .stage(stage, keys(&[2, 4, 9]), keys(&[2, 4, 9]))
            .unwrap();
        store.stage(stage, keys(&[2, 5]), keys(&[2, 5])).unwrap();
        let writes = || {
            vec![
                write(2, Some(20)),
                write(3, None),
                write(4, Some(4)),
                write(5, Some(5)),
                write(6, Some(6)),
            ]
        };
        let root1 = store
            .build_staged(block(1, 1, 0), writes().into(), Some(stage))
            .unwrap()
            .root();
        assert_eq!(
            root1,
            plain.build(block(1, 1, 0), writes().into()).unwrap().root()
        );

        // On an unapplied parent, including a key its batch wrote.
        let stage = store.open_stage(B256::repeat_byte(1), false).unwrap();
        store.stage(stage, keys(&[2, 7]), keys(&[2, 7])).unwrap();
        let writes = || vec![write(1, Some(10)), write(2, None), write(7, Some(7))];
        assert_eq!(
            store
                .build_staged(block(2, 2, 1), writes().into(), Some(stage))
                .unwrap()
                .root(),
            plain.build(block(2, 2, 1), writes().into()).unwrap().root()
        );

        // The payload builder's stage.
        let stage = store.open_stage(B256::repeat_byte(2), true).unwrap();
        store.stage(stage, keys(&[1, 8]), keys(&[1, 8])).unwrap();
        let writes = || vec![write(1, None), write(8, Some(8))];
        assert_eq!(
            store
                .build_unregistered(3, B256::repeat_byte(2), writes().into())
                .unwrap()
                .root(),
            plain
                .build_unregistered(3, B256::repeat_byte(2), writes().into())
                .unwrap()
                .root()
        );

        // A stage on another parent is not used.
        let stage = store.open_stage(B256::repeat_byte(2), false).unwrap();
        store.stage(stage, keys(&[5]), keys(&[5])).unwrap();
        assert_eq!(
            store
                .build_staged(block(2, 3, 1), vec![write(5, None)].into(), Some(stage))
                .unwrap()
                .root(),
            plain
                .build(block(2, 3, 1), vec![write(5, None)].into())
                .unwrap()
                .root()
        );
    }

    #[test]
    fn reads_inside_tokio_tasks_ignore_their_budget() {
        let dir = tempfile::tempdir().unwrap();
        let store = std::sync::Arc::new(imported(dir.path(), 64));
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .build()
            .unwrap();
        // Like an RPC handler, one poll of the task reads many times without yielding.
        let reads = runtime.spawn(async move {
            for _ in 0..1_000 {
                store.get_slot(Key::new([1; 32])).unwrap();
            }
        });
        let (done, finished) = std::sync::mpsc::channel();
        std::thread::spawn(move || done.send(runtime.block_on(reads)).unwrap());
        finished
            .recv_timeout(std::time::Duration::from_secs(30))
            .expect("reads stalled")
            .unwrap();
    }

    #[test]
    fn reads_from_rayon_workers_do_not_run_their_pools_jobs() {
        thread_local! {
            static BORROWED: std::cell::RefCell<()> = const { std::cell::RefCell::new(()) };
        }
        let dir = tempfile::tempdir().unwrap();
        let store = imported(dir.path(), 64);
        let keys: Vec<_> = (0..=u8::MAX).map(|byte| Key::new([byte; 32])).collect();
        let pool = rayon::ThreadPoolBuilder::new()
            .num_threads(2)
            .build()
            .unwrap();
        // Like prewarming, every job holds a thread-local borrow while it reads.
        pool.install(|| {
            rayon::scope(|scope| {
                for _ in 0..64 {
                    scope.spawn(|_| {
                        BORROWED.with_borrow_mut(|_| {
                            store.get_accounts(keys.clone()).unwrap();
                            store.get_slots(keys.clone()).unwrap();
                        })
                    });
                }
            })
        });
    }

    #[test]
    fn reads_run_on_caller_threads_during_finalization() {
        let dir = tempfile::tempdir().unwrap();
        let store = std::sync::Arc::new(imported(dir.path(), 64));
        let readers: Vec<_> = (0..4)
            .map(|_| {
                let store = store.clone();
                std::thread::spawn(move || {
                    for _ in 0..200 {
                        let value = store.get_slot(Key::new([1; 32])).unwrap();
                        assert!(value.is_some());
                        assert_eq!(
                            store.get_accounts(vec![Key::new([9; 32])]).unwrap(),
                            vec![None]
                        );
                    }
                })
            })
            .collect();
        for number in 1..=20u8 {
            store
                .build(
                    block(u64::from(number), number, number - 1),
                    vec![
                        write(1, Some(u64::from(number))),
                        write(100 + number, Some(1)),
                    ]
                    .into(),
                )
                .unwrap();
            store.finalize(B256::repeat_byte(number)).unwrap();
        }
        for reader in readers {
            reader.join().unwrap();
        }
        assert_eq!(
            store.get_slot(Key::new([1; 32])).unwrap(),
            Some(layout::slot_value(U256::from(20)))
        );
    }

    #[test]
    fn open_refuses_other_formats() {
        let dir = tempfile::tempdir().unwrap();
        drop(imported(dir.path(), 8));
        Store::open(config(dir.path(), 8)).unwrap();

        std::fs::write(dir.path().join(FORMAT_FILE), "1").unwrap();
        assert!(matches!(
            Store::open(config(dir.path(), 8)),
            Err(Error::Format { found: Some(found) }) if found == "1"
        ));
        std::fs::remove_file(dir.path().join(FORMAT_FILE)).unwrap();
        assert!(matches!(
            Store::open(config(dir.path(), 8)),
            Err(Error::Format { found: None })
        ));
        assert!(matches!(
            Store::rebind_recorded(&config(dir.path(), 8), 0, B256::ZERO),
            Err(Error::Format { found: None })
        ));
    }

    #[test]
    fn roots_are_deterministic_across_stores() {
        let roots = |dir: &std::path::Path| {
            let store = imported(dir, 8);
            let a = store
                .build(block(1, 1, 0), vec![write(4, Some(4))].into())
                .unwrap()
                .root();
            let b = store
                .build(
                    block(2, 2, 1),
                    vec![write(1, None), write(5, Some(5))].into(),
                )
                .unwrap()
                .root();
            store.finalize(B256::repeat_byte(1)).unwrap();
            let c = store
                .build(block(3, 3, 2), vec![write(2, Some(7))].into())
                .unwrap()
                .root();
            (a, b, c)
        };
        let (dir_a, dir_b) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        assert_eq!(roots(dir_a.path()), roots(dir_b.path()));
    }

    #[test]
    fn block_number_is_part_of_the_root() {
        let dir = tempfile::tempdir().unwrap();
        let store = imported(dir.path(), 8);
        let at_one = store
            .build(block(1, 1, 0), vec![write(4, Some(4))].into())
            .unwrap()
            .root();
        let at_two = store
            .build(block(2, 9, 0), vec![write(4, Some(4))].into())
            .unwrap()
            .root();
        assert_ne!(at_one, at_two);
    }

    #[test]
    fn finalizing_drops_forks_that_do_not_descend_from_it() {
        let dir = tempfile::tempdir().unwrap();
        let store = imported(dir.path(), 8);
        store
            .build(block(1, 1, 0), vec![write(4, Some(4))].into())
            .unwrap()
            .root();
        store
            .build(block(1, 0xa1, 0), vec![write(4, Some(5))].into())
            .unwrap()
            .root();
        store
            .build(block(2, 0xa2, 0xa1), vec![write(4, Some(6))].into())
            .unwrap()
            .root();
        let root2 = store
            .build(block(2, 2, 1), vec![write(5, Some(5))].into())
            .unwrap()
            .root();

        store.finalize(B256::repeat_byte(1)).unwrap();
        assert_eq!(store.status().unwrap().pending, 1);
        assert_eq!(store.root(B256::repeat_byte(0xa2)).unwrap(), None);
        assert_eq!(store.root(B256::repeat_byte(2)).unwrap(), Some(root2));
        assert!(matches!(
            store.build(block(3, 0xa3, 0xa2), Writes::default()),
            Err(Error::UnknownParent { number: 3, .. })
        ));
        // The surviving child still extends the applied state.
        store.finalize(B256::repeat_byte(2)).unwrap();
        assert_eq!(store.status().unwrap().root, root2);
    }

    #[test]
    fn applied_state_and_base_survive_reopening() {
        let dir = tempfile::tempdir().unwrap();
        let root = {
            let store = imported(dir.path(), 8);
            let root = store
                .build(block(1, 1, 0), vec![write(4, Some(4))].into())
                .unwrap()
                .root();
            store
                .build(block(2, 2, 1), vec![write(5, Some(5))].into())
                .unwrap()
                .root();
            store.finalize(B256::repeat_byte(1)).unwrap();
            root
        };
        let store = Store::open(config(dir.path(), 8)).unwrap();
        // The unapplied block 2 is gone; the commit journal binds block 1's hash again.
        assert_eq!(
            store.status().unwrap(),
            Status {
                applied: Some(1),
                base: Some(B256::repeat_byte(1)),
                root,
                pending: 0
            }
        );
        store
            .build(block(2, 2, 1), vec![write(5, Some(5))].into())
            .unwrap()
            .root();
    }

    #[test]
    fn imported_base_survives_reopening() {
        let dir = tempfile::tempdir().unwrap();
        drop(imported(dir.path(), 8));
        let store = Store::open(config(dir.path(), 8)).unwrap();
        assert_eq!(store.status().unwrap().base, Some(B256::ZERO));
        store.build(block(1, 1, 0), Writes::default()).unwrap();
    }

    #[test]
    fn rebinding_the_latest_record_moves_the_base() {
        let dir = tempfile::tempdir().unwrap();
        let root = {
            let store = imported(dir.path(), 8);
            store.status().unwrap().root
        };
        let config = config(dir.path(), 8);
        assert!(Store::rebind_recorded(&config, 0, B256::repeat_byte(9)).unwrap());
        assert!(!Store::rebind_recorded(&config, 0, B256::repeat_byte(9)).unwrap());
        assert!(matches!(
            Store::rebind_recorded(&config, 1, B256::ZERO),
            Err(Error::NotLatestRecord {
                number: 1,
                latest: Some(0)
            })
        ));
        let store = Store::open(config).unwrap();
        assert_eq!(
            store.status().unwrap(),
            Status {
                applied: Some(0),
                base: Some(B256::repeat_byte(9)),
                root,
                pending: 0
            }
        );
        assert!(matches!(
            store.build(block(1, 1, 0), Writes::default()),
            Err(Error::UnknownParent { number: 1, .. })
        ));
        store.build(block(1, 1, 9), Writes::default()).unwrap();
        store.finalize(B256::repeat_byte(1)).unwrap();
        // Block 0 keeps a single record, bound to the new hash.
        store.rewind_to(0).unwrap();
        assert_eq!(store.status().unwrap().base, Some(B256::repeat_byte(9)));
    }

    #[test]
    fn rebinding_needs_a_record() {
        let dir = tempfile::tempdir().unwrap();
        drop(Store::open(config(dir.path(), 8)).unwrap());
        assert!(matches!(
            Store::rebind_recorded(&config(dir.path(), 8), 0, B256::ZERO),
            Err(Error::NotLatestRecord {
                number: 0,
                latest: None
            })
        ));
    }

    #[test]
    fn without_a_record_the_base_must_be_set() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(config(dir.path(), 8)).unwrap();
        assert!(matches!(
            store.build(block(1, 1, 0), Writes::default()),
            Err(Error::NoBase)
        ));
        store.set_base(B256::ZERO).unwrap();
        assert_eq!(store.status().unwrap().base, Some(B256::ZERO));
    }

    #[test]
    fn reopening_repairs_a_journal_out_of_step_with_the_database() {
        /// Moves the commit journal of `from` into `to`, replacing its own.
        fn move_journal(from: &std::path::Path, to: &std::path::Path) {
            for entry in std::fs::read_dir(to).unwrap() {
                let path = entry.unwrap().path();
                if path
                    .file_name()
                    .unwrap()
                    .to_str()
                    .unwrap()
                    .starts_with("state-commits")
                {
                    std::fs::remove_dir_all(path).unwrap();
                }
            }
            for entry in std::fs::read_dir(from).unwrap() {
                let path = entry.unwrap().path();
                let name = path.file_name().unwrap().to_owned();
                if name.to_str().unwrap().starts_with("state-commits") {
                    std::fs::rename(&path, to.join(name)).unwrap();
                }
            }
        }

        // Both apply the same block 1; only `two` applies block 2.
        let (one, two, swap) = (
            tempfile::tempdir().unwrap(),
            tempfile::tempdir().unwrap(),
            tempfile::tempdir().unwrap(),
        );
        let root1 = {
            let store = imported(one.path(), 8);
            let root1 = store
                .build(block(1, 1, 0), vec![write(4, Some(4))].into())
                .unwrap()
                .root();
            store.finalize(B256::repeat_byte(1)).unwrap();
            root1
        };
        {
            let store = imported(two.path(), 8);
            store
                .build(block(1, 1, 0), vec![write(4, Some(4))].into())
                .unwrap();
            store
                .build(block(2, 2, 1), vec![write(5, Some(5))].into())
                .unwrap();
            store.finalize(B256::repeat_byte(2)).unwrap();
        }
        move_journal(two.path(), swap.path());
        move_journal(one.path(), two.path());
        move_journal(swap.path(), one.path());

        // A journal behind the database cannot bind the base, but still rewinds.
        let store = Store::open(config(two.path(), 8)).unwrap();
        let status = store.status().unwrap();
        assert_eq!((status.applied, status.base), (Some(2), None));
        store.rewind_to(1).unwrap();
        let status = store.status().unwrap();
        assert_eq!(
            (status.base, status.root),
            (Some(B256::repeat_byte(1)), root1)
        );

        // A journal ahead of the database drops the records above it.
        let store = Store::open(config(one.path(), 8)).unwrap();
        assert_eq!(store.status().unwrap().base, Some(B256::repeat_byte(1)));
        assert!(matches!(store.rewind_to(2), Err(Error::UnknownCommit(2))));
    }

    #[test]
    fn rewinds_across_finalized_blocks() {
        let dir = tempfile::tempdir().unwrap();
        let store = imported(dir.path(), 8);
        let genesis_root = store.status().unwrap().root;
        let root1 = store
            .build(block(1, 1, 0), vec![write(2, Some(20))].into())
            .unwrap()
            .root();
        store.finalize(B256::repeat_byte(1)).unwrap();
        store
            .build(
                block(2, 2, 1),
                vec![write(3, None), write(4, Some(4))].into(),
            )
            .unwrap()
            .root();
        store.finalize(B256::repeat_byte(2)).unwrap();
        store
            .build(block(3, 3, 2), Writes::default())
            .unwrap()
            .root();

        store.rewind_to(0).unwrap();
        assert_eq!(
            store.status().unwrap(),
            Status {
                applied: Some(0),
                base: Some(B256::ZERO),
                root: genesis_root,
                pending: 0
            }
        );
        assert_eq!(
            store
                .get_slots(vec![
                    write(2, None).key,
                    write(3, None).key,
                    write(4, None).key
                ])
                .unwrap(),
            vec![write(2, Some(2)).value, write(3, Some(3)).value, None]
        );
        // A different child of block 0 builds and finalizes; rebuilding the old one matches root1.
        let other = store
            .build(block(1, 0xc1, 0), vec![write(5, Some(5))].into())
            .unwrap()
            .root();
        assert_ne!(other, root1);
        let rebuilt = store
            .build(block(1, 1, 0), vec![write(2, Some(20))].into())
            .unwrap()
            .root();
        assert_eq!(rebuilt, root1);
        store.finalize(B256::repeat_byte(0xc1)).unwrap();
        assert_eq!(store.status().unwrap().root, other);

        // The rewound records are gone and the new one survives reopening.
        drop(store);
        let store = Store::open(config(dir.path(), 8)).unwrap();
        assert_eq!(store.status().unwrap().base, Some(B256::repeat_byte(0xc1)));
        assert!(matches!(store.rewind_to(2), Err(Error::UnknownCommit(2))));
        store.rewind_to(0).unwrap();
        assert_eq!(store.status().unwrap().root, genesis_root);
    }

    #[test]
    fn rewinds_to_a_block_finalized_through_a_descendant() {
        let dir = tempfile::tempdir().unwrap();
        let store = imported(dir.path(), 8);
        let root1 = store
            .build(block(1, 1, 0), vec![write(4, Some(4))].into())
            .unwrap()
            .root();
        store
            .build(block(2, 2, 1), vec![write(5, Some(5))].into())
            .unwrap()
            .root();
        store.finalize(B256::repeat_byte(2)).unwrap();

        store.rewind_to(1).unwrap();
        let status = store.status().unwrap();
        assert_eq!(
            (status.applied, status.base, status.root),
            (Some(1), Some(B256::repeat_byte(1)), root1)
        );
    }

    #[test]
    fn rewind_to_an_unrecorded_block_fails() {
        let dir = tempfile::tempdir().unwrap();
        let store = imported(dir.path(), 8);
        store.build(block(1, 1, 0), Writes::default()).unwrap();
        assert!(matches!(store.rewind_to(1), Err(Error::UnknownCommit(1))));
        assert!(matches!(store.rewind_to(7), Err(Error::UnknownCommit(7))));
        // Rewinding to the applied block keeps the unapplied batches.
        store.rewind_to(0).unwrap();
        assert_eq!(store.status().unwrap().pending, 1);
    }

    #[test]
    fn get_reads_only_the_applied_state() {
        let dir = tempfile::tempdir().unwrap();
        let store = imported(dir.path(), 8);
        store
            .build(
                block(1, 1, 0),
                vec![write(1, None), write(4, Some(4))].into(),
            )
            .unwrap();
        assert_eq!(
            store.get_slot(write(1, None).key).unwrap(),
            write(1, Some(1)).value
        );
        assert_eq!(store.get_slot(write(4, None).key).unwrap(), None);

        store.finalize(B256::repeat_byte(1)).unwrap();
        assert_eq!(
            store
                .get_slots(vec![write(1, None).key, write(4, None).key])
                .unwrap(),
            vec![None, write(4, Some(4)).value]
        );
    }

    #[test]
    fn rejects_blocks_at_or_below_the_applied_block() {
        let dir = tempfile::tempdir().unwrap();
        let store = imported(dir.path(), 8);
        assert!(matches!(
            store.build(block(0, 1, 0), Writes::default()),
            Err(Error::AlreadyApplied {
                number: 0,
                applied: 0
            })
        ));
    }

    #[test]
    fn bounds_unapplied_batches() {
        let dir = tempfile::tempdir().unwrap();
        let store = imported(dir.path(), 2);
        store
            .build(block(1, 1, 0), Writes::default())
            .unwrap()
            .root();
        store
            .build(block(2, 2, 1), Writes::default())
            .unwrap()
            .root();
        // Rebuilding a held block replaces it instead of counting against the bound.
        store
            .build(block(2, 2, 1), vec![write(4, Some(4))].into())
            .unwrap()
            .root();
        assert!(matches!(
            store.build(block(3, 3, 2), Writes::default()),
            Err(Error::TooManyPending(2))
        ));
    }

    #[test]
    fn unregistered_batch_extends_once_registered() {
        let dir = tempfile::tempdir().unwrap();
        let store = imported(dir.path(), 8);
        let batch = store
            .build_unregistered(1, B256::ZERO, vec![write(4, Some(4))].into())
            .unwrap();
        // Same writes on the same parent give the same root as a registered build.
        let registered = store
            .build(block(1, 1, 0), vec![write(4, Some(4))].into())
            .unwrap();
        assert_eq!(batch.root(), registered.root());
        assert!(matches!(
            store.build(block(2, 2, 0xb1), Writes::default()),
            Err(Error::UnknownParent { number: 2, .. })
        ));

        store.register(B256::repeat_byte(0xb1), batch).unwrap();
        let child = store
            .build(block(2, 2, 0xb1), vec![write(5, Some(5))].into())
            .unwrap();
        store.finalize(B256::repeat_byte(2)).unwrap();
        assert_eq!(store.status().unwrap().root, child.root());
    }

    #[test]
    fn import_requires_an_empty_database() {
        let dir = tempfile::tempdir().unwrap();
        let store = imported(dir.path(), 8);
        assert!(matches!(
            store.import_chunk(Writes::default(), Some((1, B256::repeat_byte(1)))),
            Err(Error::NotEmpty(0))
        ));
    }

    #[test]
    fn build_detached_reports_on_the_store_thread() {
        let dir = tempfile::tempdir().unwrap();
        let store = imported(dir.path(), 8);
        let (tx, rx) = mpsc::channel();
        store
            .build_detached(
                block(1, 1, 0),
                vec![write(4, Some(4))].into(),
                move |root| {
                    tx.send(root.map_err(|err| err.to_string())).unwrap();
                },
            )
            .unwrap();
        let root = rx
            .recv_timeout(std::time::Duration::from_secs(30))
            .unwrap()
            .unwrap();
        assert_eq!(store.root(B256::repeat_byte(1)).unwrap(), Some(root));
    }

    #[test]
    fn writes_reach_their_own_database() {
        let dir = tempfile::tempdir().unwrap();
        let store = imported(dir.path(), 8);
        let account = layout::AccountRecord::new(5, U256::ZERO, None, &[])
            .unwrap()
            .encode();
        let writes = Writes {
            accounts: vec![Write {
                key: Key::new([1; 32]),
                value: Some(account.clone()),
            }],
            slots: vec![write(4, Some(4))],
        };
        let root = store.build(block(1, 1, 0), writes).unwrap().root();
        store.finalize(B256::repeat_byte(1)).unwrap();
        assert_eq!(store.status().unwrap().root, root);
        // The same key holds independent values in the two databases.
        assert_eq!(store.get_account(Key::new([1; 32])).unwrap(), Some(account));
        assert_eq!(
            store.get_slot(Key::new([1; 32])).unwrap(),
            write(1, Some(1)).value
        );
        assert_eq!(store.get_account(Key::new([4; 32])).unwrap(), None);
        assert_eq!(
            store.get_slot(Key::new([4; 32])).unwrap(),
            write(4, Some(4)).value
        );
    }

    #[test]
    fn reopening_rewinds_databases_left_out_of_step() {
        // Both apply the same block 1; only `two` applies block 2.
        let (one, two) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        let root1 = {
            let store = imported(one.path(), 8);
            let root1 = store
                .build(block(1, 1, 0), vec![write(4, Some(4))].into())
                .unwrap()
                .root();
            store.finalize(B256::repeat_byte(1)).unwrap();
            root1
        };
        {
            let store = imported(two.path(), 8);
            store
                .build(block(1, 1, 0), vec![write(4, Some(4))].into())
                .unwrap();
            store
                .build(block(2, 2, 1), vec![write(5, Some(5))].into())
                .unwrap();
            store.finalize(B256::repeat_byte(2)).unwrap();
        }
        // `one` takes `two`'s slots, as if it crashed after committing only them for block 2.
        for entry in std::fs::read_dir(one.path()).unwrap() {
            let path = entry.unwrap().path();
            if path
                .file_name()
                .unwrap()
                .to_str()
                .unwrap()
                .starts_with("slots-")
            {
                std::fs::remove_dir_all(path).unwrap();
            }
        }
        for entry in std::fs::read_dir(two.path()).unwrap() {
            let path = entry.unwrap().path();
            let name = path.file_name().unwrap().to_owned();
            if name.to_str().unwrap().starts_with("slots-") {
                std::fs::rename(&path, one.path().join(name)).unwrap();
            }
        }

        let store = Store::open(config(one.path(), 8)).unwrap();
        assert_eq!(
            store.status().unwrap(),
            Status {
                applied: Some(1),
                base: Some(B256::repeat_byte(1)),
                root: root1,
                pending: 0
            }
        );
        assert_eq!(store.get_slot(Key::new([5; 32])).unwrap(), None);
    }
}
