//! Bounded in-process checkpoint reads feeding native execution workers.

use crate::{
    exec::{
        block::{Executed, decode_block, execute_block, standalone_cases, verify_changesets},
        chain::Chain,
        db::View,
    },
    fuzz,
    store::{self, Catalog, Context, MAX_RECORD_BYTES, Record, Store},
    types::{Case, Input, Phases},
};
use alloy_primitives::B256;
use bytes::Bytes;
use crossbeam_channel::{RecvTimeoutError, Sender, TrySendError};
use eyre::OptionExt;
use parking_lot::Mutex;
use reth_chainspec::EthChainSpec;
use reth_cli_util::cancellation::CancellationToken;
use reth_consensus::FullConsensus;
use reth_primitives_traits::RecoveredBlock;
use slatedb::DbReader;
use std::{
    ops::Range,
    path::PathBuf,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};
use tempo_primitives::{Block, TempoPrimitives};
use tokio::{
    sync::{Notify, OwnedSemaphorePermit, Semaphore, mpsc},
    task::JoinSet,
};
use tracing::info;

/// Serialized bytes reserved across in-flight scans, queued and executing records.
/// Each scan reserves its whole batch (at most 8 MiB) before opening, so this fits
/// ~16 maximum-size batches or two maximum-size records. Not an RSS cap: decoded
/// state, SlateDB scan/cache buffers and SDK allocations are excluded.
const REPLAY_BUDGET: usize = 2 * MAX_RECORD_BYTES;

/// What a `corpus replay` command replays.
#[derive(Debug)]
pub struct Request {
    /// The blocks or transactions it replays.
    pub selection: Selection,
    /// Execution worker threads.
    pub workers: usize,
}

/// The part of a corpus a [`Request`] replays.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Selection {
    /// Blocks from `from`, or the corpus start, to the exclusive `to`, or the end of the
    /// published blocks.
    Range { from: Option<u64>, to: Option<u64> },
    /// Only the transactions with ordinals in `[from, to)`, each independently.
    Transactions { from: u64, to: u64 },
    /// Only the blocks this block list file names, such as a fuzz corpus minimizer's.
    Blocks(PathBuf),
}

struct Ready {
    record: Record,
    bytes: Bytes,
    cases: Vec<Bytes>,
    space: Arc<Notify>,
    // Acquired before fetching, held through decoding and execution. The Bytes
    // value moves between tasks without a framing copy or an input mutex.
    _reservation: OwnedSemaphorePermit,
}

/// Replays what `request` selects of the published corpus `catalog` describes, after checking it
/// was captured from `chain`, and passes each verified block, its input and its execution to
/// `on_block` (not called for a transaction replay). Only a range replay stops on `cancellation`.
///
/// Blocking: run it on a blocking thread.
pub fn run_request<C: Chain, K: FullConsensus<TempoPrimitives>>(
    store: Store,
    catalog: Catalog,
    chain: C,
    consensus: K,
    request: Request,
    cancellation: CancellationToken,
    on_block: impl Fn(&Arc<Input>, &RecoveredBlock<Block>, &Executed) -> eyre::Result<()> + Sync,
) -> eyre::Result<()> {
    // run and run_blocks check the chain context themselves.
    let context = &catalog.context;
    let published = &catalog.cursor;
    let (range, transactions) = match request.selection {
        Selection::Blocks(path) => {
            let blocks = fuzz::read_blocks(&path, &catalog)?;
            eyre::ensure!(
                !blocks.is_empty(),
                "{} lists no block of the corpus",
                path.display()
            );
            return run_blocks(
                store,
                catalog,
                &blocks,
                chain,
                consensus,
                request.workers,
                on_block,
            );
        }
        Selection::Range { from, to } => {
            let from = from.unwrap_or(context.start);
            let end = to.unwrap_or(published.next).min(published.next);
            eyre::ensure!(
                from >= context.start && from < end,
                "corpus block range mismatch"
            );
            (from..end, None)
        }
        Selection::Transactions { from, to } => {
            eyre::ensure!(
                from >= context.first_tx && from < to && to <= published.tx,
                "transaction ordinal range outside the corpus"
            );
            // run replaces the range with the blocks holding these transactions.
            (context.start..published.next, Some((from, to)))
        }
    };
    run(
        store,
        catalog,
        range,
        chain,
        consensus,
        request.workers,
        transactions,
        cancellation,
        on_block,
    )
}

/// Replays a published corpus range with `workers` execution threads and passes each verified
/// block, its input and its execution to `on_block`. With `standalone`, only transactions with
/// ordinals in that range are replayed, each independently, and `on_block` is not called.
#[allow(clippy::too_many_arguments)]
pub fn run<C: Chain, K: FullConsensus<TempoPrimitives>>(
    store: Store,
    mut catalog: Catalog,
    mut range: Range<u64>,
    chain: C,
    consensus: K,
    workers: usize,
    standalone: Option<(u64, u64)>,
    cancellation: CancellationToken,
    on_block: impl Fn(&Arc<Input>, &RecoveredBlock<Block>, &Executed) -> eyre::Result<()> + Sync,
) -> eyre::Result<()> {
    ensure_context(&catalog.context, &chain)?;
    eyre::ensure!(workers > 0, "num-tasks must be positive");
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(env_usize("TEMPO_CORPUS_IO_THREADS").unwrap_or((workers * 3 / 4).max(4)))
        .enable_all()
        .build()?;
    // Read the published snapshot through a lease of our own: a fill extending the corpus
    // retires the published checkpoint with a fixed grace lifetime a long replay can outlast.
    // A replay that fails before releasing it leaves it to expire.
    let lease = store.lease_published(&runtime, &mut catalog, {
        let cancellation = cancellation.clone();
        // Stop reading before the lease may expire.
        move || cancellation.cancel()
    })?;
    let reader = Arc::new(runtime.block_on(open(&store, &catalog, &chain))?);
    if let Some((from, to)) = standalone {
        range = runtime.block_on(transaction_range(&reader, &catalog, from, to))?;
    }
    let budget = Arc::new(Semaphore::new(
        env_usize("TEMPO_CORPUS_BUDGET_MIB").map_or(REPLAY_BUDGET, |mib| mib << 20),
    ));
    let (sender, receiver) =
        crossbeam_channel::bounded::<Ready>(env_usize("TEMPO_CORPUS_QUEUE").unwrap_or(64));
    let started = Instant::now();
    // Save the triggering error before cancelling peers. Join order must not
    // replace missing/corrupt state with a secondary cancellation error.
    let failure = Mutex::new(None);
    let fail = |error: eyre::Report| {
        failure.lock().get_or_insert(error);
        cancellation.cancel();
        budget.close();
    };
    // Shared counters for periodic progress, as the database path logs every 10 s.
    // Once every worker has joined they are also the completed totals.
    let done_blocks = AtomicU64::new(0);
    let done_transactions = AtomicU64::new(0);
    let done_gas = AtomicU64::new(0);
    let finished = AtomicBool::new(false);
    let total_blocks = if standalone.is_some() {
        0
    } else {
        range.end - range.start
    };
    let result = std::thread::scope(|scope| -> eyre::Result<()> {
        scope.spawn(|| {
            let mut last = (Instant::now(), 0u64);
            'report: loop {
                for _ in 0..100 {
                    if finished.load(Ordering::Relaxed) {
                        break 'report;
                    }
                    std::thread::sleep(Duration::from_millis(100));
                }
                let blocks = done_blocks.load(Ordering::Relaxed);
                let gas = done_gas.load(Ordering::Relaxed);
                let interval = last.0.elapsed().as_secs_f64();
                let throughput = (gas - last.1) as f64 / interval / 1e9;
                last = (Instant::now(), gas);
                let progress = if total_blocks == 0 {
                    0.0
                } else {
                    100.0 * blocks as f64 / total_blocks as f64
                };
                info!(
                    blocks,
                    transactions = done_transactions.load(Ordering::Relaxed),
                    progress = format!("{progress:.2}%"),
                    throughput = format!("{throughput:.2}Ggas/second"),
                    elapsed = format!("{:.0}s", started.elapsed().as_secs_f64()),
                    "Corpus replay progress"
                );
            }
        });
        let producer = scope.spawn(|| {
            runtime
                .block_on(feed_catalog(
                    &reader,
                    &catalog,
                    range.clone(),
                    standalone,
                    sender,
                    budget.clone(),
                    &cancellation,
                ))
                .unwrap_or_else(|error| {
                    fail(error);
                    (0, 0, 0)
                })
        });
        let (chain, consensus, cancellation, runtime, reader, on_block) = (
            &chain,
            &consensus,
            &cancellation,
            &runtime,
            &*reader,
            &on_block,
        );
        let (done_blocks, done_transactions, done_gas) =
            (&done_blocks, &done_transactions, &done_gas);
        let mut threads = Vec::new();
        for _ in 0..workers {
            let receiver = receiver.clone();
            threads.push(scope.spawn(move || {
                let result = (|| -> eyre::Result<()> {
                    let mut records = 0u64;
                    let mut receive_wait = Duration::ZERO;
                    loop {
                        eyre::ensure!(!cancellation.is_cancelled(), "corpus worker cancelled");
                        let waiting = Instant::now();
                        let received = receiver.recv_timeout(Duration::from_millis(100));
                        receive_wait += waiting.elapsed();
                        let ready = match received {
                            Ok(ready) => ready,
                            Err(RecvTimeoutError::Timeout) => continue,
                            Err(RecvTimeoutError::Disconnected) => break,
                        };
                        ready.space.notify_one();
                        let input = store::decode(&ready.bytes, &ready.record)?;
                        runtime.block_on(store::resolve_code(reader, &input.code))?;
                        let (transactions, gas) = if let Some((from, to)) = standalone {
                            // The stored deltas restore each transaction's prestate, so the
                            // block itself is not executed.
                            let (cases, block, phases) =
                                decode_record(&input, &ready.cases, &ready.record)?;
                            let (mut transactions, mut gas) = (0, 0);
                            standalone_cases(
                                &chain.replaying(&input)?,
                                &block,
                                View::new(input.clone()),
                                phases,
                                &cases,
                                |case| {
                                    let selected = case.ordinal >= from && case.ordinal < to;
                                    if selected {
                                        gas += case.charged_gas;
                                        transactions += 1;
                                    }
                                    selected
                                },
                            )?;
                            (transactions, gas)
                        } else {
                            let (block, executed) =
                                verify(chain, consensus, &input, &ready.cases, &ready.record)?;
                            on_block(&input, &block, &executed)?;
                            (ready.record.transactions, ready.record.gas)
                        };
                        records += 1;
                        done_blocks.fetch_add(1, Ordering::Relaxed);
                        done_transactions.fetch_add(transactions, Ordering::Relaxed);
                        done_gas.fetch_add(gas, Ordering::Relaxed);
                        // Drop decoded state, serialized Bytes, and its permit
                        // together, before receiving more work.
                    }
                    tracing::debug!(target: "tempo::corpus::feed", receive_us = receive_wait.as_micros() as u64, records, "Worker receive intervals (summed overlap)");
                    Ok(())
                })();
                if let Err(error) = result {
                    fail(error);
                }
            }));
        }
        drop(receiver);
        for worker in threads {
            if worker.join().is_err() {
                fail(eyre::eyre!("corpus worker panicked"));
            }
        }
        let wanted = producer
            .join()
            .map_err(|_| eyre::eyre!("corpus reader panicked"));
        finished.store(true, Ordering::Relaxed);
        let wanted = wanted?;
        if let Some(error) = failure.lock().take() {
            return Err(error);
        }
        let completed = (
            done_blocks.load(Ordering::Relaxed),
            done_transactions.load(Ordering::Relaxed),
            done_gas.load(Ordering::Relaxed),
        );
        // The metadata cursor rejects gaps/duplicates before each single send;
        // MPMC receive transfers each record to exactly one worker. Counts close
        // the coverage check without retaining a history-sized completion set.
        eyre::ensure!(
            completed.0 == wanted.0
                && completed.1 == wanted.1
                && (standalone.is_some() || completed.2 == wanted.2),
            "missing/duplicate completed corpus records"
        );
        info!(
            blocks = total_blocks,
            transactions = completed.1,
            gas = completed.2,
            records = completed.0,
            workers,
            standalone = standalone.is_some(),
            seconds = started.elapsed().as_secs_f64(),
            serialized_budget = REPLAY_BUDGET,
            "Corpus replay verified"
        );
        Ok(())
    });
    let closed = runtime.block_on(reader.close());
    let expiring = lease.expiring();
    let released = lease.release(&runtime, &store);
    let finished = result.and(closed.map_err(eyre::Report::from));
    // A failed renewal cancels the replay; report why rather than the cancellation.
    if expiring {
        released.and(finished)
    } else {
        finished.and(released)
    }
}

/// Opens the corpus and checks it was captured under `chain`'s fork schedule.
async fn open(store: &Store, catalog: &Catalog, chain: &impl Chain) -> eyre::Result<DbReader> {
    let reader = store.reader(catalog).await?;
    let tip_timestamp = store::tip_timestamp(&reader, &catalog.cursor).await?;
    eyre::ensure!(
        store::forks_agree(
            &catalog.context.forks,
            &chain.chain_spec().display_hardforks().to_string(),
            tip_timestamp,
        ),
        "corpus fork schedule mismatch"
    );
    Ok(reader)
}

/// Replays the listed `blocks` of a published corpus on `workers` threads, as [`run`] does a
/// range, then passes each verified block, its input and its execution to `on_block`.
pub fn run_blocks<C: Chain, K: FullConsensus<TempoPrimitives>>(
    store: Store,
    mut catalog: Catalog,
    blocks: &[u64],
    chain: C,
    consensus: K,
    workers: usize,
    on_block: impl Fn(&Arc<Input>, &RecoveredBlock<Block>, &Executed) -> eyre::Result<()> + Sync,
) -> eyre::Result<()> {
    ensure_context(&catalog.context, &chain)?;
    eyre::ensure!(workers > 0, "num-tasks must be positive");
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?;
    // A lease of our own, as in [run]; workers stop once it may expire.
    let lease = store.lease_published(&runtime, &mut catalog, || {})?;
    let reader = runtime.block_on(open(&store, &catalog, &chain))?;
    let started = Instant::now();
    let next = AtomicUsize::new(0);
    let replay =
        || -> eyre::Result<()> {
            while let Some(&block) = blocks.get(next.fetch_add(1, Ordering::Relaxed)) {
                eyre::ensure!(
                    !lease.expiring(),
                    "replay lease expires before it can be renewed"
                );
                let replayed =
                    runtime.block_on(async {
                        let (record, input) = store::published(&reader, block).await?;
                        let mut cases = Vec::with_capacity(record.cases.len());
                        for ordinal in record.first_tx..record.first_tx + record.transactions {
                            let key = store::transaction_key(ordinal);
                            cases.push(reader.get(key).await?.ok_or_else(|| {
                                eyre::eyre!("missing transaction record {ordinal}")
                            })?);
                        }
                        eyre::Ok((record, input, cases))
                    });
                if let Err(error) = replayed.and_then(|(record, input, cases)| {
                    let (block, executed) = verify(&chain, &consensus, &input, &cases, &record)?;
                    on_block(&input, &block, &executed)
                }) {
                    // Stop the other workers too.
                    next.store(blocks.len(), Ordering::Relaxed);
                    return Err(error.wrap_err(format!("block {block}")));
                }
            }
            Ok(())
        };
    let result = std::thread::scope(|scope| {
        let threads: Vec<_> = (0..workers).map(|_| scope.spawn(replay)).collect();
        threads.into_iter().try_for_each(|thread| {
            thread
                .join()
                .map_err(|_| eyre::eyre!("corpus worker panicked"))?
        })
    });
    let closed = runtime.block_on(reader.close());
    let expiring = lease.expiring();
    let released = lease.release(&runtime, &store);
    let finished = result.and(closed.map_err(eyre::Report::from));
    if expiring {
        released.and(finished)?;
    } else {
        finished.and(released)?;
    }
    info!(
        blocks = blocks.len(),
        workers,
        seconds = started.elapsed().as_secs_f64(),
        "Corpus replay verified"
    );
    Ok(())
}

/// Fetching owns serialized reservations until ownership moves to a worker.
async fn feed_pages(
    reader: &Arc<DbReader>,
    mut pages: mpsc::Receiver<Vec<Record>>,
    tasks: &mut JoinSet<eyre::Result<()>>,
    sender: Sender<Ready>,
    budget: Arc<Semaphore>,
    cancellation: &CancellationToken,
) -> eyre::Result<()> {
    let space = Arc::new(Notify::new());
    let mut records = Vec::<Record>::new().into_iter().peekable();
    let mut closed = false;
    let fetch_tasks = env_usize("TEMPO_CORPUS_FETCH_TASKS").unwrap_or(64);
    // Reserve whole read batches before opening scans, then transfer exact byte
    // permits to individual ready records. No task acquires a second reservation
    // while retaining its first, including when a record fills the entire budget.
    let total = budget.available_permits();
    let batch_limit = total.min(8 * 1024 * 1024);
    loop {
        eyre::ensure!(!cancellation.is_cancelled(), "corpus replay cancelled");
        while tasks.len() < fetch_tasks {
            let Some(record) = records.next() else { break };
            let (mut end, mut bytes) = (record.number + 1, record.bytes);
            let mut batch = vec![record];
            // Batches never span pages, so an unfiltered page under the byte limit is one
            // scan task; read parallelism comes from pages in flight under the byte budget.
            while let Some(next) =
                records.next_if(|next| next.number == end && bytes + next.bytes <= batch_limit)
            {
                (end, bytes) = (next.number + 1, bytes + next.bytes);
                batch.push(next);
            }
            // A batch over the limit is a single record; one over the whole budget would wait
            // for permits that never exist.
            eyre::ensure!(
                bytes <= total,
                "corpus record of {bytes} bytes exceeds the {total}-byte replay budget (TEMPO_CORPUS_BUDGET_MIB)"
            );
            let permits = u32::try_from(bytes)?;
            let sender = sender.clone();
            let reader = reader.clone();
            let budget = budget.clone();
            let space = space.clone();
            tasks.spawn(async move {
                let waiting = Instant::now();
                let mut reservation = budget.acquire_many_owned(permits).await?;
                let budget_wait = waiting.elapsed();
                let mut queue_wait = Duration::ZERO;
                let mut payloads = store::PayloadScan::open(&reader, &batch).await?;
                for record in batch {
                    let (block, cases) = payloads.next(&record).await?;
                    let permit = reservation.split(record.bytes).expect("batch sum reserved");
                    let mut ready = Ready {
                        record,
                        bytes: block,
                        cases,
                        space: space.clone(),
                        _reservation: permit,
                    };
                    loop {
                        // Register before checking capacity so a receive between
                        // try_send and await cannot leave this producer asleep.
                        let notified = space.notified();
                        tokio::pin!(notified);
                        notified.as_mut().enable();
                        match sender.try_send(ready) {
                            Ok(()) => break,
                            Err(TrySendError::Full(item)) => ready = item,
                            Err(TrySendError::Disconnected(_)) => {
                                eyre::bail!("execution workers disconnected")
                            }
                        }
                        let waiting = Instant::now();
                        notified.await;
                        queue_wait += waiting.elapsed();
                    }
                }
                payloads.finish().await?;
                tracing::debug!(
                    target: "tempo::corpus::feed",
                    budget_us = budget_wait.as_micros() as u64,
                    queue_us = queue_wait.as_micros() as u64,
                    bytes,
                    "Producer waits (overlap across tasks)"
                );
                Ok(())
            });
        }
        if closed && records.peek().is_none() && tasks.is_empty() {
            return Ok(());
        }
        tokio::select! {
            result = tasks.join_next(), if !tasks.is_empty() => {
                result.expect("nonempty reader tasks")??;
            }
            page = pages.recv(), if !closed && records.peek().is_none() && tasks.len() < 64 => {
                match page {
                    Some(page) => records = page.into_iter().peekable(),
                    None => closed = true,
                }
            }
            // The token is a polled flag; re-check it while every arm is blocked.
            _ = tokio::time::sleep(Duration::from_millis(25)) => {}
        }
    }
}

/// Locate independent cases without walking all preceding block metadata.
async fn transaction_range(
    reader: &DbReader,
    catalog: &Catalog,
    from: u64,
    to: u64,
) -> eyre::Result<Range<u64>> {
    let mut bounds = [0; 2];
    for (bound, ordinal) in bounds.iter_mut().zip([from, to - 1]) {
        let (mut low, mut high) = (catalog.context.start, catalog.cursor.next);
        // Metadata of the final `high`: the first block whose ordinals end after `ordinal`.
        let mut found = None;
        while low < high {
            let mid = low + (high - low) / 2;
            let record = store::metadata(reader, mid).await?;
            let end = record
                .first_tx
                .checked_add(record.transactions)
                .ok_or_eyre("ordinal overflow")?;
            if end <= ordinal {
                low = mid + 1;
            } else {
                high = mid;
                found = Some(record);
            }
        }
        let record = found.ok_or_eyre("missing transaction metadata")?;
        eyre::ensure!(
            record.first_tx <= ordinal,
            "transaction ordinal metadata gap"
        );
        *bound = low;
    }
    Ok(bounds[0]..bounds[1] + 1)
}

async fn feed_catalog(
    reader: &Arc<DbReader>,
    catalog: &Catalog,
    range: Range<u64>,
    standalone: Option<(u64, u64)>,
    sender: Sender<Ready>,
    budget: Arc<Semaphore>,
    cancellation: &CancellationToken,
) -> eyre::Result<(u64, u64, u64)> {
    // One pool spans the entire range, so a slow payload batch cannot stall
    // unrelated reads at a metadata page boundary.
    let mut tasks = JoinSet::new();
    let (pages, receiver) = mpsc::channel(1);
    let result = tokio::try_join!(
        read_catalog(reader, catalog, range, standalone, pages, cancellation),
        feed_pages(reader, receiver, &mut tasks, sender, budget, cancellation),
    );
    // The sibling future is dropped on error. Abort and join its payload tasks
    // before the caller closes the pinned reader, preserving the original error.
    tasks.shutdown().await;
    result.map(|(totals, ())| totals)
}

async fn read_catalog(
    reader: &Arc<DbReader>,
    catalog: &Catalog,
    range: Range<u64>,
    standalone: Option<(u64, u64)>,
    pages: mpsc::Sender<Vec<Record>>,
    cancellation: &CancellationToken,
) -> eyre::Result<(u64, u64, u64)> {
    let cursor = if range.start == catalog.context.start {
        store::Cursor::initial(&catalog.context)?
    } else {
        let previous = store::metadata(reader, range.start - 1).await?;
        let mut cursor = store::Cursor {
            next: previous.number,
            tx: previous.first_tx,
            parent: previous.parent,
        };
        cursor.advance(&previous)?;
        cursor
    };
    let initial_tx = cursor.tx;
    let mut totals = (0, 0, 0);
    let mut metadata = store::MetadataPages::open(reader, cursor, range.end).await?;
    while metadata.cursor.next < range.end {
        // Reserve before reading: only one queued/in-progress metadata page,
        // in addition to the current page and descriptors owned by bounded tasks.
        let slot = pages.reserve().await?;
        eyre::ensure!(!cancellation.is_cancelled(), "metadata read cancelled");
        let mut page = metadata.next_page().await?;
        if let Some((from, to)) = standalone {
            page.retain(|r| {
                r.transactions > 0 && r.first_tx < to && r.first_tx + r.transactions > from
            });
        }
        for record in &page {
            totals.0 += 1;
            totals.1 += standalone.map_or(record.transactions, |(from, to)| {
                to.min(record.first_tx + record.transactions) - from.max(record.first_tx)
            });
            totals.2 += record.gas;
        }
        // An empty filtered page is not EOF; standalone replay can skip pages.
        slot.send(page);
    }
    let cursor = metadata.cursor;
    if range.end == catalog.cursor.next {
        eyre::ensure!(cursor == catalog.cursor, "final metadata boundary mismatch");
    } else {
        let next = store::metadata(reader, range.end).await?;
        eyre::ensure!(
            cursor.parent == next.parent && cursor.tx == next.first_tx,
            "metadata boundary mismatch"
        );
    }
    eyre::ensure!(
        totals.1 == standalone.map_or(cursor.tx - initial_tx, |(from, to)| to - from),
        "metadata transaction coverage mismatch"
    );
    eyre::ensure!(
        standalone.is_some() || totals.0 == range.end - range.start,
        "metadata block coverage mismatch"
    );
    Ok(totals)
}

/// Checks the corpus was captured from `chain`: its chain ID, genesis and, for a zone, portal.
fn ensure_context(context: &Context, chain: &impl Chain) -> eyre::Result<()> {
    let spec = chain.chain_spec();
    eyre::ensure!(
        context.chain_id == spec.chain_id()
            && context.genesis == spec.genesis_hash().to_string()
            && context.portal == chain.portal(),
        "corpus chain context mismatch"
    );
    Ok(())
}

/// Parses a `usize` tuning override from the environment; unset or invalid means `None`.
fn env_usize(name: &str) -> Option<usize> {
    std::env::var(name).ok()?.parse().ok()
}

/// Decodes a published block, its checked transaction records and its phase expectations.
fn decode_record<'a>(
    input: &'a Input,
    cases: &[Bytes],
    record: &Record,
) -> eyre::Result<(Vec<Case>, RecoveredBlock<Block>, &'a Phases)> {
    eyre::ensure!(
        cases.len() == record.cases.len(),
        "transaction count mismatch"
    );
    let cases = cases
        .iter()
        .zip(&record.cases)
        .enumerate()
        .map(|(i, (bytes, expected))| {
            store::decode_case(bytes, expected, record.first_tx + i as u64)
        })
        .collect::<eyre::Result<_>>()?;
    let block = decode_block(&input.block, input.number, B256::from(input.parent))?;
    let phases = input
        .phases
        .as_ref()
        .ok_or_eyre("missing phase expectations")?;
    Ok((cases, block, phases))
}

/// Verifies one published block: executes it from its record alone and checks every
/// transaction against its stored record, consensus rules and the historical changesets.
/// Returns the block and its execution.
pub fn verify<C, K>(
    chain: &C,
    consensus: &K,
    input: &Arc<Input>,
    cases: &[Bytes],
    record: &Record,
) -> eyre::Result<(RecoveredBlock<Block>, Executed)>
where
    C: Chain,
    K: FullConsensus<TempoPrimitives> + ?Sized,
{
    let (expected, block, phases) = decode_record(input, cases, record)?;
    let executed = execute_block(
        &chain.replaying(input)?,
        consensus,
        &View::new(input.clone()),
        &block,
        record.first_tx,
        Some((&expected, phases)),
    )?;
    verify_changesets(&executed.bundle, &input.changeset()?, input.number)?;
    eyre::ensure!(
        executed.transactions.len() as u64 == record.transactions && executed.gas == record.gas,
        "transaction/gas totals mismatch"
    );
    Ok((block, executed))
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy_primitives::Address;
    use tempo_chainspec::spec::DEV;
    use tempo_evm::TempoEvmConfig;

    #[test]
    fn context_pins_the_chain_and_its_kind() {
        let chain = TempoEvmConfig::new(DEV.clone());
        let mut context = Context {
            chain_id: DEV.chain_id(),
            genesis: DEV.genesis_hash().to_string(),
            forks: String::new(),
            start: 1,
            parent: B256::ZERO.to_string(),
            first_tx: 0,
            portal: None,
        };
        ensure_context(&context, &chain).unwrap();
        // A zone corpus does not replay as Tempo L1, even under the same chain ID and genesis.
        context.portal = Some(Address::repeat_byte(1));
        assert_eq!(
            ensure_context(&context, &chain).unwrap_err().to_string(),
            "corpus chain context mismatch"
        );
        context.portal = None;
        context.chain_id += 1;
        assert_eq!(
            ensure_context(&context, &chain).unwrap_err().to_string(),
            "corpus chain context mismatch"
        );
    }

    /// Both entry points the replay CLIs call refuse a corpus of the other kind before reading it.
    #[test]
    fn range_and_block_replay_refuse_a_zone_corpus_on_tempo() {
        let chain = TempoEvmConfig::new(DEV.clone());
        let consensus = tempo_evm::consensus::TempoConsensus::new(DEV.clone());
        let mut catalog = store::tests::catalog(1, 1, 0);
        catalog.context.chain_id = DEV.chain_id();
        catalog.context.genesis = DEV.genesis_hash().to_string();
        catalog.context.portal = Some(Address::repeat_byte(1));
        let on_block = |_: &Arc<Input>, _: &RecoveredBlock<Block>, _: &Executed| Ok(());
        let range = run(
            store::tests::in_memory("zone"),
            catalog.clone(),
            1..2,
            chain.clone(),
            consensus.clone(),
            1,
            None,
            CancellationToken::new(),
            on_block,
        );
        assert_eq!(
            range.unwrap_err().to_string(),
            "corpus chain context mismatch"
        );
        let blocks = run_blocks(
            store::tests::in_memory("zone"),
            catalog,
            &[1],
            chain,
            consensus,
            1,
            on_block,
        );
        assert_eq!(
            blocks.unwrap_err().to_string(),
            "corpus chain context mismatch"
        );
    }
}
