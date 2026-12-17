//! Cooperative `AsyncDatabase` fiber batcher (`AsyncEvmdbBatcher`) over `EvmdbRadixStateView`
//! using `evm2::Evm::transact_async` (`corosensei` fibers).
//!
//! When `TempoPublicMixPredictor` has already prefetched statically/statistically known keys in
//! Stage 1, any remaining dynamic contract transactions (e.g., Vault / ZonePortal / KeychainAuth /
//! StablecoinDEX / MPP before stats warm up, or calldata-derived mapping slots) run concurrently on
//! lightweight cooperative fibers. Whenever a fiber hits a cold uncached state key, ONLY that fiber
//! suspends (zero re-execution from tx start!), all suspended fibers across all worker threads batch
//! their misses into ONE multi-core `io_uring` `get_batch_*` call, and every fiber resumes right
//! at the suspending `SLOAD` / account load!

use std::{
    future::Future,
    marker::PhantomData,
    pin::Pin,
    sync::{
        Arc, Barrier,
        atomic::{AtomicBool, AtomicPtr, AtomicUsize, Ordering},
    },
    task::{Context, Poll, Waker},
    thread::JoinHandle,
};

use alloy_consensus::transaction::Recovered;
use alloy_eips::eip2718::Typed2718;
use alloy_primitives::{Address, B256, U256};
use evm2::{
    AccountInfo, Evm, EvmTypes,
    bytecode::Bytecode as Evm2Bytecode,
    env::BlockEnv,
    evm::r#async::{AsyncDatabase, AsyncDb},
    interpreter::Word,
};
use evmdb_radix::StateKey;
use parking_lot::{Mutex, RwLock};
use tempodb_primitives::H256;

use crate::{EvmdbRadixStateView, RadixViewError, radix_view::RadixRamCaches};

/// Telemetry returned by [`AsyncEvmdbBatcher::prewarm_fibers`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct AsyncBatcherReport {
    /// Number of transactions executed through cooperative async fibers.
    pub fibers_run: usize,
    /// Number of batched multi-core `io_uring` prefetch waves triggered by cold misses.
    pub io_waves: usize,
    /// Number of unpredicted cold account keys discovered and fetched.
    pub unpredicted_accounts: usize,
    /// Number of unpredicted cold storage keys discovered and fetched.
    pub unpredicted_storage: usize,
    /// Co-located Merkle `PageRevealHint`s returned inline from the batched NVMe reads.
    pub reveal_hints_collected: u64,
}

/// Shared state backing [`AsyncRadixFiberDb`] across cooperative fibers.
#[derive(Debug)]
struct SharedFiberState {
    /// Lock-free read-only snapshot pointer active during fiber polling phases (mutated ONLY by
    /// worker 0 while all other workers are parked between barriers).
    caches_ptr: AtomicPtr<RadixRamCaches>,
    caches: RwLock<RadixRamCaches>,
    misses: Mutex<Vec<StateKey>>,
}

impl SharedFiberState {
    #[inline]
    fn with_caches<R>(&self, f: impl FnOnce(&RadixRamCaches) -> R) -> R {
        let ptr = self.caches_ptr.load(Ordering::Acquire);
        if !ptr.is_null() {
            // SAFETY: while polling fibers, caches_ptr points to a live RadixRamCaches
            // exclusively immutable until Barrier A is reached by all worker threads.
            f(unsafe { &*ptr })
        } else {
            f(&self.caches.read())
        }
    }
}

/// [`AsyncDatabase`] implementation backed by [`EvmdbRadixStateView`]'s RAM cache.
///
/// Serves already-prefetched accounts/storage/bytecodes immediately (`Poll::Ready` with zero
/// suspension), and on any cold miss records the missing [`StateKey`] and suspends the calling
/// `corosensei` fiber once so the outer batcher can satisfy all fibers' misses in ONE multi-core
/// `io_uring` `get_batch_*` call!
#[derive(Clone, Debug)]
pub struct AsyncRadixFiberDb {
    shared: Arc<SharedFiberState>,
}

impl AsyncRadixFiberDb {
    fn new(shared: Arc<SharedFiberState>) -> Self {
        Self { shared }
    }
}

struct AccountLookupFuture {
    shared: Arc<SharedFiberState>,
    address: Address,
    yielded: bool,
}

impl Future for AccountLookupFuture {
    type Output = Result<Option<AccountInfo>, RadixViewError>;

    fn poll(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<Self::Output> {
        if let Some(hit) = self
            .shared
            .with_caches(|c| c.get_cached_account(&self.address))
        {
            return Poll::Ready(Ok(hit));
        }
        if !self.yielded {
            self.yielded = true;
            self.shared
                .misses
                .lock()
                .push(StateKey::Account(tempodb_primitives::Address(
                    self.address.0.0,
                )));
            return Poll::Pending;
        }
        Poll::Ready(Ok(None))
    }
}

struct StorageLookupFuture {
    shared: Arc<SharedFiberState>,
    address: Address,
    key: Word,
    yielded: bool,
}

impl Future for StorageLookupFuture {
    type Output = Result<Word, RadixViewError>;

    fn poll(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<Self::Output> {
        if let Some(hit) = self
            .shared
            .with_caches(|c| c.get_cached_storage(&self.address, &self.key))
        {
            return Poll::Ready(Ok(hit));
        }
        if !self.yielded {
            self.yielded = true;
            self.shared.misses.lock().push(StateKey::Storage {
                addr: tempodb_primitives::Address(self.address.0.0),
                slot: H256(self.key.to_be_bytes::<32>()),
            });
            return Poll::Pending;
        }
        Poll::Ready(Ok(U256::ZERO))
    }
}

impl AsyncDatabase for AsyncRadixFiberDb {
    type Error = RadixViewError;

    fn get_account(
        &mut self,
        address: Address,
    ) -> impl Future<Output = Result<Option<AccountInfo>, Self::Error>> + Send + '_ {
        AccountLookupFuture {
            shared: Arc::clone(&self.shared),
            address,
            yielded: false,
        }
    }

    fn get_code_by_hash(
        &mut self,
        code_hash: B256,
    ) -> impl Future<Output = Result<Evm2Bytecode, Self::Error>> + Send + '_ {
        let hit = self
            .shared
            .with_caches(|c| c.get_cached_code(&code_hash))
            .unwrap_or_default();
        std::future::ready(Ok(hit))
    }

    fn get_storage(
        &mut self,
        address: Address,
        key: Word,
    ) -> impl Future<Output = Result<Word, Self::Error>> + Send + '_ {
        StorageLookupFuture {
            shared: Arc::clone(&self.shared),
            address,
            key,
            yielded: false,
        }
    }

    fn get_block_hash(
        &mut self,
        number: Word,
    ) -> impl Future<Output = Result<B256, Self::Error>> + Send + '_ {
        let bn: u64 = number.try_into().unwrap_or(u64::MAX);
        let hit = self
            .shared
            .with_caches(|c| c.get_cached_block_hash(bn))
            .unwrap_or(B256::ZERO);
        std::future::ready(Ok(hit))
    }
}

/// Cooperative multi-threaded fiber batcher over [`EvmdbRadixStateView`] using
/// `evm2::Evm::transact_async`.
#[derive(Clone, Copy, Debug, Default)]
pub struct AsyncEvmdbBatcher;

impl AsyncEvmdbBatcher {
    /// Runs `txs` concurrently across `workers` threads using cooperative
    /// `evm2::Evm::transact_async` fibers (up to `fibers_per_worker` fibers active per thread).
    ///
    /// Every cold miss suspends its fiber and is drained across ALL threads at a barrier into ONE
    /// multi-core `io_uring` `view.prefetch_state_keys` call, then all fibers resume right at
    /// the suspending instruction!
    pub fn prewarm_fibers<T, MakeEvm>(
        view: &mut EvmdbRadixStateView,
        txs: &[Recovered<T::Tx>],
        workers: usize,
        fibers_per_worker: usize,
        make_evm: MakeEvm,
    ) -> eyre::Result<AsyncBatcherReport>
    where
        T: EvmTypes,
        T::Tx: Typed2718 + Sync,
        MakeEvm: Fn(AsyncDb<AsyncRadixFiberDb>) -> Evm<'static, T> + Sync,
    {
        Self::prewarm_fibers_with_tls_swap(view, txs, workers, fibers_per_worker, make_evm, |_| {})
    }

    /// Same as Self::prewarm_fibers, with an optional per-fiber TLS swap callback invoked
    /// immediately before and after each fiber poll() so precompile stacks holding thread-local
    /// contexts such as Tempo StorageCtx suspend and resume cleanly across fibers.
    pub fn prewarm_fibers_with_tls_swap<T, MakeEvm, SwapTls>(
        view: &mut EvmdbRadixStateView,
        txs: &[Recovered<T::Tx>],
        workers: usize,
        fibers_per_worker: usize,
        make_evm: MakeEvm,
        swap_tls: SwapTls,
    ) -> eyre::Result<AsyncBatcherReport>
    where
        T: EvmTypes,
        T::Tx: Typed2718 + Sync,
        MakeEvm: Fn(AsyncDb<AsyncRadixFiberDb>) -> Evm<'static, T> + Sync,
        SwapTls: Fn(&mut usize) + Sync,
    {
        let mut report = AsyncBatcherReport {
            fibers_run: txs.len(),
            ..Default::default()
        };
        if txs.is_empty() {
            return Ok(report);
        }

        let n_workers = workers.max(1).min(txs.len());
        let window = fibers_per_worker.max(1);
        let shared = Arc::new(SharedFiberState {
            caches_ptr: AtomicPtr::new(std::ptr::null_mut()),
            caches: RwLock::new(view.take_ram_caches()),
            misses: Mutex::new(Vec::new()),
        });

        let chunk_size = txs.len().div_ceil(n_workers);
        let max_batches = chunk_size.div_ceil(window);
        let barrier = Barrier::new(n_workers);
        let any_pending = AtomicBool::new(false);
        let round_continue = AtomicBool::new(false);
        let leader_err: Mutex<Option<eyre::Report>> = Mutex::new(None);
        let wave_stats: Mutex<(usize, usize, usize, u64)> = Mutex::new((0, 0, 0, 0));

        // Safety/soundness: we pass a raw pointer to `view` ONLY used by worker 0 while all other
        // workers are parked between barrier_a and barrier_b (exclusive access guaranteed!).
        let view_ptr = view as *mut EvmdbRadixStateView as usize;

        std::thread::scope(|scope| {
            for wid in 0..n_workers {
                let start = wid * chunk_size;
                let end = (start + chunk_size).min(txs.len());
                let my_txs = if start < end { &txs[start..end] } else { &[] };
                let shared = Arc::clone(&shared);
                let barrier = &barrier;
                let any_pending = &any_pending;
                let round_continue = &round_continue;
                let leader_err = &leader_err;
                let wave_stats = &wave_stats;
                let make_evm = &make_evm;
                let swap_tls = &swap_tls;

                scope.spawn(move || {
                    let mut evms: Vec<Evm<'static, T>> = (0..window.min(my_txs.len().max(1)))
                        .map(|_| make_evm(AsyncDb::new(AsyncRadixFiberDb::new(Arc::clone(&shared)))))
                        .collect();

                    let waker = Waker::noop();
                    let mut cx = Context::from_waker(waker);

                    for batch_idx in 0..max_batches {
                        let b_start = batch_idx * window;
                        let b_end = (b_start + window).min(my_txs.len());
                        let slice = if b_start < b_end {
                            &my_txs[b_start..b_end]
                        } else {
                            &[]
                        };

                        // Reset each worker EVM's internal CacheDB before starting its batch tx so
                        // every tx observes the latest shared RAM cache cleanly.
                        for evm in evms.iter_mut().take(slice.len()) {
                            let cache = &mut evm.overlay_db_mut().cache;
                            cache.accounts.clear();
                            cache.storage.clear();
                            cache.deleted.clear();
                            cache.block_hashes.clear();
                            cache.contracts.clear();
                            cache.contracts.insert(
                                alloy_primitives::KECCAK256_EMPTY,
                                Evm2Bytecode::default(),
                            );
                        }

                        // Pin one transact_async future + per-fiber TLS slot per active tx.
                        let mut futs: Vec<(Option<Pin<Box<dyn Future<Output = ()> + '_>>>, usize)> =
                            evms.iter_mut()
                                .zip(slice.iter())
                                .map(|(evm, tx)| {
                                    let fut = async move {
                                        let _ = evm.transact_async(tx).await;
                                    };
                                    (
                                        Some(Box::pin(fut) as Pin<Box<dyn Future<Output = ()> + '_>>),
                                        0usize,
                                    )
                                })
                                .collect();

                        // Maximum cooperative miss rounds per batch (prevents infinite loops on bad state).
                        for _round in 0..8 {
                            let mut local_pending = false;
                            for (slot, tls_slot) in &mut futs {
                                if let Some(fut) = slot.as_mut() {
                                    swap_tls(tls_slot);
                                    let poll_res = fut.as_mut().poll(&mut cx);
                                    swap_tls(tls_slot);
                                    match poll_res {
                                        Poll::Ready(()) => *slot = None,
                                        Poll::Pending => local_pending = true,
                                    }
                                }
                            }

                            if local_pending {
                                any_pending.store(true, Ordering::Release);
                            }

                            // Barrier A: all workers finished polling this wave.
                            barrier.wait();

                            if wid == 0 {
                                let has_pending = any_pending.swap(false, Ordering::AcqRel);
                                let batch_misses = std::mem::take(&mut *shared.misses.lock());
                                let had_misses = !batch_misses.is_empty();
                                if had_misses {
                                    // SAFETY: all other workers are parked at Barrier B below;
                                    // wid == 0 has exclusive access to `view` and `shared.caches`.
                                    let view_mut = unsafe { &mut *(view_ptr as *mut EvmdbRadixStateView) };
                                    let caches = std::mem::take(&mut *shared.caches.write());
                                    view_mut.restore_ram_caches(caches);
                                    match view_mut.prefetch_state_keys(&batch_misses) {
                                        Ok(rep) => {
                                            let mut ws = wave_stats.lock();
                                            ws.0 += 1;
                                            ws.1 += rep.fetched_accounts;
                                            ws.2 += rep.fetched_storage;
                                            ws.3 += rep.reveal_hints_collected as u64;
                                        }
                                        Err(e) => {
                                            *leader_err.lock() = Some(e);
                                        }
                                    }
                                    *shared.caches.write() = view_mut.take_ram_caches();
                                }
                                round_continue.store(
                                    has_pending && had_misses && leader_err.lock().is_none(),
                                    Ordering::Release,
                                );
                            }

                            // Barrier B: cache is updated; every worker reads immutable round_continue.
                            barrier.wait();

                            if !round_continue.load(Ordering::Acquire) {
                                break;
                            }
                        }

                        // Drop futures before next window iteration re-borrows `evms`!
                        drop(futs);
                    }
                });
            }
        });

        // Restore caches back into `view` in O(1)!
        let final_caches = std::mem::take(&mut *shared.caches.write());
        view.restore_ram_caches(final_caches);

        if let Some(err) = leader_err.into_inner() {
            return Err(err);
        }

        let (io_waves, unpredicted_accounts, unpredicted_storage, reveal_hints_collected) =
            wave_stats.into_inner();
        report.io_waves = io_waves;
        report.unpredicted_accounts = unpredicted_accounts;
        report.unpredicted_storage = unpredicted_storage;
        report.reveal_hints_collected = reveal_hints_collected;

        Ok(report)
    }
}

/// Active per-block job dispatched to persistent AsyncBatcherPool workers.
struct PoolBlockJob<T: EvmTypes> {
    txs_ptr: usize,
    txs_len: usize,
    view_ptr: usize,
    block_env: BlockEnv<T>,
}

struct PoolShared<T: EvmTypes> {
    fiber_shared: Arc<SharedFiberState>,
    start_barrier: Barrier,
    end_barrier: Barrier,
    wave_barrier: Barrier,
    any_pending: AtomicBool,
    round_continue: AtomicBool,
    shutdown: AtomicBool,
    job: Mutex<Option<PoolBlockJob<T>>>,
    leader_err: Mutex<Option<eyre::Report>>,
    wave_stats: Mutex<(usize, usize, usize, u64)>,
    n_workers: usize,
    fibers_per_worker: usize,
    active_batches: AtomicUsize,
}

/// Persistent worker pool for AsyncEvmdbBatcher that reuses OS worker threads, per-fiber
/// Evm instances, and corosensei DefaultStack allocations across blocks --
/// eliminating per-block Evm::new and mmap/munmap TLB shootdowns!
pub struct AsyncBatcherPool<T: EvmTypes + 'static> {
    shared: Arc<PoolShared<T>>,
    handles: Vec<JoinHandle<()>>,
    _marker: PhantomData<fn() -> T>,
}

impl<T: EvmTypes + 'static> AsyncBatcherPool<T>
where
    T::Tx: Typed2718 + Sync,
    T::BlockEnvExt: Clone + Send + Sync,
{
    /// Spawns workers persistent threads, each owning fibers_per_worker reusable Evm
    /// instances and corosensei coroutine stacks.
    pub fn new<MakeEvm, SwapTls>(
        workers: usize,
        fibers_per_worker: usize,
        make_evm: MakeEvm,
        swap_tls: SwapTls,
    ) -> Self
    where
        MakeEvm: Fn(AsyncDb<AsyncRadixFiberDb>) -> Evm<'static, T> + Send + Sync + 'static,
        SwapTls: Fn(&mut usize) + Send + Sync + 'static,
    {
        let n_workers = workers.max(1);
        let window = fibers_per_worker.max(1);
        let fiber_shared = Arc::new(SharedFiberState {
            caches_ptr: AtomicPtr::new(std::ptr::null_mut()),
            caches: RwLock::new(RadixRamCaches::default()),
            misses: Mutex::new(Vec::new()),
        });
        let shared = Arc::new(PoolShared {
            fiber_shared,
            start_barrier: Barrier::new(n_workers + 1),
            end_barrier: Barrier::new(n_workers + 1),
            wave_barrier: Barrier::new(n_workers),
            any_pending: AtomicBool::new(false),
            round_continue: AtomicBool::new(false),
            shutdown: AtomicBool::new(false),
            job: Mutex::new(None),
            leader_err: Mutex::new(None),
            wave_stats: Mutex::new((0, 0, 0, 0)),
            n_workers,
            fibers_per_worker: window,
            active_batches: AtomicUsize::new(0),
        });
        let make_evm = Arc::new(make_evm);
        let swap_tls = Arc::new(swap_tls);

        let mut handles = Vec::with_capacity(n_workers);
        for wid in 0..n_workers {
            let shared = Arc::clone(&shared);
            let make_evm = Arc::clone(&make_evm);
            let swap_tls = Arc::clone(&swap_tls);
            handles.push(std::thread::spawn(move || {
                let mut evms: Vec<Evm<'static, T>> = (0..window)
                    .map(|_| {
                        make_evm(AsyncDb::new(AsyncRadixFiberDb::new(Arc::clone(
                            &shared.fiber_shared,
                        ))))
                    })
                    .collect();
                let waker = Waker::noop();
                let mut cx = Context::from_waker(waker);

                loop {
                    shared.start_barrier.wait();
                    if shared.shutdown.load(Ordering::Acquire) {
                        break;
                    }

                    let (txs_ptr, txs_len, view_ptr, block_env) = {
                        let j = shared.job.lock();
                        let j = j.as_ref().expect("pool job missing");
                        (j.txs_ptr, j.txs_len, j.view_ptr, j.block_env.clone())
                    };
                    let max_batches = shared.active_batches.load(Ordering::Acquire);

                    // SAFETY: main thread holds txs slice alive until end_barrier completes.
                    let all_txs: &[Recovered<T::Tx>] = if txs_len == 0 {
                        &[]
                    } else {
                        unsafe {
                            std::slice::from_raw_parts(
                                txs_ptr as *const Recovered<T::Tx>,
                                txs_len,
                            )
                        }
                    };

                    let chunk_size = txs_len.div_ceil(shared.n_workers);
                    let start = wid * chunk_size;
                    let end = (start + chunk_size).min(txs_len);
                    let my_txs = if start < end { &all_txs[start..end] } else { &[] };

                    for evm in evms.iter_mut() {
                        evm.set_block(block_env.clone());
                    }

                    for batch_idx in 0..max_batches {
                        let b_start = batch_idx * window;
                        let b_end = (b_start + window).min(my_txs.len());
                        let slice = if b_start < b_end {
                            &my_txs[b_start..b_end]
                        } else {
                            &[]
                        };

                        for evm in evms.iter_mut().take(slice.len()) {
                            let cache = &mut evm.overlay_db_mut().cache;
                            cache.accounts.clear();
                            cache.storage.clear();
                            cache.deleted.clear();
                            cache.block_hashes.clear();
                            cache.contracts.clear();
                            cache.contracts.insert(
                                alloy_primitives::KECCAK256_EMPTY,
                                Evm2Bytecode::default(),
                            );
                        }

                        let mut futs: Vec<(Option<Pin<Box<dyn Future<Output = ()> + '_>>>, usize)> =
                            evms.iter_mut()
                                .zip(slice.iter())
                                .map(|(evm, tx)| {
                                    let fut = async move {
                                        let _ = evm.transact_async(tx).await;
                                    };
                                    (
                                        Some(Box::pin(fut)
                                            as Pin<Box<dyn Future<Output = ()> + '_>>),
                                        0usize,
                                    )
                                })
                                .collect();

                        for _round in 0..8 {
                            let mut local_pending = false;
                            for (slot, tls_slot) in &mut futs {
                                if let Some(fut) = slot.as_mut() {
                                    swap_tls(tls_slot);
                                    let poll_res = fut.as_mut().poll(&mut cx);
                                    swap_tls(tls_slot);
                                    match poll_res {
                                        Poll::Ready(()) => *slot = None,
                                        Poll::Pending => local_pending = true,
                                    }
                                }
                            }

                            if local_pending {
                                shared.any_pending.store(true, Ordering::Release);
                            }

                            shared.wave_barrier.wait();

                            if wid == 0 {
                                let has_pending =
                                    shared.any_pending.swap(false, Ordering::AcqRel);
                                let batch_misses =
                                    std::mem::take(&mut *shared.fiber_shared.misses.lock());
                                let had_misses = !batch_misses.is_empty();
                                if had_misses {
                                    // SAFETY: all other workers are parked at wave_barrier below;
                                    // wid 0 has exclusive access to view & caches_ptr.
                                    let view_mut =
                                        unsafe { &mut *(view_ptr as *mut EvmdbRadixStateView) };
                                    shared
                                        .fiber_shared
                                        .caches_ptr
                                        .store(std::ptr::null_mut(), Ordering::Release);
                                    let caches =
                                        std::mem::take(&mut *shared.fiber_shared.caches.write());
                                    view_mut.restore_ram_caches(caches);
                                    match view_mut.prefetch_state_keys(&batch_misses) {
                                        Ok(rep) => {
                                            let mut ws = shared.wave_stats.lock();
                                            ws.0 += 1;
                                            ws.1 += rep.fetched_accounts;
                                            ws.2 += rep.fetched_storage;
                                            ws.3 += rep.reveal_hints_collected as u64;
                                        }
                                        Err(e) => {
                                            *shared.leader_err.lock() = Some(e);
                                        }
                                    }
                                    let mut guard = shared.fiber_shared.caches.write();
                                    *guard = view_mut.take_ram_caches();
                                    let ptr = &mut *guard as *mut RadixRamCaches;
                                    shared
                                        .fiber_shared
                                        .caches_ptr
                                        .store(ptr, Ordering::Release);
                                }
                                shared.round_continue.store(
                                    has_pending
                                        && had_misses
                                        && shared.leader_err.lock().is_none(),
                                    Ordering::Release,
                                );
                            }

                            shared.wave_barrier.wait();

                            if !shared.round_continue.load(Ordering::Acquire) {
                                break;
                            }
                        }

                        drop(futs);
                    }

                    shared.end_barrier.wait();
                }
            }));
        }

        Self {
            shared,
            handles,
            _marker: PhantomData,
        }
    }

    /// Prewarms unpredicted dynamic slots for txs using the persistent worker pool and cached
    /// Evm + corosensei stacks.
    pub fn prewarm_block(
        &mut self,
        view: &mut EvmdbRadixStateView,
        block_env: BlockEnv<T>,
        txs: &[Recovered<T::Tx>],
    ) -> eyre::Result<AsyncBatcherReport> {
        let mut report = AsyncBatcherReport {
            fibers_run: txs.len(),
            ..Default::default()
        };
        if txs.is_empty() {
            return Ok(report);
        }

        let chunk_size = txs.len().div_ceil(self.shared.n_workers);
        let max_batches = chunk_size.div_ceil(self.shared.fibers_per_worker);
        self.shared
            .active_batches
            .store(max_batches, Ordering::Release);
        *self.shared.wave_stats.lock() = (0, 0, 0, 0);
        *self.shared.leader_err.lock() = None;
        self.shared.fiber_shared.misses.lock().clear();

        {
            let mut guard = self.shared.fiber_shared.caches.write();
            *guard = view.take_ram_caches();
            let ptr = &mut *guard as *mut RadixRamCaches;
            self.shared
                .fiber_shared
                .caches_ptr
                .store(ptr, Ordering::Release);
        }

        *self.shared.job.lock() = Some(PoolBlockJob {
            txs_ptr: txs.as_ptr() as usize,
            txs_len: txs.len(),
            view_ptr: view as *mut EvmdbRadixStateView as usize,
            block_env,
        });

        self.shared.start_barrier.wait();
        self.shared.end_barrier.wait();

        self.shared
            .fiber_shared
            .caches_ptr
            .store(std::ptr::null_mut(), Ordering::Release);
        let final_caches = std::mem::take(&mut *self.shared.fiber_shared.caches.write());
        view.restore_ram_caches(final_caches);
        *self.shared.job.lock() = None;

        if let Some(err) = self.shared.leader_err.lock().take() {
            return Err(err);
        }

        let (io_waves, unpredicted_accounts, unpredicted_storage, reveal_hints_collected) =
            *self.shared.wave_stats.lock();
        report.io_waves = io_waves;
        report.unpredicted_accounts = unpredicted_accounts;
        report.unpredicted_storage = unpredicted_storage;
        report.reveal_hints_collected = reveal_hints_collected;

        Ok(report)
    }
}

impl<T: EvmTypes + 'static> Drop for AsyncBatcherPool<T> {
    fn drop(&mut self) {
        self.shared.shutdown.store(true, Ordering::Release);
        self.shared.start_barrier.wait();
        for h in self.handles.drain(..) {
            let _ = h.join();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy_consensus::TxLegacy;
    use alloy_primitives::{Bytes, TxKind, address, keccak256};
    use evm2::{
        BaseEvmTypes, Evm, Precompiles, SpecId,
        env::BlockEnv,
        ethereum::{TxEnvelope, ethereum_tx_registry},
    };
    use evmdb_radix::{DiskAccountRecord, DiskStorageRecord, EvmdbRadixStore, RadixConfig};
    use tempfile::TempDir;
    use tempodb_primitives::{EMPTY_ROOT_HASH, U256 as TdU256};

    #[test]
    fn async_evmdb_batcher_suspends_batches_and_resumes_fibers() {
        let dir = TempDir::new().unwrap();
        let store = Arc::new(
            EvmdbRadixStore::open(RadixConfig::new(dir.path())).unwrap(),
        );

        let sender = address!("0x1000000000000000000000000000000000000001");
        let contract = address!("0x2000000000000000000000000000000000000002");

        // Contract bytecode: SLOAD(calldataload(0)), POP, STOP (0x60 0x00 0x35 0x54 0x50 0x00).
        let code = Bytes::from_static(&[0x60, 0x00, 0x35, 0x54, 0x50, 0x00]);
        let code_hash = keccak256(&code);
        store.put_code(&code).unwrap();

        let mut accts = vec![
            DiskAccountRecord::present(
                H256(keccak256(sender.as_slice()).0),
                evmdb_radix::AccountWithRoot {
                    nonce: 0,
                    balance: crate::alloy_u256_to_td(U256::from(10_000_000_000u64)),
                    code_hash: tempodb_primitives::EMPTY_CODE_HASH,
                    storage_root: EMPTY_ROOT_HASH,
                },
            ),
            DiskAccountRecord::present(
                H256(keccak256(contract.as_slice()).0),
                evmdb_radix::AccountWithRoot {
                    nonce: 1,
                    balance: TdU256::ZERO,
                    code_hash: H256(code_hash.0),
                    storage_root: EMPTY_ROOT_HASH,
                },
            ),
        ];
        accts.sort_by_key(|a| a.hashed_addr);

        let h_contract = H256(keccak256(contract.as_slice()).0);
        let mut stors = Vec::new();
        for i in 1u64..=32 {
            let slot = B256::from(U256::from(i));
            stors.push(DiskStorageRecord::new(
                h_contract,
                H256(keccak256(slot.as_slice()).0),
                crate::alloy_u256_to_td(U256::from(i * 100)),
            ));
        }
        store
            .bulk_ingest_accounts_and_storage(accts, stors, 1, H256::ZERO, H256::ZERO, 1)
            .unwrap();

        let mut view = EvmdbRadixStateView::new(store, None);
        // Build 32 txs each reading a distinct cold storage slot via calldata.
        let mut txs = Vec::new();
        for i in 1u64..=32 {
            let tx = TxLegacy {
                chain_id: Some(1),
                nonce: 0,
                gas_price: 1,
                gas_limit: 100_000,
                to: TxKind::Call(contract),
                value: U256::ZERO,
                input: Bytes::copy_from_slice(B256::from(U256::from(i)).as_slice()),
            };
            let env = TxEnvelope::Legacy(tx);
            txs.push(Recovered::new_unchecked(env, sender));
        }

        let report = AsyncEvmdbBatcher::prewarm_fibers::<BaseEvmTypes, _>(
            &mut view,
            &txs,
            4,
            8,
            |async_db| {
                Evm::new(
                    SpecId::PRAGUE,
                    BlockEnv::<BaseEvmTypes>::default(),
                    ethereum_tx_registry(SpecId::PRAGUE),
                    async_db,
                    Precompiles::base(SpecId::PRAGUE),
                )
            },
        )
        .unwrap();

        assert_eq!(report.fibers_run, 32);
        assert!(report.io_waves >= 2, "expected batched waves (accounts + storage), got {report:?}");
        assert_eq!(report.unpredicted_storage, 32);

        // Verify all 32 slots are now warm in view's RAM cache!
        use evm2::evm::DatabaseRef as _;
        for i in 1u64..=32 {
            assert_eq!(
                view.get_storage(&contract, &U256::from(i)).unwrap(),
                U256::from(i * 100)
            );
        }
    }
}
