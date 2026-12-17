//! Batched `io_uring` `O_DIRECT` reader with automatic `PreadIo` fallback.
//!
//! Uses one `UringIo` (or `PreadIo`) engine per calling thread so Linux
//! `IORING_SETUP_SINGLE_ISSUER | IORING_SETUP_DEFER_TASKRUN` rings run with zero
//! cross-thread contention and never hit `-EEXIST`. Fires up to 4096 512 B `O_DIRECT`
//! reads in ONE batched `submit_and_wait` submission.

use crate::slab::SLAB_HEADER_BYTES;
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, RwLock};
use std::thread::ThreadId;
use tempodb_io::{Completion, FileId, IoEngine, IoOp, PreadIo};
#[cfg(target_os = "linux")]
use tempodb_io::{UringConfig, UringIo};
use tempodb_primitives::{Error, PAGE_SIZE, Result, SECTOR_SIZE};

/// Maximum single-submission batch depth for 512 B `O_DIRECT` reads.
pub const MAX_IO_BATCH_SIZE: usize = 4096;
/// Number of fixed file slots per `UringIo` / `PreadIo` instance.
const SLOTS_PER_BANK: usize = 16;

/// Active I/O backend selected at runtime.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ActiveIoBackend {
    UringODirect,
    PreadFallback,
}

#[derive(Debug)]
enum BankEngine {
    #[cfg(target_os = "linux")]
    Uring(Box<UringIo>),
    Pread(PreadIo),
}

impl BankEngine {
    fn new(batch_size: usize, o_direct: bool) -> Result<(Self, ActiveIoBackend)> {
        let cap = batch_size.clamp(1, MAX_IO_BATCH_SIZE);
        #[cfg(target_os = "linux")]
        {
            // Try full requested depth first, then gracefully step down SQ size if RLIMIT_MEMLOCK is tight.
            for &try_cap in &[cap, cap.min(1024), cap.min(256)] {
                let cfg = UringConfig {
                    sq_entries: try_cap as u32,
                    buf_count: try_cap,
                    buf_size: PAGE_SIZE,
                    o_direct,
                    register_buffers: try_cap <= 1024,
                    register_files: true,
                };
                if let Ok(uring) = UringIo::new(cfg) {
                    return Ok((Self::Uring(Box::new(uring)), ActiveIoBackend::UringODirect));
                }
            }
        }
        let _ = o_direct;
        let pread = PreadIo::new(cap, PAGE_SIZE)?;
        Ok((Self::Pread(pread), ActiveIoBackend::PreadFallback))
    }

    fn open_slab_file(&mut self, file_id: FileId, path: &Path) -> Result<()> {
        match self {
            #[cfg(target_os = "linux")]
            Self::Uring(u) => u.open_file(file_id, path, 0, false, false),
            Self::Pread(p) => p.open_file(file_id, path, 0),
        }
    }

    #[inline]
    fn buf_count(&self) -> usize {
        match self {
            #[cfg(target_os = "linux")]
            Self::Uring(u) => u.buf_count(),
            Self::Pread(p) => p.buf_count(),
        }
    }

    #[inline]
    fn buf(&self, idx: u16) -> &[u8] {
        match self {
            #[cfg(target_os = "linux")]
            Self::Uring(u) => u.buf(idx),
            Self::Pread(p) => p.buf(idx),
        }
    }

    fn submit_and_wait(&mut self, ops: &[IoOp], out: &mut [Completion]) -> Result<usize> {
        match self {
            #[cfg(target_os = "linux")]
            Self::Uring(u) => u.submit_and_wait(ops, out),
            Self::Pread(p) => p.submit_and_wait(ops, out),
        }
    }
}

#[derive(Debug)]
struct IoBank {
    engine: BankEngine,
    /// Maps FileId(0..16) -> currently opened `slab_id`.
    slots: [Option<u64>; SLOTS_PER_BANK],
    /// Reverse lookup `slab_id -> FileId` inside this bank.
    slab_to_slot: HashMap<u64, FileId>,
}

impl IoBank {
    fn new(batch_size: usize, o_direct: bool) -> Result<(Self, ActiveIoBackend)> {
        let (engine, backend) = BankEngine::new(batch_size, o_direct)?;
        Ok((
            Self {
                engine,
                slots: [None; SLOTS_PER_BANK],
                slab_to_slot: HashMap::new(),
            },
            backend,
        ))
    }

    /// Find an unused slot or one occupied by an obsolete (no-longer-active) slab.
    fn find_reusable_slot(&self, active_paths: &HashMap<u64, PathBuf>) -> Option<usize> {
        for (i, slot) in self.slots.iter().enumerate() {
            match slot {
                None => return Some(i),
                Some(old_id) if !active_paths.contains_key(old_id) => return Some(i),
                Some(_) => {}
            }
        }
        None
    }

    fn install_slab(&mut self, slot_idx: usize, slab_id: u64, path: &Path) -> Result<FileId> {
        if let Some(old_id) = self.slots[slot_idx] {
            self.slab_to_slot.remove(&old_id);
        }
        let fid = FileId(slot_idx as u16);
        self.engine.open_slab_file(fid, path)?;
        self.slots[slot_idx] = Some(slab_id);
        self.slab_to_slot.insert(slab_id, fid);
        Ok(fid)
    }
}

#[derive(Debug)]
struct ThreadIoState {
    banks: Vec<IoBank>,
    backend: ActiveIoBackend,
    ops_scratch: Vec<IoOp>,
    cqes_scratch: Vec<Completion>,
}

impl ThreadIoState {
    fn new(batch_size: usize, o_direct: bool) -> Result<Self> {
        let (bank0, backend) = IoBank::new(batch_size, o_direct)?;
        let cap = bank0.engine.buf_count();
        Ok(Self {
            banks: vec![bank0],
            backend,
            ops_scratch: Vec::with_capacity(cap),
            cqes_scratch: Vec::with_capacity(cap),
        })
    }

    fn ensure_slab_open(
        &mut self,
        slab_id: u64,
        active_paths: &HashMap<u64, PathBuf>,
        batch_size: usize,
        o_direct: bool,
    ) -> Result<(usize, FileId)> {
        for (b_idx, bank) in self.banks.iter().enumerate() {
            if let Some(&fid) = bank.slab_to_slot.get(&slab_id) {
                return Ok((b_idx, fid));
            }
        }
        let path = active_paths.get(&slab_id).ok_or(Error::NotFound)?;
        for (b_idx, bank) in self.banks.iter_mut().enumerate() {
            if let Some(slot_idx) = bank.find_reusable_slot(active_paths) {
                let fid = bank.install_slab(slot_idx, slab_id, path)?;
                return Ok((b_idx, fid));
            }
        }
        // All existing banks have 16 active slabs -> allocate an overflow bank.
        let (mut new_bank, _) = IoBank::new(batch_size, o_direct)?;
        let fid = new_bank.install_slab(0, slab_id, path)?;
        self.banks.push(new_bank);
        Ok((self.banks.len() - 1, fid))
    }

    fn visit_sectors_batch<F>(
        &mut self,
        requests: &[(u64, u32)],
        active_paths: &HashMap<u64, PathBuf>,
        batch_size: usize,
        o_direct: bool,
        mut visitor: F,
    ) -> Result<()>
    where
        F: FnMut(usize, &[u8; SECTOR_SIZE]) -> Result<()>,
    {
        if requests.is_empty() {
            return Ok(());
        }

        // Resolve (bank_idx, FileId) for every request.
        let mut resolved = Vec::with_capacity(requests.len());
        let mut single_bank = true;
        let mut first_bank = 0usize;
        for (i, &(slab_id, sector_idx)) in requests.iter().enumerate() {
            let (b_idx, fid) =
                self.ensure_slab_open(slab_id, active_paths, batch_size, o_direct)?;
            if i == 0 {
                first_bank = b_idx;
            } else if b_idx != first_bank {
                single_bank = false;
            }
            resolved.push((b_idx, fid, sector_idx, i));
        }

        if single_bank {
            return self.submit_bank_reads_visit(first_bank, &resolved, &mut visitor);
        }

        // Multiple banks (> 16 active slabs simultaneously): group by bank and submit each batch.
        resolved.sort_unstable_by_key(|r| r.0);
        let mut start = 0usize;
        while start < resolved.len() {
            let b_idx = resolved[start].0;
            let mut end = start + 1;
            while end < resolved.len() && resolved[end].0 == b_idx {
                end += 1;
            }
            self.submit_bank_reads_visit(b_idx, &resolved[start..end], &mut visitor)?;
            start = end;
        }
        Ok(())
    }

    fn submit_bank_reads_visit<F>(
        &mut self,
        bank_idx: usize,
        items: &[(usize, FileId, u32, usize)],
        visitor: &mut F,
    ) -> Result<()>
    where
        F: FnMut(usize, &[u8; SECTOR_SIZE]) -> Result<()>,
    {
        let bank = &mut self.banks[bank_idx];
        let max_chunk = bank.engine.buf_count();
        let mut offset = 0usize;
        while offset < items.len() {
            let chunk = (items.len() - offset).min(max_chunk);
            self.ops_scratch.clear();
            for j in 0..chunk {
                let (_, fid, sector_idx, _) = items[offset + j];
                let byte_off =
                    (SLAB_HEADER_BYTES as u64) + (sector_idx as u64) * (SECTOR_SIZE as u64);
                // Store j as OpId so out-of-order CQEs map directly back to items[offset + j] and buf_idx j.
                self.ops_scratch
                    .push(IoOp::read_subpage(j as u64, fid, byte_off, j as u16));
            }
            self.cqes_scratch
                .resize(chunk, Completion { id: 0, res: 0 });

            let completed = bank
                .engine
                .submit_and_wait(&self.ops_scratch, &mut self.cqes_scratch[..chunk])?;
            if completed != chunk {
                return Err(Error::Io {
                    errno: 5,
                    context: "batch_io incomplete CQE count",
                });
            }
            for cqe in &self.cqes_scratch[..chunk] {
                if cqe.res < 0 {
                    return Err(Error::Io {
                        errno: -cqe.res,
                        context: "batch_io read_subpage",
                    });
                }
                if cqe.res as usize != SECTOR_SIZE {
                    return Err(Error::Io {
                        errno: 5,
                        context: "batch_io short 512B read",
                    });
                }
                let j = cqe.id as usize;
                let dst_idx = items[offset + j].3;
                let sector_ref: &[u8; SECTOR_SIZE] = bank.engine.buf(j as u16)[..SECTOR_SIZE]
                    .try_into()
                    .map_err(|_| Error::Corrupt("fixed buffer smaller than 512 B"))?;
                visitor(dst_idx, sector_ref)?;
            }
            offset += chunk;
        }
        Ok(())
    }

    /// Read a contiguous multi-sector span (for `0xE502` large values) in batched 4 KiB chunks.
    fn read_sector_span(
        &mut self,
        slab_id: u64,
        start_sector: u32,
        sector_count: usize,
        active_paths: &HashMap<u64, PathBuf>,
        batch_size: usize,
        o_direct: bool,
    ) -> Result<Vec<u8>> {
        let (b_idx, fid) = self.ensure_slab_open(slab_id, active_paths, batch_size, o_direct)?;
        let bank = &mut self.banks[b_idx];
        let total_bytes = sector_count * SECTOR_SIZE;
        let mut out = vec![0u8; total_bytes];
        let max_chunk_ops = bank.engine.buf_count();
        let sectors_per_slot = PAGE_SIZE / SECTOR_SIZE; // 8

        let mut sec_done = 0usize;
        while sec_done < sector_count {
            self.ops_scratch.clear();
            let mut slot_lens = Vec::new();
            let mut slot = 0usize;
            while sec_done < sector_count && slot < max_chunk_ops {
                let take_secs = (sector_count - sec_done).min(sectors_per_slot);
                let len = (take_secs * SECTOR_SIZE) as u32;
                let byte_off = (SLAB_HEADER_BYTES as u64)
                    + ((start_sector as u64) + (sec_done as u64)) * (SECTOR_SIZE as u64);
                self.ops_scratch
                    .push(IoOp::read(slot as u64, fid, byte_off, len, slot as u16));
                slot_lens.push((sec_done * SECTOR_SIZE, len as usize));
                sec_done += take_secs;
                slot += 1;
            }
            let n_ops = self.ops_scratch.len();
            self.cqes_scratch
                .resize(n_ops, Completion { id: 0, res: 0 });
            let completed = bank
                .engine
                .submit_and_wait(&self.ops_scratch, &mut self.cqes_scratch[..n_ops])?;
            if completed != n_ops {
                return Err(Error::Io {
                    errno: 5,
                    context: "batch_io large span incomplete",
                });
            }
            for cqe in &self.cqes_scratch[..n_ops] {
                if cqe.res < 0 {
                    return Err(Error::Io {
                        errno: -cqe.res,
                        context: "batch_io large span read",
                    });
                }
                let s = cqe.id as usize;
                let (dst_off, expected_len) = slot_lens[s];
                if cqe.res as usize != expected_len {
                    return Err(Error::Io {
                        errno: 5,
                        context: "batch_io large span short read",
                    });
                }
                out[dst_off..dst_off + expected_len]
                    .copy_from_slice(&bank.engine.buf(s as u16)[..expected_len]);
            }
        }
        Ok(out)
    }
}

/// Thread-safe batched `O_DIRECT` slab reader shared across all threads of an `EvmdbDiskStore`.
#[derive(Debug)]
pub struct BatchIoReader {
    max_batch_size: usize,
    o_direct: bool,
    active_paths: RwLock<HashMap<u64, PathBuf>>,
    threads: Mutex<HashMap<ThreadId, Arc<Mutex<ThreadIoState>>>>,
}

impl BatchIoReader {
    pub fn new(max_batch_size: usize, o_direct: bool) -> Self {
        Self {
            max_batch_size: max_batch_size.clamp(1, MAX_IO_BATCH_SIZE),
            o_direct,
            active_paths: RwLock::new(HashMap::new()),
            threads: Mutex::new(HashMap::new()),
        }
    }

    pub fn register_slab(&self, slab_id: u64, path: PathBuf) -> Result<()> {
        let mut paths = self
            .active_paths
            .write()
            .map_err(|_| Error::Corrupt("BatchIoReader active_paths write lock poisoned"))?;
        paths.insert(slab_id, path);
        Ok(())
    }

    pub fn unregister_slabs(&self, obsolete_ids: &[u64]) -> Result<()> {
        let mut paths = self
            .active_paths
            .write()
            .map_err(|_| Error::Corrupt("BatchIoReader active_paths write lock poisoned"))?;
        for id in obsolete_ids {
            paths.remove(id);
        }
        Ok(())
    }

    fn thread_state(&self) -> Result<Arc<Mutex<ThreadIoState>>> {
        let tid = std::thread::current().id();
        {
            let map = self
                .threads
                .lock()
                .map_err(|_| Error::Corrupt("BatchIoReader threads lock poisoned"))?;
            if let Some(st) = map.get(&tid) {
                return Ok(Arc::clone(st));
            }
        }
        let created = Arc::new(Mutex::new(ThreadIoState::new(
            self.max_batch_size,
            self.o_direct,
        )?));
        let mut map = self
            .threads
            .lock()
            .map_err(|_| Error::Corrupt("BatchIoReader threads lock poisoned"))?;
        Ok(Arc::clone(map.entry(tid).or_insert(created)))
    }

    /// Inspect which I/O backend (`UringODirect` vs `PreadFallback`) is active on this thread.
    pub fn active_backend(&self) -> Result<ActiveIoBackend> {
        let st = self.thread_state()?;
        let guard = st
            .lock()
            .map_err(|_| Error::Corrupt("ThreadIoState lock poisoned"))?;
        Ok(guard.backend)
    }

    /// Zero-copy batched 512 B `O_DIRECT` read: invokes `visitor(req_idx, sector)` directly
    /// on the `UringIo` DMA buffer slots with zero intermediate sector allocation or memcpy.
    pub fn visit_sectors_batch<F>(&self, requests: &[(u64, u32)], visitor: F) -> Result<()>
    where
        F: FnMut(usize, &[u8; SECTOR_SIZE]) -> Result<()>,
    {
        if requests.is_empty() {
            return Ok(());
        }
        let paths = self
            .active_paths
            .read()
            .map_err(|_| Error::Corrupt("BatchIoReader active_paths read lock poisoned"))?;
        let st = self.thread_state()?;
        let mut guard = st
            .lock()
            .map_err(|_| Error::Corrupt("ThreadIoState lock poisoned"))?;
        guard.visit_sectors_batch(
            requests,
            &paths,
            self.max_batch_size,
            self.o_direct,
            visitor,
        )
    }

    /// Read a batch of `(slab_id, sector_idx)` 512 B sectors in ONE batched `io_uring`
    /// `O_DIRECT` submission (up to `max_batch_size` = 4096 ops per submit).
    pub fn read_sectors_batch(&self, requests: &[(u64, u32)]) -> Result<Vec<[u8; SECTOR_SIZE]>> {
        let mut out = vec![[0u8; SECTOR_SIZE]; requests.len()];
        self.visit_sectors_batch(requests, |idx, sec| {
            out[idx] = *sec;
            Ok(())
        })?;
        Ok(out)
    }

    /// Read a single 512 B sector via the calling thread's `O_DIRECT` engine.
    pub fn read_sector(&self, slab_id: u64, sector_idx: u32) -> Result<[u8; SECTOR_SIZE]> {
        let mut out = [0u8; SECTOR_SIZE];
        self.visit_sectors_batch(&[(slab_id, sector_idx)], |_, sec| {
            out = *sec;
            Ok(())
        })?;
        Ok(out)
    }

    /// Read a contiguous multi-sector span for a large (`0xE502`) entry.
    pub fn read_sector_span(
        &self,
        slab_id: u64,
        start_sector: u32,
        sector_count: usize,
    ) -> Result<Vec<u8>> {
        let paths = self
            .active_paths
            .read()
            .map_err(|_| Error::Corrupt("BatchIoReader active_paths read lock poisoned"))?;
        let st = self.thread_state()?;
        let mut guard = st
            .lock()
            .map_err(|_| Error::Corrupt("ThreadIoState lock poisoned"))?;
        guard.read_sector_span(
            slab_id,
            start_sector,
            sector_count,
            &paths,
            self.max_batch_size,
            self.o_direct,
        )
    }
}
