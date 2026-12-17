//! Bulk loading of sorted table data straight into immutable `evmdb-disk` slabs.
//!
//! Copying a large database through the L0 memtable funnels every entry through a single flush
//! thread that clones and re-sorts each frozen memtable. Data that is already in table order, such
//! as an MDBX cursor walk, can instead be written as slabs directly, from many threads at once,
//! and registered in a fresh superblock before the store is opened.

use std::{
    path::{Path, PathBuf},
    sync::{
        Mutex,
        atomic::{AtomicU64, Ordering},
    },
};

use evmdb_disk::{
    DiskSuperblock, MAX_SUPERBLOCK_SLABS, SlabDescriptor, superblock::sync_dir, write_slab,
};
use reth_db_api::table::Table;

use crate::codec::encode_table_entry;

/// Slab level used for bulk-loaded data: the bottom level, below every slab a later checkpoint
/// flush writes, so newer data shadows it.
const BULK_SLAB_LEVEL: u8 = 2;

/// Writes slabs into an empty store directory and registers them in its superblock.
#[derive(Debug)]
pub struct BulkSlabWriter {
    dir: PathBuf,
    next_slab_id: AtomicU64,
    slabs: Mutex<Vec<SlabDescriptor>>,
}

impl BulkSlabWriter {
    /// Creates a writer for `dir`, which must not contain a store yet.
    pub fn new(dir: impl AsRef<Path>) -> eyre::Result<Self> {
        let dir = dir.as_ref().to_path_buf();
        if dir.join(evmdb_disk::SUPERBLOCK_FILENAME).exists() {
            eyre::bail!("bulk load target {} already contains a store", dir.display());
        }
        std::fs::create_dir_all(&dir)?;
        Ok(Self {
            dir,
            next_slab_id: AtomicU64::new(1),
            slabs: Mutex::new(Vec::new()),
        })
    }

    /// Writes `entries` of table `T` as one slab and returns how many entries it holds.
    ///
    /// `entries` must be in table order with no duplicates, as an MDBX cursor walk yields them.
    /// Fails without registering the slab if they are not. May be called from several threads at
    /// once.
    pub fn write_sorted<T: Table>(
        &self,
        entries: impl IntoIterator<Item = (T::Key, T::Value)>,
    ) -> eyre::Result<u64> {
        let mut entries = entries
            .into_iter()
            .map(|(key, value)| encode_table_entry::<T>(key, value))
            .peekable();
        if entries.peek().is_none() {
            return Ok(0);
        }

        let slab_id = self.next_slab_id.fetch_add(1, Ordering::Relaxed);
        let mut previous: Option<(u8, Vec<u8>)> = None;
        let mut out_of_order = false;
        let ordered = std::iter::from_fn(|| {
            let (tid, key, value) = entries.next()?;
            if let Some((prev_tid, prev_key)) = &previous
                && (*prev_tid, prev_key.as_slice()) >= (tid, key.as_slice())
            {
                out_of_order = true;
                return None;
            }
            previous = Some((tid, key.clone()));
            Some((tid, key, Some(value)))
        });
        let written = write_slab(&self.dir, slab_id, BULK_SLAB_LEVEL, 0, ordered)
            .map_err(|e| eyre::eyre!("failed to write bulk slab {slab_id}: {e}"))?;
        if out_of_order {
            let _ = std::fs::remove_file(&written.meta.path);
            eyre::bail!("bulk load of {} received entries out of table order", T::NAME);
        }

        let count = written.meta.entry_count;
        self.slabs.lock().unwrap().push(written.meta.descriptor());
        Ok(count)
    }

    /// Registers every written slab in a new superblock, after which the directory opens as a
    /// store holding all bulk-loaded data.
    pub fn finish(self) -> eyre::Result<()> {
        let mut slabs = self.slabs.into_inner().unwrap();
        if slabs.len() > MAX_SUPERBLOCK_SLABS {
            eyre::bail!(
                "bulk load wrote {} slabs, more than a superblock holds ({MAX_SUPERBLOCK_SLABS})",
                slabs.len()
            );
        }
        slabs.sort_unstable_by_key(|slab| slab.slab_id);

        let (mut superblock, file) = DiskSuperblock::load_or_create(&self.dir)
            .map_err(|e| eyre::eyre!("failed to create superblock: {e}"))?;
        superblock.generation += 1;
        superblock.next_slab_id = self.next_slab_id.into_inner();
        superblock.slabs = slabs;
        superblock
            .write_slot_and_sync(&file)
            .map_err(|e| eyre::eyre!("failed to write superblock: {e}"))?;
        sync_dir(&self.dir).map_err(|e| eyre::eyre!("failed to sync {}: {e}", self.dir.display()))?;
        Ok(())
    }
}
