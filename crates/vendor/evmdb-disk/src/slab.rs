//! Immutable sorted 512 B sector-aligned CRC32C data slabs.
//!
//! File layout (`slab_<slab_id:016x>.slab`, total length a multiple of 4096 B):
//! - `[0..4096]`: 4 KiB Slab Header Page with CRC32C.
//! - `[4096..key_index_offset]`: 512 B data sectors, each independently CRC32C-protected:
//!   - `0xE501` packed sector: holds multiple sorted `(table_id, key, Option<value>)` entries
//!     within 512 B so every cold point lookup takes 1.00x 512 B `O_DIRECT` NVMe read.
//!   - `0xE502` large-entry span: holds a single entry exceeding 500 B across contiguous
//!     512 B sectors, with both sector-0 CRC32C and full-payload CRC32C.
//! - `[key_index_offset..file_size]`: Compact reopen trailer containing `(key_hash, sector_idx)`
//!   pairs + 64 KiB block fences + trailer CRC32C.

use crate::index::key_hash;
use crate::superblock::{SlabDescriptor, sync_dir};
use std::fs::{File, OpenOptions};
use std::io::{BufWriter, Write};
use std::os::unix::fs::FileExt;
use std::path::{Path, PathBuf};
use tempodb_primitives::{Error, PAGE_SIZE, Result, SECTOR_SIZE, crc32c};

pub const SLAB_MAGIC: [u8; 8] = *b"EVMDSLB1";
pub const SLAB_TRAILER_MAGIC: [u8; 8] = *b"EVMDTRL1";
pub const SLAB_VERSION: u32 = 1;
pub const SLAB_HEADER_BYTES: usize = PAGE_SIZE;

pub const SECTOR_HEADER_BYTES: usize = 12;
pub const SECTOR_MAGIC_PACKED: u16 = 0xE501;
pub const SECTOR_MAGIC_LARGE: u16 = 0xE502;
pub const ENTRY_HEADER_BYTES: usize = 8;
pub const ENTRY_FLAG_TOMBSTONE: u8 = 0x01;
pub const MAX_PACKED_ENTRY_BYTES: usize = SECTOR_SIZE - SECTOR_HEADER_BYTES; // 500 B
const LARGE_ENTRY_PREFIX_BYTES: usize = 16; // 12 B sector header + 4 B full_crc32c
const FENCE_STRIDE_SECTORS: u32 = 128; // 1 fence per 64 KiB of data sectors

/// Decoded table-scoped entry (`None` value = tombstone).
pub type SlabEntry = (u8, Vec<u8>, Option<Vec<u8>>);

/// Compact `(key_hash, sector_idx)` index pair stored in slab trailers.
pub type SlabIndexEntry = (u64, u32);

/// Canonical filename for a slab ID inside the store directory.
pub fn slab_filename(slab_id: u64) -> String {
    format!("slab_{slab_id:016x}.slab")
}

/// Full path for a slab ID inside `dir`.
pub fn slab_path(dir: &Path, slab_id: u64) -> PathBuf {
    dir.join(slab_filename(slab_id))
}

/// In-memory fence recording the first `(table_id, key)` at a valid record-start sector.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SectorFence {
    pub sector_idx: u32,
    pub table_id: u8,
    pub first_key: Vec<u8>,
}

/// Lightweight in-RAM metadata for an open immutable slab.
#[derive(Debug, Clone)]
pub struct SlabMeta {
    pub slab_id: u64,
    pub level: u8,
    pub checkpoint_block: u64,
    pub entry_count: u64,
    pub data_sectors: u32,
    pub file_size: u64,
    pub key_index_offset: u64,
    pub key_index_bytes: u64,
    pub path: PathBuf,
    /// Shared so cloning a `SlabMeta` (done on every range scan) does not deep-copy
    /// every fence key.
    pub fences: std::sync::Arc<[SectorFence]>,
    /// `(table_id, key)` of the last entry in the slab, `None` for an empty slab.
    pub last_key: Option<(u8, Vec<u8>)>,
    /// Read-only handle shared by every cursor over this slab, opened on first use, so a range
    /// read does not open and close the file for each slab it touches.
    pub file: std::sync::Arc<std::sync::OnceLock<std::sync::Arc<File>>>,
    /// Whether every data sector is a packed sector, i.e. the slab has no multi-sector large
    /// entries whose continuation sectors could be mistaken for packed ones. Seeks binary search
    /// sectors between fences only when this holds.
    pub all_packed: bool,
}

impl SlabMeta {
    /// Returns the shared read-only handle for this slab's file, opening it on first use.
    pub fn shared_file(&self, context: &'static str) -> Result<std::sync::Arc<File>> {
        if let Some(file) = self.file.get() {
            return Ok(std::sync::Arc::clone(file));
        }
        let file = File::open(&self.path).map_err(|e| Error::Io {
            errno: e.raw_os_error().unwrap_or(5),
            context,
        })?;
        Ok(std::sync::Arc::clone(self.file.get_or_init(|| std::sync::Arc::new(file))))
    }

    pub fn descriptor(&self) -> SlabDescriptor {
        SlabDescriptor {
            slab_id: self.slab_id,
            level: self.level,
            flags: 0,
            entry_count: self.entry_count,
            file_size: self.file_size,
            data_sectors: self.data_sectors,
            checkpoint_block: self.checkpoint_block,
        }
    }

    /// Find the starting record-aligned data sector for seeking to `(table_id, start_key)`.
    /// Whether the slab may hold entries of `table_id` within `[start_key, end_key)`.
    ///
    /// Bulk-loaded slabs each cover a narrow key range of a single table, so most of them can be
    /// skipped without opening the file.
    pub fn may_overlap(&self, table_id: u8, start_key: &[u8], end_key: Option<&[u8]>) -> bool {
        let (Some(first), Some((last_table, last_key))) = (self.fences.first(), &self.last_key)
        else {
            return self.data_sectors > 0;
        };
        let first = (first.table_id, first.first_key.as_slice());
        let past_end = match end_key {
            Some(end) => (table_id, end) <= first,
            None => table_id < first.0,
        };
        !past_end && (*last_table, last_key.as_slice()) >= (table_id, start_key)
    }

    /// Reads the `(table_id, key)` of the slab's last entry, scanning from its last fence.
    fn read_last_key(&self) -> Result<Option<(u8, Vec<u8>)>> {
        let Some(last_fence) = self.fences.last() else {
            return Ok(None);
        };
        let mut cursor = SlabCursor::open_all(self)?;
        cursor.next_sector = last_fence.sector_idx;
        cursor.done = last_fence.sector_idx >= self.data_sectors;
        let mut last = None;
        while let Some((table_id, key, _)) = cursor.next_entry()? {
            last = Some((table_id, key));
        }
        Ok(last)
    }

    pub fn seek_sector(&self, table_id: u8, start_key: &[u8]) -> u32 {
        if self.fences.is_empty() {
            return 0;
        }
        // Binary search for the last fence <= (table_id, start_key).
        let mut lo = 0usize;
        let mut hi = self.fences.len();
        while lo < hi {
            let mid = lo + ((hi - lo) >> 1);
            let f = &self.fences[mid];
            let cmp = f
                .table_id
                .cmp(&table_id)
                .then_with(|| f.first_key.as_slice().cmp(start_key));
            if cmp != core::cmp::Ordering::Greater {
                lo = mid + 1;
            } else {
                hi = mid;
            }
        }
        if lo == 0 {
            0
        } else {
            self.fences[lo - 1].sector_idx
        }
    }
}

/// Result returned when writing a new immutable slab.
#[derive(Debug)]
pub struct WrittenSlab {
    pub meta: SlabMeta,
    pub index_entries: Vec<(u64, u32)>,
}

/// Outcome of inspecting a single 512 B data sector read from NVMe.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SectorLookup {
    /// Exact `(table_id, key)` found inside this 512 B packed sector (`None` = tombstone).
    Found(Option<Vec<u8>>),
    /// Key not present in this packed sector (fingerprint collision; probe next candidate).
    NotFound,
    /// Sector starts a multi-sector large entry; read remaining `total_sectors - 1` sectors.
    LargeEntry {
        total_sectors: u16,
        payload_bytes: u32,
        full_crc: u32,
    },
}

/// Write a sorted sequence of `(table_id, key, Option<value>)` entries into an immutable
/// 512 B sector-aligned CRC32C slab file, `fsync` the file, atomically rename into place,
/// and `fsync` the parent directory.
pub fn write_slab<I>(
    dir: &Path,
    slab_id: u64,
    level: u8,
    checkpoint_block: u64,
    entries: I,
) -> Result<WrittenSlab>
where
    I: IntoIterator<Item = (u8, Vec<u8>, Option<Vec<u8>>)>,
{
    let final_path = slab_path(dir, slab_id);
    let tmp_path = dir.join(format!("slab_{slab_id:016x}.slab.tmp"));

    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(true)
        .open(&tmp_path)
        .map_err(|e| Error::Io {
            errno: e.raw_os_error().unwrap_or(5),
            context: "create temp slab file",
        })?;

    let mut writer = BufWriter::with_capacity(256 * 1024, file);
    // Reserve 4 KiB header page at offset 0 (filled in once data & trailer are written).
    let zero_header = [0u8; SLAB_HEADER_BYTES];
    writer.write_all(&zero_header).map_err(|e| Error::Io {
        errno: e.raw_os_error().unwrap_or(5),
        context: "write slab placeholder header",
    })?;

    let mut index_entries: Vec<(u64, u32)> = Vec::new();
    let mut fences: Vec<SectorFence> = Vec::new();
    let mut last_fence_sector: Option<u32> = None;

    let mut cur_sector = [0u8; SECTOR_SIZE];
    let mut cur_pos: usize = SECTOR_HEADER_BYTES;
    let mut cur_count: u16 = 0;
    let mut data_sectors: u32 = 0;
    let mut entry_count: u64 = 0;

    let mut prev_key: Option<(u8, Vec<u8>)> = None;

    let flush_packed_sector = |writer: &mut BufWriter<File>,
                               sector: &mut [u8; SECTOR_SIZE],
                               pos: &mut usize,
                               count: &mut u16,
                               data_sectors: &mut u32|
     -> Result<()> {
        if *count == 0 {
            return Ok(());
        }
        sector[*pos..SECTOR_SIZE].fill(0);
        sector[4..6].copy_from_slice(&SECTOR_MAGIC_PACKED.to_le_bytes());
        sector[6..8].copy_from_slice(&count.to_le_bytes());
        sector[8..12].copy_from_slice(&(*pos as u32).to_le_bytes());
        let crc = crc32c(&sector[4..SECTOR_SIZE]);
        sector[0..4].copy_from_slice(&crc.to_le_bytes());
        writer.write_all(sector).map_err(|e| Error::Io {
            errno: e.raw_os_error().unwrap_or(5),
            context: "write packed slab sector",
        })?;
        *data_sectors = data_sectors
            .checked_add(1)
            .ok_or(Error::InvalidConfig("slab exceeds u32::MAX sectors"))?;
        *pos = SECTOR_HEADER_BYTES;
        *count = 0;
        Ok(())
    };

    for (table_id, key, value) in entries {
        if key.len() > u16::MAX as usize {
            return Err(Error::InvalidInput("slab key exceeds u16::MAX bytes"));
        }
        if let Some((pt, ref pk)) = prev_key {
            let ord = pt.cmp(&table_id).then_with(|| pk.cmp(&key));
            if ord != core::cmp::Ordering::Less {
                return Err(Error::InvalidInput(
                    "slab entries must be strictly sorted by (table_id, key)",
                ));
            }
        }

        let val_slice = value.as_deref().unwrap_or(&[]);
        if val_slice.len() > (u32::MAX as usize - ENTRY_HEADER_BYTES - key.len()) {
            return Err(Error::InvalidInput("slab value exceeds max length"));
        }
        let encoded_len = ENTRY_HEADER_BYTES + key.len() + val_slice.len();
        let flags = if value.is_none() {
            ENTRY_FLAG_TOMBSTONE
        } else {
            0
        };
        let hash = key_hash(table_id, &key);

        if encoded_len <= MAX_PACKED_ENTRY_BYTES {
            if cur_count > 0 && cur_pos + encoded_len > SECTOR_SIZE {
                flush_packed_sector(
                    &mut writer,
                    &mut cur_sector,
                    &mut cur_pos,
                    &mut cur_count,
                    &mut data_sectors,
                )?;
            }
            let sector_idx = data_sectors;
            if cur_count == 0
                && last_fence_sector.is_none_or(|prev| sector_idx - prev >= FENCE_STRIDE_SECTORS)
            {
                fences.push(SectorFence {
                    sector_idx,
                    table_id,
                    first_key: key.clone(),
                });
                last_fence_sector = Some(sector_idx);
            }
            encode_entry_into(
                &mut cur_sector[cur_pos..cur_pos + encoded_len],
                table_id,
                flags,
                &key,
                val_slice,
            );
            cur_pos += encoded_len;
            cur_count += 1;
            index_entries.push((hash, sector_idx));
        } else {
            // Flush any open packed sector first so large entry starts on a 512 B boundary.
            flush_packed_sector(
                &mut writer,
                &mut cur_sector,
                &mut cur_pos,
                &mut cur_count,
                &mut data_sectors,
            )?;

            let total_bytes = LARGE_ENTRY_PREFIX_BYTES + encoded_len;
            let total_sectors = total_bytes.div_ceil(SECTOR_SIZE);
            if total_sectors > u16::MAX as usize {
                return Err(Error::InvalidInput("large slab entry exceeds 32 MiB"));
            }
            let start_sector = data_sectors;
            if last_fence_sector.is_none_or(|prev| start_sector - prev >= FENCE_STRIDE_SECTORS) {
                fences.push(SectorFence {
                    sector_idx: start_sector,
                    table_id,
                    first_key: key.clone(),
                });
                last_fence_sector = Some(start_sector);
            }

            let mut buf = vec![0u8; total_sectors * SECTOR_SIZE];
            encode_entry_into(
                &mut buf[LARGE_ENTRY_PREFIX_BYTES..LARGE_ENTRY_PREFIX_BYTES + encoded_len],
                table_id,
                flags,
                &key,
                val_slice,
            );
            let full_crc =
                crc32c(&buf[LARGE_ENTRY_PREFIX_BYTES..LARGE_ENTRY_PREFIX_BYTES + encoded_len]);
            buf[4..6].copy_from_slice(&SECTOR_MAGIC_LARGE.to_le_bytes());
            buf[6..8].copy_from_slice(&(total_sectors as u16).to_le_bytes());
            buf[8..12].copy_from_slice(&(encoded_len as u32).to_le_bytes());
            buf[12..16].copy_from_slice(&full_crc.to_le_bytes());
            let sec0_crc = crc32c(&buf[4..SECTOR_SIZE]);
            buf[0..4].copy_from_slice(&sec0_crc.to_le_bytes());

            writer.write_all(&buf).map_err(|e| Error::Io {
                errno: e.raw_os_error().unwrap_or(5),
                context: "write large slab entry",
            })?;
            data_sectors = data_sectors
                .checked_add(total_sectors as u32)
                .ok_or(Error::InvalidConfig("slab exceeds u32::MAX sectors"))?;
            index_entries.push((hash, start_sector));
        }

        entry_count += 1;
        prev_key = Some((table_id, key));
    }

    // Flush final packed sector if non-empty.
    flush_packed_sector(
        &mut writer,
        &mut cur_sector,
        &mut cur_pos,
        &mut cur_count,
        &mut data_sectors,
    )?;

    // Pad data region to a 4 KiB page boundary before writing the reopen trailer.
    let data_end = (SLAB_HEADER_BYTES as u64) + (data_sectors as u64) * (SECTOR_SIZE as u64);
    let key_index_offset = align_up_u64(data_end, PAGE_SIZE as u64);
    let data_pad = (key_index_offset - data_end) as usize;
    if data_pad > 0 {
        let zeros = [0u8; PAGE_SIZE];
        writer
            .write_all(&zeros[..data_pad])
            .map_err(|e| Error::Io {
                errno: e.raw_os_error().unwrap_or(5),
                context: "pad slab data region",
            })?;
    }

    // Encode compact reopen trailer: magic + counts + (hash, sector_idx)* + fences* + crc32c.
    let trailer = encode_trailer(&index_entries, &fences);
    let key_index_bytes = trailer.len() as u64;
    writer.write_all(&trailer).map_err(|e| Error::Io {
        errno: e.raw_os_error().unwrap_or(5),
        context: "write slab trailer",
    })?;

    let unpadded_total = key_index_offset + key_index_bytes;
    let file_size = align_up_u64(unpadded_total, PAGE_SIZE as u64);
    let tail_pad = (file_size - unpadded_total) as usize;
    if tail_pad > 0 {
        let zeros = [0u8; PAGE_SIZE];
        writer
            .write_all(&zeros[..tail_pad])
            .map_err(|e| Error::Io {
                errno: e.raw_os_error().unwrap_or(5),
                context: "pad slab file tail",
            })?;
    }

    let file = writer.into_inner().map_err(|e| Error::Io {
        errno: e.error().raw_os_error().unwrap_or(5),
        context: "flush slab writer",
    })?;

    // Write the finalized 4 KiB header page at offset 0.
    let header_page = encode_header(
        slab_id,
        level,
        checkpoint_block,
        entry_count,
        data_sectors,
        key_index_offset,
        key_index_bytes,
    );
    file.write_all_at(&header_page, 0).map_err(|e| Error::Io {
        errno: e.raw_os_error().unwrap_or(5),
        context: "write slab header",
    })?;
    file.sync_all().map_err(|e| Error::Io {
        errno: e.raw_os_error().unwrap_or(5),
        context: "fsync slab file",
    })?;
    drop(file);

    // Atomic rename into final immutable path + fsync parent directory.
    std::fs::rename(&tmp_path, &final_path).map_err(|e| Error::Io {
        errno: e.raw_os_error().unwrap_or(5),
        context: "rename slab file",
    })?;
    sync_dir(dir)?;

    let meta = SlabMeta {
        slab_id,
        level,
        checkpoint_block,
        entry_count,
        data_sectors,
        file_size,
        key_index_offset,
        key_index_bytes,
        path: final_path,
        fences: fences.into(),
        last_key: None,
        file: Default::default(),
        all_packed: every_sector_starts_an_entry(&index_entries, data_sectors),
    };
    let mut meta = meta;
    meta.last_key = meta.read_last_key()?;
    Ok(WrittenSlab {
        meta,
        index_entries,
    })
}

/// Whether every one of `data_sectors` sectors is the start sector of some entry, which holds
/// exactly when no entry spans several sectors: a large entry's continuation sectors start none.
fn every_sector_starts_an_entry(index_entries: &[(u64, u32)], data_sectors: u32) -> bool {
    let mut seen = vec![0u64; (data_sectors as usize).div_ceil(64)];
    let mut distinct = 0u32;
    for &(_, sector) in index_entries {
        if sector >= data_sectors {
            return false;
        }
        let (word, bit) = ((sector / 64) as usize, sector % 64);
        if seen[word] & (1 << bit) == 0 {
            seen[word] |= 1 << bit;
            distinct += 1;
        }
    }
    distinct == data_sectors
}

/// Open an existing immutable slab, verify header + trailer CRC32C, and return its
/// metadata and compact `(key_hash, sector_idx)` index entries for DRAM index rebuild.
pub fn open_slab(dir: &Path, expected_slab_id: u64) -> Result<(SlabMeta, Vec<(u64, u32)>)> {
    let path = slab_path(dir, expected_slab_id);
    let file = File::open(&path).map_err(|e| Error::Io {
        errno: e.raw_os_error().unwrap_or(5),
        context: "open slab file",
    })?;
    let file_size = file
        .metadata()
        .map_err(|e| Error::Io {
            errno: e.raw_os_error().unwrap_or(5),
            context: "metadata slab file",
        })?
        .len();
    if file_size < SLAB_HEADER_BYTES as u64 {
        return Err(Error::Corrupt("slab file smaller than 4 KiB header"));
    }

    let mut header = [0u8; SLAB_HEADER_BYTES];
    file.read_exact_at(&mut header, 0).map_err(|e| Error::Io {
        errno: e.raw_os_error().unwrap_or(5),
        context: "read slab header",
    })?;
    let hdr = decode_header(&header)?;
    if hdr.slab_id != expected_slab_id {
        return Err(Error::Corrupt("slab header slab_id mismatch"));
    }
    if hdr.key_index_offset + hdr.key_index_bytes > file_size {
        return Err(Error::Corrupt("slab trailer extends past EOF"));
    }

    let mut trailer = vec![0u8; hdr.key_index_bytes as usize];
    file.read_exact_at(&mut trailer, hdr.key_index_offset)
        .map_err(|e| Error::Io {
            errno: e.raw_os_error().unwrap_or(5),
            context: "read slab trailer",
        })?;
    let (index_entries, fences) = decode_trailer(&trailer, hdr.entry_count)?;

    let meta = SlabMeta {
        slab_id: hdr.slab_id,
        level: hdr.level,
        checkpoint_block: hdr.checkpoint_block,
        entry_count: hdr.entry_count,
        data_sectors: hdr.data_sectors,
        file_size,
        key_index_offset: hdr.key_index_offset,
        key_index_bytes: hdr.key_index_bytes,
        path,
        fences: fences.into(),
        last_key: None,
        file: Default::default(),
        all_packed: every_sector_starts_an_entry(&index_entries, hdr.data_sectors),
    };
    let mut meta = meta;
    meta.last_key = meta.read_last_key()?;
    Ok((meta, index_entries))
}

/// Inspect a single 512 B data sector read from disk, verifying its CRC32C checksum first.
pub fn lookup_in_sector(
    sector: &[u8; SECTOR_SIZE],
    table_id: u8,
    key: &[u8],
) -> Result<SectorLookup> {
    let stored_crc = u32::from_le_bytes([sector[0], sector[1], sector[2], sector[3]]);
    let actual_crc = crc32c(&sector[4..SECTOR_SIZE]);
    if stored_crc != actual_crc {
        return Err(Error::ChecksumMismatch {
            expected: stored_crc,
            actual: actual_crc,
        });
    }

    let magic = u16::from_le_bytes([sector[4], sector[5]]);
    let count_or_sectors = u16::from_le_bytes([sector[6], sector[7]]);
    let used_or_payload = u32::from_le_bytes([sector[8], sector[9], sector[10], sector[11]]);

    match magic {
        SECTOR_MAGIC_PACKED => {
            let end = used_or_payload as usize;
            if !(SECTOR_HEADER_BYTES..=SECTOR_SIZE).contains(&end) {
                return Err(Error::Corrupt(
                    "packed slab sector used_bytes out of bounds",
                ));
            }
            let mut pos = SECTOR_HEADER_BYTES;
            for _ in 0..count_or_sectors {
                if pos + ENTRY_HEADER_BYTES > end {
                    return Err(Error::Corrupt("packed slab entry header truncated"));
                }
                let tid = sector[pos];
                let flags = sector[pos + 1];
                let klen = u16::from_le_bytes([sector[pos + 2], sector[pos + 3]]) as usize;
                let vlen = u32::from_le_bytes([
                    sector[pos + 4],
                    sector[pos + 5],
                    sector[pos + 6],
                    sector[pos + 7],
                ]) as usize;
                pos += ENTRY_HEADER_BYTES;
                if pos + klen + vlen > end {
                    return Err(Error::Corrupt("packed slab entry body truncated"));
                }
                let kslice = &sector[pos..pos + klen];
                if tid == table_id && kslice == key {
                    if (flags & ENTRY_FLAG_TOMBSTONE) != 0 {
                        return Ok(SectorLookup::Found(None));
                    }
                    let vslice = &sector[pos + klen..pos + klen + vlen];
                    return Ok(SectorLookup::Found(Some(vslice.to_vec())));
                }
                pos += klen + vlen;
            }
            Ok(SectorLookup::NotFound)
        }
        SECTOR_MAGIC_LARGE => {
            if count_or_sectors < 2 {
                return Err(Error::Corrupt("large slab entry total_sectors < 2"));
            }
            let full_crc = u32::from_le_bytes([sector[12], sector[13], sector[14], sector[15]]);
            Ok(SectorLookup::LargeEntry {
                total_sectors: count_or_sectors,
                payload_bytes: used_or_payload,
                full_crc,
            })
        }
        _ => Err(Error::Corrupt("invalid slab sector magic")),
    }
}

/// Verify and decode a multi-sector `0xE502` large entry buffer (including sector 0).
pub fn decode_large_entry(
    span: &[u8],
    payload_bytes: u32,
    full_crc: u32,
) -> Result<(u8, Vec<u8>, Option<Vec<u8>>)> {
    let plen = payload_bytes as usize;
    if span.len() < LARGE_ENTRY_PREFIX_BYTES + plen || plen < ENTRY_HEADER_BYTES {
        return Err(Error::Corrupt("large slab entry span truncated"));
    }
    let payload = &span[LARGE_ENTRY_PREFIX_BYTES..LARGE_ENTRY_PREFIX_BYTES + plen];
    let actual_crc = crc32c(payload);
    if actual_crc != full_crc {
        return Err(Error::ChecksumMismatch {
            expected: full_crc,
            actual: actual_crc,
        });
    }
    let tid = payload[0];
    let flags = payload[1];
    let klen = u16::from_le_bytes([payload[2], payload[3]]) as usize;
    let vlen = u32::from_le_bytes([payload[4], payload[5], payload[6], payload[7]]) as usize;
    if ENTRY_HEADER_BYTES + klen + vlen != plen {
        return Err(Error::Corrupt("large slab entry length mismatch"));
    }
    let key = payload[ENTRY_HEADER_BYTES..ENTRY_HEADER_BYTES + klen].to_vec();
    let val = if (flags & ENTRY_FLAG_TOMBSTONE) != 0 {
        None
    } else {
        Some(payload[ENTRY_HEADER_BYTES + klen..].to_vec())
    };
    Ok((tid, key, val))
}

/// Narrows a seek from the fence at `fence_sector` to the last sector before the next fence whose
/// first entry is at or before `(table_id, start_key)`, by binary search over single sectors.
///
/// Only valid for slabs whose data sectors are all packed sectors, each starting with an entry.
fn seek_within_fence(
    meta: &SlabMeta,
    file: &File,
    fence_sector: u32,
    table_id: u8,
    start_key: &[u8],
) -> Result<u32> {
    let next_fence = meta.fences.partition_point(|f| f.sector_idx <= fence_sector);
    let window_end = meta
        .fences
        .get(next_fence)
        .map_or(meta.data_sectors, |f| f.sector_idx)
        .min(meta.data_sectors);
    let (mut lo, mut hi) = (fence_sector, window_end);
    let mut sector = [0u8; SECTOR_SIZE];
    while hi - lo > 1 {
        let mid = lo + (hi - lo) / 2;
        let offset = (SLAB_HEADER_BYTES as u64) + (mid as u64) * (SECTOR_SIZE as u64);
        file.read_exact_at(&mut sector, offset).map_err(|e| Error::Io {
            errno: e.raw_os_error().unwrap_or(5),
            context: "slab seek probe read",
        })?;
        let stored_crc = u32::from_le_bytes([sector[0], sector[1], sector[2], sector[3]]);
        let actual_crc = crc32c(&sector[4..SECTOR_SIZE]);
        if stored_crc != actual_crc {
            return Err(Error::ChecksumMismatch {
                expected: stored_crc,
                actual: actual_crc,
            });
        }
        let magic = u16::from_le_bytes([sector[4], sector[5]]);
        let count = u16::from_le_bytes([sector[6], sector[7]]);
        let used = u32::from_le_bytes([sector[8], sector[9], sector[10], sector[11]]) as usize;
        let pos = SECTOR_HEADER_BYTES;
        if magic != SECTOR_MAGIC_PACKED || count == 0 || used > SECTOR_SIZE || pos + ENTRY_HEADER_BYTES > used {
            // Not the layout this search relies on; scan the whole window instead.
            return Ok(fence_sector);
        }
        let tid = sector[pos];
        let klen = u16::from_le_bytes([sector[pos + 2], sector[pos + 3]]) as usize;
        let key_start = pos + ENTRY_HEADER_BYTES;
        if key_start + klen > used {
            return Err(Error::Corrupt("packed entry truncated"));
        }
        let first = (tid, &sector[key_start..key_start + klen]);
        if first <= (table_id, start_key) {
            lo = mid;
        } else {
            hi = mid;
        }
    }
    Ok(lo)
}

/// Streaming sequential cursor over all or a range of entries in an immutable slab,
/// verifying CRC32C on every sector read.
#[derive(Debug)]
pub struct SlabCursor {
    file: std::sync::Arc<File>,
    /// Sectors the next refill reads; starts small after a seek and doubles up to 64.
    batch_sectors: usize,
    buf: Vec<u8>,
    data_sectors: u32,
    next_sector: u32,
    pending: Vec<(u8, Vec<u8>, Option<Vec<u8>>)>,
    pending_idx: usize,
    filter_table: Option<u8>,
    start_key: Vec<u8>,
    end_key: Option<Vec<u8>>,
    done: bool,
}

impl SlabCursor {
    /// Stream every `(table_id, key, Option<value>)` entry in the slab (used for compaction).
    pub fn open_all(meta: &SlabMeta) -> Result<Self> {
        let file = meta.shared_file("open slab cursor")?;
        Ok(Self {
            file,
            batch_sectors: 64,
            buf: Vec::new(),
            data_sectors: meta.data_sectors,
            next_sector: 0,
            pending: Vec::new(),
            pending_idx: 0,
            filter_table: None,
            start_key: Vec::new(),
            end_key: None,
            done: meta.data_sectors == 0,
        })
    }

    /// Stream entries in `table_id` within `[start_key, end_key)`, seeking via in-RAM fences.
    pub fn open_range(
        meta: &SlabMeta,
        table_id: u8,
        start_key: &[u8],
        end_key: Option<&[u8]>,
    ) -> Result<Self> {
        let file = meta.shared_file("open slab range cursor")?;
        let mut start_sector = meta.seek_sector(table_id, start_key);
        if meta.all_packed && start_sector < meta.data_sectors {
            start_sector = seek_within_fence(meta, &file, start_sector, table_id, start_key)?;
        }
        Ok(Self {
            file,
            batch_sectors: 4,
            buf: Vec::new(),
            data_sectors: meta.data_sectors,
            next_sector: start_sector,
            pending: Vec::new(),
            pending_idx: 0,
            filter_table: Some(table_id),
            start_key: start_key.to_vec(),
            end_key: end_key.map(|e| e.to_vec()),
            done: start_sector >= meta.data_sectors,
        })
    }

    /// Advance and return the next matching `(table_id, key, Option<value>)`.
    pub fn next_entry(&mut self) -> Result<Option<SlabEntry>> {
        loop {
            while self.pending_idx < self.pending.len() {
                let entry = core::mem::take(&mut self.pending[self.pending_idx]);
                self.pending_idx += 1;
                if let Some(target_table) = self.filter_table {
                    if entry.0 < target_table {
                        continue;
                    }
                    if entry.0 > target_table {
                        self.done = true;
                        return Ok(None);
                    }
                    if entry.1.as_slice() < self.start_key.as_slice() {
                        continue;
                    }
                    if let Some(ref end) = self.end_key
                        && entry.1.as_slice() >= end.as_slice()
                    {
                        self.done = true;
                        return Ok(None);
                    }
                }
                return Ok(Some(entry));
            }
            if self.done || self.next_sector >= self.data_sectors {
                self.done = true;
                return Ok(None);
            }
            self.refill()?;
        }
    }

    fn refill(&mut self) -> Result<()> {
        self.pending.clear();
        self.pending_idx = 0;

        // Read up to 64 sectors (32 KiB) sequentially per refill for high scan throughput.
        let rem = (self.data_sectors - self.next_sector) as usize;
        let batch_sectors = rem.min(self.batch_sectors);
        self.batch_sectors = (self.batch_sectors * 2).min(64);
        let mut buf = core::mem::take(&mut self.buf);
        buf.resize(batch_sectors * SECTOR_SIZE, 0);
        let res = self.refill_from(&mut buf, batch_sectors);
        self.buf = buf;
        res
    }

    fn refill_from(&mut self, buf: &mut [u8], batch_sectors: usize) -> Result<()> {
        let offset = (SLAB_HEADER_BYTES as u64) + (self.next_sector as u64) * (SECTOR_SIZE as u64);
        self.file
            .read_exact_at(buf, offset)
            .map_err(|e| Error::Io {
                errno: e.raw_os_error().unwrap_or(5),
                context: "slab cursor read",
            })?;

        let mut sec_in_buf = 0usize;
        let mut past_end = false;
        while sec_in_buf < batch_sectors {
            let s_off = sec_in_buf * SECTOR_SIZE;
            let sector = &buf[s_off..s_off + SECTOR_SIZE];
            let stored_crc = u32::from_le_bytes([sector[0], sector[1], sector[2], sector[3]]);
            let actual_crc = crc32c(&sector[4..SECTOR_SIZE]);
            if stored_crc != actual_crc {
                return Err(Error::ChecksumMismatch {
                    expected: stored_crc,
                    actual: actual_crc,
                });
            }
            let magic = u16::from_le_bytes([sector[4], sector[5]]);
            let count_or_sectors = u16::from_le_bytes([sector[6], sector[7]]);
            let used_or_payload =
                u32::from_le_bytes([sector[8], sector[9], sector[10], sector[11]]);

            match magic {
                SECTOR_MAGIC_PACKED => {
                    let end = used_or_payload as usize;
                    if !(SECTOR_HEADER_BYTES..=SECTOR_SIZE).contains(&end) {
                        return Err(Error::Corrupt("packed sector used_bytes invalid"));
                    }
                    let mut pos = SECTOR_HEADER_BYTES;
                    for _ in 0..count_or_sectors {
                        if pos + ENTRY_HEADER_BYTES > end {
                            return Err(Error::Corrupt("packed entry truncated"));
                        }
                        let tid = sector[pos];
                        let flags = sector[pos + 1];
                        let klen = u16::from_le_bytes([sector[pos + 2], sector[pos + 3]]) as usize;
                        let vlen = u32::from_le_bytes([
                            sector[pos + 4],
                            sector[pos + 5],
                            sector[pos + 6],
                            sector[pos + 7],
                        ]) as usize;
                        pos += ENTRY_HEADER_BYTES;
                        if pos + klen + vlen > end {
                            return Err(Error::Corrupt("packed entry body truncated"));
                        }
                        let kslice = &sector[pos..pos + klen];
                        // Skip entries before the range without copying them, and stop decoding
                        // at the first one past it: a seek lands on a fence up to 64 KiB before
                        // its key and only needs the entries from there on.
                        if let Some(target_table) = self.filter_table {
                            if tid < target_table
                                || (tid == target_table && kslice < self.start_key.as_slice())
                            {
                                pos += klen + vlen;
                                continue;
                            }
                            if tid > target_table
                                || self
                                    .end_key
                                    .as_deref()
                                    .is_some_and(|end| kslice >= end)
                            {
                                past_end = true;
                                break;
                            }
                        }
                        let key = kslice.to_vec();
                        let val = if (flags & ENTRY_FLAG_TOMBSTONE) != 0 {
                            None
                        } else {
                            Some(sector[pos + klen..pos + klen + vlen].to_vec())
                        };
                        self.pending.push((tid, key, val));
                        pos += klen + vlen;
                    }
                    sec_in_buf += 1;
                    self.next_sector += 1;
                    if past_end {
                        self.next_sector = self.data_sectors;
                        break;
                    }
                }
                SECTOR_MAGIC_LARGE => {
                    let total_sectors = count_or_sectors as usize;
                    if total_sectors < 2
                        || self.next_sector as usize + total_sectors > self.data_sectors as usize
                    {
                        return Err(Error::Corrupt("large entry sector span out of bounds"));
                    }
                    let full_crc =
                        u32::from_le_bytes([sector[12], sector[13], sector[14], sector[15]]);
                    let entry = if sec_in_buf + total_sectors <= batch_sectors {
                        decode_large_entry(
                            &buf[s_off..s_off + total_sectors * SECTOR_SIZE],
                            used_or_payload,
                            full_crc,
                        )?
                    } else {
                        let mut large_buf = vec![0u8; total_sectors * SECTOR_SIZE];
                        let abs_off = (SLAB_HEADER_BYTES as u64)
                            + (self.next_sector as u64) * (SECTOR_SIZE as u64);
                        self.file
                            .read_exact_at(&mut large_buf, abs_off)
                            .map_err(|e| Error::Io {
                                errno: e.raw_os_error().unwrap_or(5),
                                context: "slab cursor read large entry",
                            })?;
                        decode_large_entry(&large_buf, used_or_payload, full_crc)?
                    };
                    self.pending.push(entry);
                    self.next_sector += total_sectors as u32;
                    if sec_in_buf + total_sectors <= batch_sectors {
                        sec_in_buf += total_sectors;
                    } else {
                        break;
                    }
                }
                _ => return Err(Error::Corrupt("unknown slab sector magic in cursor")),
            }
        }
        Ok(())
    }
}

fn encode_entry_into(dst: &mut [u8], table_id: u8, flags: u8, key: &[u8], val: &[u8]) {
    dst[0] = table_id;
    dst[1] = flags;
    dst[2..4].copy_from_slice(&(key.len() as u16).to_le_bytes());
    dst[4..8].copy_from_slice(&(val.len() as u32).to_le_bytes());
    dst[8..8 + key.len()].copy_from_slice(key);
    dst[8 + key.len()..].copy_from_slice(val);
}

#[derive(Debug)]
struct ParsedHeader {
    slab_id: u64,
    level: u8,
    checkpoint_block: u64,
    entry_count: u64,
    data_sectors: u32,
    key_index_offset: u64,
    key_index_bytes: u64,
}

fn encode_header(
    slab_id: u64,
    level: u8,
    checkpoint_block: u64,
    entry_count: u64,
    data_sectors: u32,
    key_index_offset: u64,
    key_index_bytes: u64,
) -> [u8; SLAB_HEADER_BYTES] {
    let mut page = [0u8; SLAB_HEADER_BYTES];
    page[0..8].copy_from_slice(&SLAB_MAGIC);
    page[8..12].copy_from_slice(&SLAB_VERSION.to_le_bytes());
    page[12..20].copy_from_slice(&slab_id.to_le_bytes());
    page[20] = level;
    page[24..32].copy_from_slice(&checkpoint_block.to_le_bytes());
    page[32..40].copy_from_slice(&entry_count.to_le_bytes());
    page[40..44].copy_from_slice(&data_sectors.to_le_bytes());
    page[48..56].copy_from_slice(&key_index_offset.to_le_bytes());
    page[56..64].copy_from_slice(&key_index_bytes.to_le_bytes());
    let crc = crc32c(&page[0..64]);
    page[64..68].copy_from_slice(&crc.to_le_bytes());
    page
}

fn decode_header(page: &[u8; SLAB_HEADER_BYTES]) -> Result<ParsedHeader> {
    if page[0..8] != SLAB_MAGIC {
        return Err(Error::Corrupt("invalid slab magic"));
    }
    let stored_crc = u32::from_le_bytes([page[64], page[65], page[66], page[67]]);
    let actual_crc = crc32c(&page[0..64]);
    if stored_crc != actual_crc {
        return Err(Error::ChecksumMismatch {
            expected: stored_crc,
            actual: actual_crc,
        });
    }
    let version = u32::from_le_bytes([page[8], page[9], page[10], page[11]]);
    if version != SLAB_VERSION {
        return Err(Error::Corrupt("unsupported slab version"));
    }
    let slab_id = u64::from_le_bytes([
        page[12], page[13], page[14], page[15], page[16], page[17], page[18], page[19],
    ]);
    let level = page[20];
    let checkpoint_block = u64::from_le_bytes([
        page[24], page[25], page[26], page[27], page[28], page[29], page[30], page[31],
    ]);
    let entry_count = u64::from_le_bytes([
        page[32], page[33], page[34], page[35], page[36], page[37], page[38], page[39],
    ]);
    let data_sectors = u32::from_le_bytes([page[40], page[41], page[42], page[43]]);
    let key_index_offset = u64::from_le_bytes([
        page[48], page[49], page[50], page[51], page[52], page[53], page[54], page[55],
    ]);
    let key_index_bytes = u64::from_le_bytes([
        page[56], page[57], page[58], page[59], page[60], page[61], page[62], page[63],
    ]);
    Ok(ParsedHeader {
        slab_id,
        level,
        checkpoint_block,
        entry_count,
        data_sectors,
        key_index_offset,
        key_index_bytes,
    })
}

fn encode_trailer(index_entries: &[(u64, u32)], fences: &[SectorFence]) -> Vec<u8> {
    let fence_bytes: usize = fences.iter().map(|f| 7 + f.first_key.len()).sum();
    let total = 8 + 8 + 4 + index_entries.len() * 12 + fence_bytes + 4;
    let mut out = Vec::with_capacity(total);
    out.extend_from_slice(&SLAB_TRAILER_MAGIC);
    out.extend_from_slice(&(index_entries.len() as u64).to_le_bytes());
    out.extend_from_slice(&(fences.len() as u32).to_le_bytes());
    for &(hash, sector_idx) in index_entries {
        out.extend_from_slice(&hash.to_le_bytes());
        out.extend_from_slice(&sector_idx.to_le_bytes());
    }
    for f in fences {
        out.extend_from_slice(&f.sector_idx.to_le_bytes());
        out.push(f.table_id);
        out.extend_from_slice(&(f.first_key.len() as u16).to_le_bytes());
        out.extend_from_slice(&f.first_key);
    }
    let crc = crc32c(&out);
    out.extend_from_slice(&crc.to_le_bytes());
    out
}

fn decode_trailer(
    buf: &[u8],
    expected_entries: u64,
) -> Result<(Vec<SlabIndexEntry>, Vec<SectorFence>)> {
    if buf.len() < 24 {
        return Err(Error::Corrupt("slab trailer too short"));
    }
    if buf[0..8] != SLAB_TRAILER_MAGIC {
        return Err(Error::Corrupt("invalid slab trailer magic"));
    }
    let crc_off = buf.len() - 4;
    let stored_crc = u32::from_le_bytes([
        buf[crc_off],
        buf[crc_off + 1],
        buf[crc_off + 2],
        buf[crc_off + 3],
    ]);
    let actual_crc = crc32c(&buf[..crc_off]);
    if stored_crc != actual_crc {
        return Err(Error::ChecksumMismatch {
            expected: stored_crc,
            actual: actual_crc,
        });
    }
    let count = u64::from_le_bytes([
        buf[8], buf[9], buf[10], buf[11], buf[12], buf[13], buf[14], buf[15],
    ]);
    if count != expected_entries {
        return Err(Error::Corrupt("slab trailer entry_count mismatch"));
    }
    let fence_count = u32::from_le_bytes([buf[16], buf[17], buf[18], buf[19]]) as usize;
    let mut o = 20usize;
    let index_bytes = (count as usize)
        .checked_mul(12)
        .ok_or(Error::Corrupt("slab trailer index overflow"))?;
    if o + index_bytes > crc_off {
        return Err(Error::Corrupt("slab trailer index truncated"));
    }
    let mut index_entries = Vec::with_capacity(count as usize);
    for _ in 0..count {
        let hash = u64::from_le_bytes([
            buf[o],
            buf[o + 1],
            buf[o + 2],
            buf[o + 3],
            buf[o + 4],
            buf[o + 5],
            buf[o + 6],
            buf[o + 7],
        ]);
        let sec = u32::from_le_bytes([buf[o + 8], buf[o + 9], buf[o + 10], buf[o + 11]]);
        index_entries.push((hash, sec));
        o += 12;
    }
    let mut fences = Vec::with_capacity(fence_count);
    for _ in 0..fence_count {
        if o + 7 > crc_off {
            return Err(Error::Corrupt("slab trailer fence truncated"));
        }
        let sector_idx = u32::from_le_bytes([buf[o], buf[o + 1], buf[o + 2], buf[o + 3]]);
        let table_id = buf[o + 4];
        let klen = u16::from_le_bytes([buf[o + 5], buf[o + 6]]) as usize;
        o += 7;
        if o + klen > crc_off {
            return Err(Error::Corrupt("slab trailer fence key truncated"));
        }
        let first_key = buf[o..o + klen].to_vec();
        o += klen;
        fences.push(SectorFence {
            sector_idx,
            table_id,
            first_key,
        });
    }
    Ok((index_entries, fences))
}

#[inline]
const fn align_up_u64(val: u64, align: u64) -> u64 {
    let rem = val % align;
    if rem == 0 { val } else { val + (align - rem) }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn slab_write_reopen_large_value_and_crc_corruption() {
        let dir = std::env::temp_dir().join(format!(
            "evmdb_disk_slab_test_{}_{}",
            std::process::id(),
            tempodb_primitives::fast_hash64(2, b"slab")
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let big_code = vec![0x60u8; 6_500]; // spans 13 sectors
        let entries = vec![
            (0u8, b"acc_001".to_vec(), Some(b"balance_100".to_vec())),
            (0u8, b"acc_002".to_vec(), None), // tombstone
            (0u8, b"acc_003".to_vec(), Some(Vec::new())), // empty value != tombstone
            (1u8, b"code_01".to_vec(), Some(big_code.clone())),
        ];
        let written = write_slab(&dir, 7, 1, 50, entries.clone()).unwrap();
        assert_eq!(written.meta.entry_count, 4);
        assert_eq!(written.index_entries.len(), 4);

        let (reopened, reopened_idx) = open_slab(&dir, 7).unwrap();
        assert_eq!(reopened.entry_count, 4);
        assert_eq!(reopened_idx, written.index_entries);

        // Stream all entries back via cursor and verify exact parity.
        let mut cursor = SlabCursor::open_all(&reopened).unwrap();
        let mut got = Vec::new();
        while let Some(e) = cursor.next_entry().unwrap() {
            got.push(e);
        }
        assert_eq!(got, entries);

        // Corrupt a byte inside the first data sector and verify CRC32C catches it.
        let f = OpenOptions::new()
            .read(true)
            .write(true)
            .open(&reopened.path)
            .unwrap();
        let mut sec = [0u8; SECTOR_SIZE];
        f.read_exact_at(&mut sec, SLAB_HEADER_BYTES as u64).unwrap();
        assert_eq!(
            lookup_in_sector(&sec, 0, b"acc_001").unwrap(),
            SectorLookup::Found(Some(b"balance_100".to_vec()))
        );
        sec[24] ^= 0xFF;
        assert!(matches!(
            lookup_in_sector(&sec, 0, b"acc_001"),
            Err(Error::ChecksumMismatch { .. })
        ));

        // Write corrupted sector to disk and verify cursor detects corruption too.
        f.write_all_at(&sec, SLAB_HEADER_BYTES as u64).unwrap();
        drop(f);
        let mut cursor_corrupt = SlabCursor::open_all(&reopened).unwrap();
        assert!(matches!(
            cursor_corrupt.next_entry(),
            Err(Error::ChecksumMismatch { .. })
        ));

        let _ = std::fs::remove_dir_all(&dir);
    }
}
