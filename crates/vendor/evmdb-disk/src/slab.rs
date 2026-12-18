//! Immutable EVMDB slabs. A 4 KiB header precedes CRC32C-protected data pages.
//! Entries larger than a page occupy a contiguous span with a second checksum.
//! The trailer holds the first key of each page or span. For L1, it also holds
//! the fingerprints needed to rule out point misses across overlapping slabs.

use crate::{
    index::key_hash,
    packed,
    superblock::{SlabDescriptor, sync_dir},
};
use memmap2::Mmap;
use std::{
    fs::{File, OpenOptions},
    io::{BufWriter, Write},
    os::unix::fs::FileExt,
    path::{Path, PathBuf},
    sync::Arc,
};
use tempodb_primitives::{Error, PAGE_SIZE, Result};

pub const SLAB_MAGIC: [u8; 8] = *b"EVMDSLB1";
pub const SLAB_TRAILER_MAGIC: [u8; 8] = *b"EVMDTRL1";
// Packed storage trie keys now end at the 33-byte subkey, not the node data.
pub const SLAB_VERSION: u32 = 4;
pub const SLAB_HEADER_BYTES: usize = PAGE_SIZE;

pub const SECTOR_HEADER_BYTES: usize = 12;
pub const SECTOR_MAGIC_PACKED: u16 = 0xE501;
pub const SECTOR_MAGIC_LARGE: u16 = 0xE502;
pub const ENTRY_HEADER_BYTES: usize = 8;
pub const ENTRY_FLAG_TOMBSTONE: u8 = 0x01;
pub const MAX_PACKED_ENTRY_BYTES: usize = packed::MAX_ENTRY;
const LARGE_ENTRY_PREFIX_BYTES: usize = 16; // 12 B sector header + 4 B full_crc32c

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

/// Narrow the page search to one bucket of keys with the same leading bytes.
/// A large token can span millions of pages. Aim for one page per bucket so
/// a seek doesn't have to chase pointers through a long list of separators.
/// Full key comparisons still decide the result.
#[derive(Debug)]
struct BucketIndex {
    table: u8,
    prefix: Vec<u8>,
    offsets: Box<[u32]>,
}

impl BucketIndex {
    const MIN_FENCES: usize = 1 << 14;
    // Bound the offset array to 64 MiB per contract in a slab.
    const MAX_BUCKETS: usize = 1 << 24;

    fn build(fences: &[SectorFence]) -> Arc<[Self]> {
        let mut indexes = Vec::new();
        let mut base = 0;
        for group in fences.chunk_by(|a, b| {
            a.table_id == b.table_id && a.first_key.get(..32) == b.first_key.get(..32)
        }) {
            let first = &group[0];
            let last = &group[group.len() - 1];
            if group.len() >= Self::MIN_FENCES && first.first_key.len() >= 32 {
                let shared = first
                    .first_key
                    .iter()
                    .zip(&last.first_key)
                    .take_while(|(a, b)| a == b)
                    .count();
                let prefix = first.first_key[..shared].to_vec();
                let buckets = group.len().clamp(1 << 16, Self::MAX_BUCKETS);
                let mut offsets = Vec::with_capacity(buckets + 1);
                for (i, f) in group.iter().enumerate() {
                    let bucket = Self::bucket(&f.first_key[shared..], buckets);
                    if offsets.len() <= bucket {
                        // A slab has at most u32::MAX pages, and at most one fence per page.
                        offsets.resize(bucket + 1, (base + i) as u32);
                    }
                }
                offsets.resize(buckets + 1, (base + group.len()) as u32);
                indexes.push(Self {
                    table: first.table_id,
                    prefix,
                    offsets: offsets.into_boxed_slice(),
                });
            }
            base += group.len();
        }
        indexes.into()
    }

    fn bucket(bytes: &[u8], buckets: usize) -> usize {
        // Zero padding preserves sort order, including for short seek keys.
        let head = match bytes.first_chunk::<4>() {
            Some(head) => *head,
            None => {
                let mut head = [0; 4];
                head[..bytes.len()].copy_from_slice(bytes);
                head
            }
        };
        // u32 times at most 2^24 fits in u64. Scaling by the high bits keeps
        // the mapping monotone even when the bucket count isn't a power of two.
        let prefix = u64::from(u32::from_be_bytes(head));
        ((prefix * buckets as u64) >> 32) as usize
    }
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
    /// Every pinned reader shares the same directory.
    pub fences: Arc<[SectorFence]>,
    /// `(table_id, key)` of the last entry in the slab, `None` for an empty slab.
    pub last_key: Option<(u8, Vec<u8>)>,
    /// The mapping pins the inode even after compaction unlinks the path.
    pages: Arc<Mmap>,
    buckets: Arc<[BucketIndex]>,
}

fn map_slab(file: &File) -> Result<Arc<Mmap>> {
    // SAFETY: Writers finish a temporary file and rename it into place. Once
    // published a slab is never modified or truncated, only unlinked.
    let pages = unsafe { Mmap::map(file) }.map_err(|e| Error::Io {
        errno: e.raw_os_error().unwrap_or(5),
        context: "map immutable slab",
    })?;
    // A random balance lookup shouldn't read the next 128 KiB of unrelated slots.
    pages
        .advise(memmap2::Advice::Random)
        .map_err(|e| Error::Io {
            errno: e.raw_os_error().unwrap_or(5),
            context: "set random access on slab",
        })?;
    Ok(Arc::new(pages))
}

impl SlabMeta {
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

    pub(crate) fn first(&self) -> Option<(u8, &[u8])> {
        self.fences
            .first()
            .map(|f| (f.table_id, f.first_key.as_slice()))
    }

    pub(crate) fn last(&self) -> Option<(u8, &[u8])> {
        self.last_key.as_ref().map(|(t, key)| (*t, key.as_slice()))
    }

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

    pub(crate) fn index_bytes(&self) -> usize {
        std::mem::size_of_val(self.fences.as_ref())
            + self
                .fences
                .iter()
                .map(|f| f.first_key.capacity())
                .sum::<usize>()
            + self
                .buckets
                .iter()
                .map(|b| std::mem::size_of_val(b.offsets.as_ref()) + b.prefix.capacity())
                .sum::<usize>()
    }

    /// Page that can hold the key, or the first page for a key before this slab.
    pub fn seek_sector(&self, table_id: u8, start_key: &[u8]) -> u32 {
        let mut start = 0;
        let mut end = self.fences.len();
        for index in self.buckets.iter() {
            if index.table == table_id
                && let Some(suffix) = start_key.strip_prefix(index.prefix.as_slice())
            {
                let bucket = BucketIndex::bucket(suffix, index.offsets.len() - 1);
                start = index.offsets[bucket] as usize;
                end = index.offsets[bucket + 1] as usize;
                break;
            }
        }
        let after = start
            + self.fences[start..end]
                .partition_point(|f| (f.table_id, f.first_key.as_slice()) <= (table_id, start_key));
        self.fences
            .get(after.saturating_sub(1))
            .map_or(0, |f| f.sector_idx)
    }
}

/// Result returned when writing a new immutable slab.
#[derive(Debug)]
pub struct WrittenSlab {
    pub meta: SlabMeta,
    pub index_entries: Vec<(u64, u32)>,
}

/// Outcome of inspecting a single 4 KiB data sector read from NVMe.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SectorLookup {
    /// Exact `(table_id, key)` found inside this 4 KiB packed sector (`None` = tombstone).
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
/// 4 KiB sector-aligned CRC32C slab file, `fsync` the file, atomically rename into place,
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
    let mut page = packed::Builder::new();
    let mut data_sectors: u32 = 0;
    let mut entry_count: u64 = 0;
    let mut prev_key: Option<(u8, Vec<u8>)> = None;
    let flush = |writer: &mut BufWriter<File>,
                 page: &mut packed::Builder,
                 data_sectors: &mut u32|
     -> Result<()> {
        if !page.is_empty() {
            writer.write_all(page.finish()).map_err(|e| Error::Io {
                errno: e.raw_os_error().unwrap_or(5),
                context: "write packed slab page",
            })?;
            *data_sectors = data_sectors
                .checked_add(1)
                .ok_or(Error::InvalidConfig("slab exceeds u32::MAX pages"))?;
        }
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
        let sector_idx;
        if encoded_len <= MAX_PACKED_ENTRY_BYTES {
            let mut first = page.is_empty();
            if !page.push(table_id, flags, &key, val_slice) {
                flush(&mut writer, &mut page, &mut data_sectors)?;
                first = true;
                if !page.push(table_id, flags, &key, val_slice) {
                    return Err(Error::InvalidInput("packed row exceeds an empty page"));
                }
            }
            sector_idx = data_sectors;
            if first {
                fences.push(SectorFence {
                    sector_idx,
                    table_id,
                    first_key: key.clone(),
                });
            }
        } else {
            flush(&mut writer, &mut page, &mut data_sectors)?;
            let total_bytes = LARGE_ENTRY_PREFIX_BYTES + encoded_len;
            let total_sectors = total_bytes.div_ceil(PAGE_SIZE);
            if total_sectors > u16::MAX as usize {
                return Err(Error::InvalidInput(
                    "large slab entry exceeds u16::MAX pages",
                ));
            }
            sector_idx = data_sectors;
            fences.push(SectorFence {
                sector_idx,
                table_id,
                first_key: key.clone(),
            });

            let mut buf = vec![0u8; total_sectors * PAGE_SIZE];
            encode_entry_into(
                &mut buf[LARGE_ENTRY_PREFIX_BYTES..LARGE_ENTRY_PREFIX_BYTES + encoded_len],
                table_id,
                flags,
                &key,
                val_slice,
            );
            let full_crc = crc_fast::crc32_iscsi(
                &buf[LARGE_ENTRY_PREFIX_BYTES..LARGE_ENTRY_PREFIX_BYTES + encoded_len],
            );
            buf[4..6].copy_from_slice(&SECTOR_MAGIC_LARGE.to_le_bytes());
            buf[6..8].copy_from_slice(&(total_sectors as u16).to_le_bytes());
            buf[8..12].copy_from_slice(&(encoded_len as u32).to_le_bytes());
            buf[12..16].copy_from_slice(&full_crc.to_le_bytes());
            let sec0_crc = crc_fast::crc32_iscsi(&buf[4..PAGE_SIZE]);
            buf[0..4].copy_from_slice(&sec0_crc.to_le_bytes());

            writer.write_all(&buf).map_err(|e| Error::Io {
                errno: e.raw_os_error().unwrap_or(5),
                context: "write large slab entry",
            })?;
            data_sectors = data_sectors
                .checked_add(total_sectors as u32)
                .ok_or(Error::InvalidConfig("slab exceeds u32::MAX sectors"))?;
        }
        if level != 2 {
            index_entries.push((key_hash(table_id, &key), sector_idx));
        }

        entry_count += 1;
        prev_key = Some((table_id, key));
    }

    flush(&mut writer, &mut page, &mut data_sectors)?;
    let key_index_offset = SLAB_HEADER_BYTES as u64 + u64::from(data_sectors) * PAGE_SIZE as u64;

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
        buckets: BucketIndex::build(&fences),
        fences: fences.into(),
        last_key: prev_key,
        pages: map_slab(&file)?,
    };
    Ok(WrittenSlab {
        meta,
        index_entries,
    })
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
    if hdr.key_index_offset
        != SLAB_HEADER_BYTES as u64 + u64::from(hdr.data_sectors) * PAGE_SIZE as u64
        || hdr
            .key_index_offset
            .checked_add(hdr.key_index_bytes)
            .is_none_or(|end| end > file_size)
    {
        return Err(Error::Corrupt("slab trailer extends past EOF"));
    }

    let mut trailer = vec![0u8; hdr.key_index_bytes as usize];
    file.read_exact_at(&mut trailer, hdr.key_index_offset)
        .map_err(|e| Error::Io {
            errno: e.raw_os_error().unwrap_or(5),
            context: "read slab trailer",
        })?;
    let hashes = if hdr.level == 2 { 0 } else { hdr.entry_count };
    let (index_entries, fences) = decode_trailer(&trailer, hashes)?;
    if hdr.data_sectors != 0 && fences.first().is_none_or(|f| f.sector_idx != 0)
        || fences
            .last()
            .is_some_and(|f| f.sector_idx >= hdr.data_sectors)
        || fences.windows(2).any(|pair| {
            pair[0].sector_idx >= pair[1].sector_idx
                || (pair[0].table_id, &pair[0].first_key) >= (pair[1].table_id, &pair[1].first_key)
        })
    {
        return Err(Error::Corrupt("invalid slab page directory"));
    }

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
        buckets: BucketIndex::build(&fences),
        fences: fences.into(),
        last_key: None,
        pages: map_slab(&file)?,
    };
    let mut meta = meta;
    meta.last_key = meta.read_last_key()?;
    Ok((meta, index_entries))
}

/// Inspect a single 4 KiB data sector read from disk, verifying its CRC32C checksum first.
pub fn lookup_in_sector(
    sector: &[u8; PAGE_SIZE],
    table_id: u8,
    key: &[u8],
) -> Result<SectorLookup> {
    let (magic, count_or_sectors, used_or_payload) = page_header(sector)?;
    match magic {
        SECTOR_MAGIC_PACKED => {
            let layout = packed::Layout::decode(count_or_sectors, used_or_payload)?;
            let i = layout.lower_bound(sector, table_id, key)?;
            if i < layout.count {
                let row = layout.row(sector, i)?;
                if row.compare(table_id, key).is_eq() {
                    return Ok(SectorLookup::Found(row.value()));
                }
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
    let actual_crc = crc_fast::crc32_iscsi(payload);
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

fn page_header(page: &[u8; PAGE_SIZE]) -> Result<(u16, u16, u32)> {
    let stored = u32::from_le_bytes([page[0], page[1], page[2], page[3]]);
    let actual = crc_fast::crc32_iscsi(&page[4..]);
    if stored != actual {
        return Err(Error::ChecksumMismatch {
            expected: stored,
            actual,
        });
    }
    let magic = u16::from_le_bytes([page[4], page[5]]);
    let count = u16::from_le_bytes([page[6], page[7]]);
    let used = u32::from_le_bytes([page[8], page[9], page[10], page[11]]);
    Ok((magic, count, used))
}

/// A seek reads one page and copies out only the requested rows. Once positioned,
/// a cursor can walk the rest of the page without another read or checksum.
#[derive(Debug)]
pub struct SlabCursor {
    pages: Arc<Mmap>,
    offset: usize,
    layout: packed::Layout,
    row: usize,
    data_sectors: u32,
    next_sector: u32,
    filter_table: Option<u8>,
    start_key: Option<Vec<u8>>,
    end_key: Option<Vec<u8>>,
    done: bool,
}

impl SlabCursor {
    /// Stream every entry in the slab, including tombstones.
    pub fn open_all(meta: &SlabMeta) -> Result<Self> {
        Ok(Self {
            pages: meta.pages.clone(),
            offset: 0,
            layout: packed::Layout::default(),
            row: 0,
            data_sectors: meta.data_sectors,
            next_sector: 0,
            filter_table: None,
            start_key: None,
            end_key: None,
            done: meta.data_sectors == 0,
        })
    }

    /// Read a single table in [start_key, end_key).
    pub fn open_range(
        meta: &SlabMeta,
        table_id: u8,
        start_key: &[u8],
        end_key: Option<&[u8]>,
    ) -> Result<Self> {
        Ok(Self {
            next_sector: meta.seek_sector(table_id, start_key),
            filter_table: Some(table_id),
            start_key: Some(start_key.to_vec()),
            end_key: end_key.map(<[u8]>::to_vec),
            ..Self::open_all(meta)?
        })
    }

    /// Advance to the next matching row. A missing value is a tombstone, not EOF.
    pub fn next_entry(&mut self) -> Result<Option<SlabEntry>> {
        let start = self.start_key.take();
        let end = self.end_key.take();
        let item = self.read_row(start.as_deref(), end.as_deref());
        self.end_key = end;
        item
    }

    /// Borrow the search bounds until the caller decides whether to keep this cursor.
    pub(crate) fn seek(
        meta: &SlabMeta,
        table: u8,
        start: &[u8],
        end: Option<&[u8]>,
    ) -> Result<Option<(SlabEntry, Self)>> {
        let mut cursor = Self::open_all(meta)?;
        cursor.next_sector = meta.seek_sector(table, start);
        cursor.filter_table = Some(table);
        Ok(cursor.read_row(Some(start), end)?.map(|row| (row, cursor)))
    }

    /// Resume this cursor only up to the next row in another layer, or the range end.
    pub(crate) fn stop_at(&mut self, end: Option<Vec<u8>>) {
        self.end_key = end;
    }

    fn read_row(
        &mut self,
        mut lower: Option<&[u8]>,
        upper: Option<&[u8]>,
    ) -> Result<Option<SlabEntry>> {
        while !self.done {
            if self.row < self.layout.count {
                let page = self.pages[self.offset..]
                    .first_chunk()
                    .ok_or(Error::Corrupt("truncated packed page"))?;
                let row = self.layout.row(page, self.row)?;
                self.row += 1;
                if let Some(table) = self.filter_table {
                    if row.table < table {
                        continue;
                    }
                    if row.table != table
                        || upper.is_some_and(|end| !row.compare(table, end).is_lt())
                    {
                        self.done = true;
                        return Ok(None);
                    }
                }
                return Ok(Some(row.to_entry()));
            }
            if self.next_sector >= self.data_sectors {
                self.done = true;
                break;
            }
            self.offset = SLAB_HEADER_BYTES + self.next_sector as usize * PAGE_SIZE;
            let page = self.pages[self.offset..]
                .first_chunk()
                .ok_or(Error::Corrupt("truncated slab page"))?;
            let (magic, count, used) = page_header(page)?;
            match magic {
                SECTOR_MAGIC_PACKED => {
                    self.next_sector += 1;
                    self.layout = packed::Layout::decode(count, used)?;
                    self.row = match (self.filter_table, lower.take()) {
                        (Some(table), Some(start)) => {
                            self.layout.lower_bound(page, table, start)?
                        }
                        _ => 0,
                    };
                }
                SECTOR_MAGIC_LARGE => {
                    if count < 2 || u32::from(count) > self.data_sectors - self.next_sector {
                        return Err(Error::Corrupt("large entry sector span out of bounds"));
                    }
                    let full_crc = u32::from_le_bytes([page[12], page[13], page[14], page[15]]);
                    let span =
                        &self.pages[self.offset..self.offset + usize::from(count) * PAGE_SIZE];
                    self.next_sector += u32::from(count);
                    let entry = decode_large_entry(span, used, full_crc)?;
                    if let Some(table) = self.filter_table {
                        if entry.0 < table
                            || (entry.0 == table
                                && lower.is_some_and(|start| entry.1.as_slice() < start))
                        {
                            continue;
                        }
                        if entry.0 > table || upper.is_some_and(|end| entry.1.as_slice() >= end) {
                            self.done = true;
                            return Ok(None);
                        }
                    }
                    return Ok(Some(entry));
                }
                _ => return Err(Error::Corrupt("unknown slab page magic")),
            }
        }
        Ok(None)
    }
}

pub(super) fn encode_entry_into(dst: &mut [u8], table_id: u8, flags: u8, key: &[u8], val: &[u8]) {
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
    let crc = crc_fast::crc32_iscsi(&page[0..64]);
    page[64..68].copy_from_slice(&crc.to_le_bytes());
    page
}

fn decode_header(page: &[u8; SLAB_HEADER_BYTES]) -> Result<ParsedHeader> {
    if page[0..8] != SLAB_MAGIC {
        return Err(Error::Corrupt("invalid slab magic"));
    }
    let stored_crc = u32::from_le_bytes([page[64], page[65], page[66], page[67]]);
    let actual_crc = crc_fast::crc32_iscsi(&page[0..64]);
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
    let crc = crc_fast::crc32_iscsi(&out);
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
    let actual_crc = crc_fast::crc32_iscsi(&buf[..crc_off]);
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
    let index_bytes = usize::try_from(count)
        .map_err(|_| Error::Corrupt("slab index too large"))?
        .checked_mul(12)
        .ok_or(Error::Corrupt("slab trailer index overflow"))?;
    if index_bytes > crc_off - o {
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
    if fence_count > (crc_off - o) / 7 {
        return Err(Error::Corrupt("invalid slab fence count"));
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
    if o != crc_off {
        return Err(Error::Corrupt("trailing slab index bytes"));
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
    fn sparse_prefix_buckets_agree_with_full_directory_search() {
        let dir = std::env::temp_dir().join(format!("slab_buckets_{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let mut slab = write_slab(&dir, 1, 2, 0, [(1, vec![1], Some(vec![1]))])
            .unwrap()
            .meta;
        let mut fences = Vec::new();
        // Cover the small, fixed-size directory and a larger, non-power-of-two one.
        for (account, pages) in [(1, 20_000u32), (4, 85_103)] {
            for i in 0..pages {
                let mut first_key = vec![account; 32];
                first_key.extend_from_slice(&(i * (u32::MAX / pages)).to_be_bytes());
                fences.push(SectorFence {
                    sector_idx: fences.len() as u32,
                    table_id: 1,
                    first_key,
                });
            }
        }
        slab.buckets = BucketIndex::build(&fences);
        slab.fences = fences.into();
        assert_eq!(slab.buckets.len(), 2);
        for f in slab.fences.iter().step_by(13) {
            let mut key = f.first_key.clone();
            key[35] ^= 0x80;
            for needle in [
                f.first_key.as_slice(),
                &key,
                &key[..32],
                &key[..33],
                &key[..34],
                &key[..35],
            ] {
                let pos = slab
                    .fences
                    .partition_point(|f| f.first_key.as_slice() <= needle);
                assert_eq!(slab.seek_sector(1, needle) as usize, pos.saturating_sub(1));
            }
        }
        assert_eq!(slab.seek_sector(0, &[1; 32]), 0);
        assert_eq!(slab.seek_sector(2, &[]) as usize, slab.fences.len() - 1);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn slab_write_reopen_large_value_and_crc_corruption() {
        let dir = std::env::temp_dir().join(format!(
            "evmdb_disk_slab_test_{}_{}",
            std::process::id(),
            tempodb_primitives::fast_hash64(2, b"slab")
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let big_code = vec![0x60u8; 6_500]; // spans two pages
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
        let mut sec = [0u8; PAGE_SIZE];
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
        drop(cursor);
        drop(reopened);
        drop(written);
        f.write_all_at(&sec, SLAB_HEADER_BYTES as u64).unwrap();
        drop(f);
        let (reopened, _) = open_slab(&dir, 7).unwrap();
        let mut cursor_corrupt = SlabCursor::open_all(&reopened).unwrap();
        assert!(matches!(
            cursor_corrupt.next_entry(),
            Err(Error::ChecksumMismatch { .. })
        ));

        let _ = std::fs::remove_dir_all(&dir);
    }
}
