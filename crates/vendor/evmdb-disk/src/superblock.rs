//! Dual-slot 4 KiB CRC32C `evmdb.superblock` with atomic generation flip and
//! torn-write recovery.

use std::fs::{File, OpenOptions};
use std::os::unix::fs::FileExt;
use std::path::Path;
use tempodb_primitives::{EMPTY_ROOT_HASH, Error, H256, PAGE_SIZE, Result, crc32c};

pub const DISK_SUPERBLOCK_MAGIC: [u8; 8] = *b"EVMD_SB1";
pub const DISK_SUPERBLOCK_VERSION: u32 = 1;
pub const SUPERBLOCK_FILENAME: &str = "evmdb.superblock";
pub const SUPERBLOCK_FILE_BYTES: u64 = (PAGE_SIZE * 2) as u64;
/// Up to 96 active immutable slabs per 4 KiB superblock page (96 * 40 = 3840 B).
pub const MAX_SUPERBLOCK_SLABS: usize = 96;

const HEADER_BYTES: usize = 108;
const SLAB_DESC_BYTES: usize = 40;
const CRC_OFFSET: usize = PAGE_SIZE - 4;

/// Persistent descriptor for an active immutable L1 or L2 slab.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct SlabDescriptor {
    pub slab_id: u64,
    pub level: u8,
    pub flags: u8,
    pub entry_count: u64,
    pub file_size: u64,
    pub data_sectors: u32,
    pub checkpoint_block: u64,
}

/// Dual-slot 4 KiB CRC32C superblock persisted in `evmdb.superblock`.
///
/// Even generations write to slot 0 (offset 0), odd generations write to slot 1
/// (offset 4096), followed by `fsync`. A torn write on the newer slot always leaves
/// the previous valid generation intact in the alternate slot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiskSuperblock {
    pub version: u32,
    pub generation: u64,
    pub checkpoint_block: u64,
    pub checkpoint_hash: H256,
    pub state_root: H256,
    pub next_slab_id: u64,
    pub slabs: Vec<SlabDescriptor>,
}

impl DiskSuperblock {
    pub fn new_empty() -> Self {
        Self {
            version: DISK_SUPERBLOCK_VERSION,
            generation: 0,
            checkpoint_block: 0,
            checkpoint_hash: H256::ZERO,
            state_root: EMPTY_ROOT_HASH,
            next_slab_id: 1,
            slabs: Vec::new(),
        }
    }

    #[inline]
    pub const fn slot_offset(generation: u64) -> u64 {
        (generation & 1) * (PAGE_SIZE as u64)
    }

    /// Encode this superblock into a 4 KiB page protected by CRC32C at `[4092..4096]`.
    pub fn encode(&self, out: &mut [u8; PAGE_SIZE]) -> Result<()> {
        if self.slabs.len() > MAX_SUPERBLOCK_SLABS {
            return Err(Error::InvalidConfig(
                "active slab count exceeds MAX_SUPERBLOCK_SLABS",
            ));
        }
        out.fill(0);
        let mut o = 0usize;
        let put = |buf: &mut [u8], pos: &mut usize, src: &[u8]| {
            buf[*pos..*pos + src.len()].copy_from_slice(src);
            *pos += src.len();
        };

        put(out, &mut o, &DISK_SUPERBLOCK_MAGIC);
        put(out, &mut o, &self.version.to_le_bytes());
        put(out, &mut o, &self.generation.to_le_bytes());
        put(out, &mut o, &self.checkpoint_block.to_le_bytes());
        put(out, &mut o, self.checkpoint_hash.as_bytes());
        put(out, &mut o, self.state_root.as_bytes());
        put(out, &mut o, &self.next_slab_id.to_le_bytes());
        put(out, &mut o, &(self.slabs.len() as u16).to_le_bytes());
        put(out, &mut o, &[0u8; 6]);
        debug_assert_eq!(o, HEADER_BYTES);

        for s in &self.slabs {
            put(out, &mut o, &s.slab_id.to_le_bytes());
            put(out, &mut o, &[s.level, s.flags, 0, 0]);
            put(out, &mut o, &s.entry_count.to_le_bytes());
            put(out, &mut o, &s.file_size.to_le_bytes());
            put(out, &mut o, &s.data_sectors.to_le_bytes());
            put(out, &mut o, &s.checkpoint_block.to_le_bytes());
        }
        debug_assert_eq!(o, HEADER_BYTES + self.slabs.len() * SLAB_DESC_BYTES);

        let crc = crc32c(&out[..CRC_OFFSET]);
        out[CRC_OFFSET..PAGE_SIZE].copy_from_slice(&crc.to_le_bytes());
        Ok(())
    }

    /// Decode a 4 KiB superblock slot, verifying magic, version, and CRC32C.
    pub fn decode(page: &[u8; PAGE_SIZE]) -> Result<Self> {
        if page[0..8] != DISK_SUPERBLOCK_MAGIC {
            return Err(Error::Corrupt("invalid evmdb.superblock magic"));
        }
        let expected_crc = crc32c(&page[..CRC_OFFSET]);
        let stored_crc = u32::from_le_bytes([
            page[CRC_OFFSET],
            page[CRC_OFFSET + 1],
            page[CRC_OFFSET + 2],
            page[CRC_OFFSET + 3],
        ]);
        if stored_crc != expected_crc {
            return Err(Error::ChecksumMismatch {
                expected: stored_crc,
                actual: expected_crc,
            });
        }

        let mut o = 8usize;
        let version = read_u32(page, &mut o);
        if version != DISK_SUPERBLOCK_VERSION {
            return Err(Error::Corrupt("unsupported evmdb.superblock version"));
        }
        let generation = read_u64(page, &mut o);
        let checkpoint_block = read_u64(page, &mut o);
        let checkpoint_hash = read_h256(page, &mut o);
        let state_root = read_h256(page, &mut o);
        let next_slab_id = read_u64(page, &mut o);
        let slab_count = read_u16(page, &mut o) as usize;
        o += 6;
        if slab_count > MAX_SUPERBLOCK_SLABS {
            return Err(Error::Corrupt("superblock slab_count exceeds maximum"));
        }

        let mut slabs = Vec::with_capacity(slab_count);
        for _ in 0..slab_count {
            let slab_id = read_u64(page, &mut o);
            let level = page[o];
            let flags = page[o + 1];
            o += 4;
            let entry_count = read_u64(page, &mut o);
            let file_size = read_u64(page, &mut o);
            let data_sectors = read_u32(page, &mut o);
            let sb_cp_block = read_u64(page, &mut o);
            slabs.push(SlabDescriptor {
                slab_id,
                level,
                flags,
                entry_count,
                file_size,
                data_sectors,
                checkpoint_block: sb_cp_block,
            });
        }

        Ok(Self {
            version,
            generation,
            checkpoint_block,
            checkpoint_hash,
            state_root,
            next_slab_id,
            slabs,
        })
    }

    /// Select the valid slot with the highest monotonic generation.
    pub fn pick_latest(sb0: Result<Self>, sb1: Result<Self>) -> Result<Self> {
        match (sb0, sb1) {
            (Ok(a), Ok(b)) => Ok(if b.generation >= a.generation { b } else { a }),
            (Ok(a), Err(_)) => Ok(a),
            (Err(_), Ok(b)) => Ok(b),
            (Err(e), Err(_)) => Err(e),
        }
    }

    /// Load or initialize `<dir>/evmdb.superblock`.
    pub fn load_or_create(dir: &Path) -> Result<(Self, File)> {
        let path = dir.join(SUPERBLOCK_FILENAME);
        let existed = path.exists();
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(&path)
            .map_err(|e| Error::Io {
                errno: e.raw_os_error().unwrap_or(5),
                context: "open evmdb.superblock",
            })?;

        let len = file
            .metadata()
            .map_err(|e| Error::Io {
                errno: e.raw_os_error().unwrap_or(5),
                context: "metadata evmdb.superblock",
            })?
            .len();

        if !existed || len == 0 {
            file.set_len(SUPERBLOCK_FILE_BYTES).map_err(|e| Error::Io {
                errno: e.raw_os_error().unwrap_or(5),
                context: "set_len evmdb.superblock",
            })?;
            let sb = Self::new_empty();
            sb.write_slot_and_sync(&file)?;
            sync_dir(dir)?;
            return Ok((sb, file));
        }

        if len < SUPERBLOCK_FILE_BYTES {
            return Err(Error::Corrupt("evmdb.superblock truncated below 8 KiB"));
        }

        let mut p0 = [0u8; PAGE_SIZE];
        let mut p1 = [0u8; PAGE_SIZE];
        file.read_exact_at(&mut p0, 0).map_err(|e| Error::Io {
            errno: e.raw_os_error().unwrap_or(5),
            context: "read superblock slot 0",
        })?;
        file.read_exact_at(&mut p1, PAGE_SIZE as u64)
            .map_err(|e| Error::Io {
                errno: e.raw_os_error().unwrap_or(5),
                context: "read superblock slot 1",
            })?;

        let sb = Self::pick_latest(Self::decode(&p0), Self::decode(&p1))?;
        Ok((sb, file))
    }

    /// Persist this superblock to its alternating 4 KiB slot and `fsync`.
    pub fn write_slot_and_sync(&self, file: &File) -> Result<()> {
        let mut page = [0u8; PAGE_SIZE];
        self.encode(&mut page)?;
        let offset = Self::slot_offset(self.generation);
        file.write_all_at(&page, offset).map_err(|e| Error::Io {
            errno: e.raw_os_error().unwrap_or(5),
            context: "write superblock slot",
        })?;
        file.sync_all().map_err(|e| Error::Io {
            errno: e.raw_os_error().unwrap_or(5),
            context: "fsync evmdb.superblock",
        })?;
        Ok(())
    }
}

/// Durably `fsync` a directory so atomic file renames and unlinks survive power loss.
pub fn sync_dir(dir: &Path) -> Result<()> {
    let f = File::open(dir).map_err(|e| Error::Io {
        errno: e.raw_os_error().unwrap_or(5),
        context: "open directory for fsync",
    })?;
    f.sync_all().map_err(|e| Error::Io {
        errno: e.raw_os_error().unwrap_or(5),
        context: "fsync directory",
    })
}

#[inline]
fn read_u16(b: &[u8], o: &mut usize) -> u16 {
    let v = u16::from_le_bytes([b[*o], b[*o + 1]]);
    *o += 2;
    v
}

#[inline]
fn read_u32(b: &[u8], o: &mut usize) -> u32 {
    let v = u32::from_le_bytes([b[*o], b[*o + 1], b[*o + 2], b[*o + 3]]);
    *o += 4;
    v
}

#[inline]
fn read_u64(b: &[u8], o: &mut usize) -> u64 {
    let v = u64::from_le_bytes([
        b[*o],
        b[*o + 1],
        b[*o + 2],
        b[*o + 3],
        b[*o + 4],
        b[*o + 5],
        b[*o + 6],
        b[*o + 7],
    ]);
    *o += 8;
    v
}

#[inline]
fn read_h256(b: &[u8], o: &mut usize) -> H256 {
    let mut out = [0u8; 32];
    out.copy_from_slice(&b[*o..*o + 32]);
    *o += 32;
    H256::new(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn superblock_dual_slot_torn_recovery() {
        let dir = std::env::temp_dir().join(format!(
            "evmdb_disk_sb_test_{}_{}",
            std::process::id(),
            tempodb_primitives::fast_hash64(1, b"sb")
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let (mut sb, file) = DiskSuperblock::load_or_create(&dir).unwrap();
        assert_eq!(sb.generation, 0);

        // Generation 1 -> slot 1
        sb.generation = 1;
        sb.checkpoint_block = 100;
        sb.checkpoint_hash = H256([0xAA; 32]);
        sb.state_root = H256([0xBB; 32]);
        sb.slabs.push(SlabDescriptor {
            slab_id: 1,
            level: 1,
            flags: 0,
            entry_count: 42,
            file_size: 16384,
            data_sectors: 8,
            checkpoint_block: 100,
        });
        sb.write_slot_and_sync(&file).unwrap();

        // Generation 2 -> slot 0, then simulate a torn write corrupting slot 0.
        sb.generation = 2;
        sb.checkpoint_block = 200;
        sb.write_slot_and_sync(&file).unwrap();
        file.write_all_at(&[0xFF; 64], 512).unwrap();
        file.sync_all().unwrap();
        drop(file);

        // Reopen must recover generation 1 cleanly from intact slot 1.
        let (recovered, file2) = DiskSuperblock::load_or_create(&dir).unwrap();
        assert_eq!(recovered.generation, 1);
        assert_eq!(recovered.checkpoint_block, 100);
        assert_eq!(recovered.checkpoint_hash, H256([0xAA; 32]));
        assert_eq!(recovered.slabs.len(), 1);
        assert_eq!(recovered.slabs[0].slab_id, 1);

        // Corrupt slot 1 as well -> both slots corrupt -> must return error.
        file2
            .write_all_at(&[0x00; 32], PAGE_SIZE as u64 + 128)
            .unwrap();
        drop(file2);
        assert!(DiskSuperblock::load_or_create(&dir).is_err());

        let _ = std::fs::remove_dir_all(&dir);
    }
}
