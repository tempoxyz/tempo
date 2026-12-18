//! Compact 8 B/slot open-addressed DRAM fingerprint directory.
//!
//! Maps `(table_id, key)` via 64-bit `key_hash` to candidate `(slab_id, sector_idx)`
//! locations with zero disk index reads and 1.00x 512 B `O_DIRECT` NVMe read on cold
//! point lookups.

use tempodb_primitives::{Error, Refusal, Result, fast_hash64};

/// Maximum number of simultaneously active slabs addressable per index segment.
pub const MAX_SEGMENT_SLABS: usize = 1023;

const SLAB_SLOT_SHIFT: u32 = 54;
const FP_SHIFT: u32 = 32;
const FP_MASK: u64 = 0x003F_FFFF; // 22 bits
const SECTOR_MASK: u64 = 0xFFFF_FFFF; // 32 bits (up to 2 TiB per slab at 512 B/sector)
const EMPTY_SLOT: u64 = 0;

/// Compute the canonical 64-bit hash for `(table_id, key)`.
#[inline]
pub fn key_hash(table_id: u8, key: &[u8]) -> u64 {
    let seed = 0x517c_c1b7_2722_0a95u64 ^ u64::from(table_id).wrapping_mul(0x9e37_79b9_7f4a_7c15);
    fast_hash64(seed, key)
}

/// Daniel Lemire's `fastrange64`: maps a 64-bit hash uniformly into `0..cap` using
/// the high bits of `hash`, avoiding power-of-two capacity bloat.
#[inline]
const fn fastrange64(hash: u64, cap: usize) -> usize {
    (((hash as u128) * (cap as u128)) >> 64) as usize
}

/// Extract the 22-bit fingerprint from the low bits of `hash`, independent of the
/// high bits consumed by `fastrange64` for all tables with `cap < 2^42`.
#[inline]
const fn fingerprint22(hash: u64) -> u64 {
    hash & FP_MASK
}

#[inline]
const fn pack_slot(slab_slot: u16, fp: u64, sector_idx: u32) -> u64 {
    ((slab_slot as u64) << SLAB_SLOT_SHIFT) | ((fp & FP_MASK) << FP_SHIFT) | (sector_idx as u64)
}

#[inline]
const fn unpack_slab_slot(raw: u64) -> u16 {
    (raw >> SLAB_SLOT_SHIFT) as u16
}

#[inline]
const fn unpack_fp(raw: u64) -> u64 {
    (raw >> FP_SHIFT) & FP_MASK
}

#[inline]
const fn unpack_sector(raw: u64) -> u32 {
    (raw & SECTOR_MASK) as u32
}

/// Metadata stored per active slab slot inside a fingerprint segment.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IndexSlabMeta {
    pub slab_id: u64,
    pub level: u8,
}

/// Candidate on-disk location returned by the fingerprint directory.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SlabLocation {
    pub slab_id: u64,
    pub level: u8,
    pub sector_idx: u32,
}

/// Index segment built outside the index lock by [`FingerprintIndex::build_slab_segment`].
#[derive(Debug)]
pub struct PrebuiltSegment(IndexSegment);

/// Single open-addressed 8 B/slot segment sized tightly to ~80% load factor.
#[derive(Debug, Clone)]
struct IndexSegment {
    slots: Vec<u64>,
    len: usize,
    max_len: usize,
    slabs: Vec<IndexSlabMeta>,
}

impl IndexSegment {
    fn with_expected_entries(expected_entries: usize) -> Self {
        // 80% target load factor -> 1.25 * 8 B = 10 B/live entry, 8 B/slot.
        let cap = expected_entries.saturating_mul(5).div_ceil(4).max(16);
        let max_len = (cap.saturating_mul(4) / 5).max(1);
        Self {
            slots: vec![EMPTY_SLOT; cap],
            len: 0,
            max_len,
            slabs: Vec::new(),
        }
    }

    #[inline]
    fn can_fit(&self, additional: usize, new_slab: bool) -> bool {
        let slab_ok = !new_slab || self.slabs.len() < MAX_SEGMENT_SLABS;
        slab_ok && self.len.saturating_add(additional) <= self.max_len
    }

    fn register_slab(&mut self, slab_id: u64, level: u8) -> Result<u16> {
        for (i, meta) in self.slabs.iter().enumerate() {
            if meta.slab_id == slab_id {
                return Ok((i + 1) as u16);
            }
        }
        if self.slabs.len() >= MAX_SEGMENT_SLABS {
            return Err(Error::Refusal(Refusal::Full {
                resource: "fingerprint_segment_slabs",
                capacity: MAX_SEGMENT_SLABS,
            }));
        }
        self.slabs.push(IndexSlabMeta { slab_id, level });
        Ok(self.slabs.len() as u16)
    }

    #[inline]
    fn has_slab(&self, slab_id: u64) -> bool {
        self.slabs.iter().any(|m| m.slab_id == slab_id)
    }

    #[inline]
    fn insert_packed(&mut self, hash: u64, slab_slot: u16, sector_idx: u32) {
        let cap = self.slots.len();
        let fp = fingerprint22(hash);
        let packed = pack_slot(slab_slot, fp, sector_idx);
        let mut idx = fastrange64(hash, cap);
        loop {
            let cur = self.slots[idx];
            if cur == EMPTY_SLOT {
                self.slots[idx] = packed;
                self.len += 1;
                return;
            }
            if cur == packed {
                return;
            }
            idx += 1;
            if idx == cap {
                idx = 0;
            }
        }
    }

    #[inline]
    fn probe_into(&self, hash: u64, out: &mut Vec<SlabLocation>) {
        if self.len == 0 {
            return;
        }
        let cap = self.slots.len();
        let fp = fingerprint22(hash);
        let mut idx = fastrange64(hash, cap);
        loop {
            let raw = self.slots[idx];
            if raw == EMPTY_SLOT {
                break;
            }
            if unpack_fp(raw) == fp {
                let s_idx = (unpack_slab_slot(raw) as usize).wrapping_sub(1);
                if let Some(meta) = self.slabs.get(s_idx) {
                    out.push(SlabLocation {
                        slab_id: meta.slab_id,
                        level: meta.level,
                        sector_idx: unpack_sector(raw),
                    });
                }
            }
            idx += 1;
            if idx == cap {
                idx = 0;
            }
        }
    }

    #[inline]
    fn ram_bytes(&self) -> usize {
        self.slots.len() * core::mem::size_of::<u64>()
            + self.slabs.len() * core::mem::size_of::<IndexSlabMeta>()
    }
}

/// Compact open-addressed DRAM fingerprint directory (8 bytes per table slot).
///
/// Each 64-bit slot packs:
/// - bits `[63..54]` (10 bits): 1-based active `slab_slot` (`0` = empty)
/// - bits `[53..32]` (22 bits): low 22-bit hash fingerprint
/// - bits `[31..0]`  (32 bits): 512-byte data sector index within the slab
///
/// On `open()` and after L1->L2 compaction, all active slabs are consolidated into a
/// single tightly-sized segment (~8-10 B/live entry). Incremental L1 flushes either fill
/// spare headroom or append a small segment until the next compaction consolidates them.
///
/// Lookup preserves all matching `(bucket, fp22)` candidates ordered by recency
/// (`level ASC`, `slab_id DESC`), so fingerprint collisions never lose keys while cold
/// lookups still execute in 1.00x 512 B `O_DIRECT` NVMe read.
#[derive(Debug, Clone)]
pub struct FingerprintIndex {
    segments: Vec<IndexSegment>,
    total_len: usize,
}

impl Default for FingerprintIndex {
    fn default() -> Self {
        Self::with_capacity(64)
    }
}

impl FingerprintIndex {
    /// Create an empty fingerprint index pre-sized for `expected_entries`.
    pub fn with_capacity(expected_entries: usize) -> Self {
        Self {
            segments: vec![IndexSegment::with_expected_entries(expected_entries)],
            total_len: 0,
        }
    }

    #[inline]
    pub fn len(&self) -> usize {
        self.total_len
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.total_len == 0
    }

    #[inline]
    pub fn segment_count(&self) -> usize {
        self.segments.len()
    }

    /// Total resident heap bytes used by the fingerprint directory.
    #[inline]
    pub fn ram_bytes(&self) -> usize {
        self.segments.iter().map(IndexSegment::ram_bytes).sum()
    }

    /// Insert a single `(key_hash, slab_id, level, sector_idx)` entry.
    pub fn insert(&mut self, hash: u64, slab_id: u64, level: u8, sector_idx: u32) -> Result<()> {
        let need_new_seg = match self.segments.last() {
            Some(seg) => !seg.can_fit(1, !seg.has_slab(slab_id)),
            None => true,
        };
        if need_new_seg {
            let next_cap = self
                .segments
                .last()
                .map_or(64, |s| s.max_len.saturating_mul(2).max(64));
            self.segments
                .push(IndexSegment::with_expected_entries(next_cap));
        }
        let seg = self
            .segments
            .last_mut()
            .ok_or(Error::Corrupt("fingerprint index has no segments"))?;
        let before = seg.len;
        let slab_slot = seg.register_slab(slab_id, level)?;
        seg.insert_packed(hash, slab_slot, sector_idx);
        self.total_len += seg.len - before;
        Ok(())
    }

    /// Bulk-insert all `(key_hash, sector_idx)` entries belonging to an immutable slab.
    pub fn insert_slab_entries(
        &mut self,
        slab_id: u64,
        level: u8,
        entries: &[(u64, u32)],
    ) -> Result<()> {
        if entries.is_empty() {
            return Ok(());
        }
        let fits_last = match self.segments.last() {
            Some(seg) => seg.can_fit(entries.len(), !seg.has_slab(slab_id)),
            None => false,
        };
        if !fits_last {
            self.segments
                .push(IndexSegment::with_expected_entries(entries.len()));
        }
        let seg = self
            .segments
            .last_mut()
            .ok_or(Error::Corrupt("fingerprint index has no segments"))?;
        let before = seg.len;
        let slab_slot = seg.register_slab(slab_id, level)?;
        for &(hash, sector_idx) in entries {
            seg.insert_packed(hash, slab_slot, sector_idx);
        }
        self.total_len += seg.len - before;
        Ok(())
    }

    /// Build the index segment for an immutable slab without touching `self`, so callers can
    /// do the hashing work outside the index write lock and publish it with
    /// [`Self::push_prebuilt`].
    pub fn build_slab_segment(
        slab_id: u64,
        level: u8,
        entries: &[(u64, u32)],
    ) -> Result<PrebuiltSegment> {
        let mut seg = IndexSegment::with_expected_entries(entries.len().max(1));
        let slab_slot = seg.register_slab(slab_id, level)?;
        for &(hash, sector_idx) in entries {
            seg.insert_packed(hash, slab_slot, sector_idx);
        }
        Ok(PrebuiltSegment(seg))
    }

    /// Publish a segment built by [`Self::build_slab_segment`].
    pub fn push_prebuilt(&mut self, seg: PrebuiltSegment) {
        let seg = seg.0;
        if seg.len == 0 {
            return;
        }
        self.total_len += seg.len;
        self.segments.push(seg);
    }

    /// Probe all candidate locations for `hash` into `out`, sorted newest-first
    /// (`level ASC`, `slab_id DESC`).
    #[inline]
    pub fn lookup_into(&self, hash: u64, out: &mut Vec<SlabLocation>) {
        out.clear();
        if self.total_len == 0 {
            return;
        }
        for seg in &self.segments {
            seg.probe_into(hash, out);
        }
        if out.len() > 1 {
            out.sort_unstable_by(|a, b| {
                a.level
                    .cmp(&b.level)
                    .then_with(|| b.slab_id.cmp(&a.slab_id))
            });
        }
    }

    /// Convenience lookup returning the single newest candidate location (if any).
    #[inline]
    pub fn lookup_newest(&self, hash: u64) -> Option<SlabLocation> {
        let mut scratch = Vec::with_capacity(4);
        self.lookup_into(hash, &mut scratch);
        scratch.first().copied()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fingerprint_index_insert_lookup_and_recency() {
        let mut idx = FingerprintIndex::with_capacity(1024);
        let h1 = key_hash(1, b"account_alice");
        let h2 = key_hash(2, b"slot_0");

        idx.insert_slab_entries(1, 2, &[(h1, 10), (h2, 20)])
            .unwrap();
        idx.insert_slab_entries(2, 1, &[(h1, 3)]).unwrap();
        // Even if L2 has a higher slab_id from concurrent compaction, L1 must shadow L2.
        idx.insert_slab_entries(99, 2, &[(h1, 55)]).unwrap();

        let mut cands = Vec::new();
        idx.lookup_into(h1, &mut cands);
        assert_eq!(cands.len(), 3);
        assert_eq!(
            cands[0],
            SlabLocation {
                slab_id: 2,
                level: 1,
                sector_idx: 3
            }
        );
        assert_eq!(
            cands[1],
            SlabLocation {
                slab_id: 99,
                level: 2,
                sector_idx: 55
            }
        );
        assert_eq!(
            cands[2],
            SlabLocation {
                slab_id: 1,
                level: 2,
                sector_idx: 10
            }
        );

        let newest_h2 = idx.lookup_newest(h2).unwrap();
        assert_eq!(newest_h2.slab_id, 1);
        assert_eq!(newest_h2.sector_idx, 20);
        assert!(idx.lookup_newest(key_hash(3, b"missing")).is_none());
    }

    #[test]
    fn fingerprint_index_compact_ram_budget_and_growth() {
        let n = 100_000usize;
        let mut entries = Vec::with_capacity(n);
        for i in 0..n {
            let k = (i as u64).to_be_bytes();
            entries.push((key_hash(0, &k), i as u32));
        }
        let mut idx = FingerprintIndex::with_capacity(n);
        idx.insert_slab_entries(1, 2, &entries).unwrap();
        assert_eq!(idx.len(), n);
        assert_eq!(idx.segment_count(), 1);
        // <= 10.5 B per live entry (8 B/slot at 80% load factor).
        let bytes_per_entry = idx.ram_bytes() as f64 / n as f64;
        assert!(
            bytes_per_entry <= 10.5,
            "expected compact <= 10.5 B/entry, got {bytes_per_entry:.2}"
        );

        for i in (0..n).step_by(97) {
            let k = (i as u64).to_be_bytes();
            let loc = idx.lookup_newest(key_hash(0, &k)).unwrap();
            assert_eq!(loc.sector_idx, i as u32);
        }
    }
}
