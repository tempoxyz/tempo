//! Searchable 4 KiB EVMDB pages. A row's offset is stored at the end of the page,
//! so a seek doesn't have to decode the rows it skips. Adjacent storage keys
//! usually start with the same 32-byte account hash. Store that hash once.

use crate::slab::{
    ENTRY_FLAG_TOMBSTONE, ENTRY_HEADER_BYTES, SECTOR_HEADER_BYTES, SECTOR_MAGIC_PACKED, SlabEntry,
    encode_entry_into,
};
use std::cmp::Ordering;
use tempodb_primitives::{Error, PAGE_SIZE, Result};

const PREFIX_BYTES: usize = 32;
const SHARED_PREFIX: u8 = 2;
const OFFSET_BYTES: usize = size_of::<u16>();
pub(super) const MAX_ENTRY: usize = PAGE_SIZE - SECTOR_HEADER_BYTES - OFFSET_BYTES;

pub(super) struct Builder {
    data: [u8; PAGE_SIZE],
    count: usize,
    used: usize,
}

impl Builder {
    pub(super) fn new() -> Self {
        Self {
            data: [0; PAGE_SIZE],
            count: 0,
            used: SECTOR_HEADER_BYTES,
        }
    }

    pub(super) fn is_empty(&self) -> bool {
        self.count == 0
    }

    /// Returns false without changing the page if the entry won't fit.
    pub(super) fn push(&mut self, table: u8, mut flags: u8, key: &[u8], val: &[u8]) -> bool {
        let suffix = if self.count != 0
            && let Some(prefix) = first_prefix(&self.data)
            && let Some(rest) = key.strip_prefix(prefix)
        {
            flags |= SHARED_PREFIX;
            rest
        } else {
            key
        };
        let next = self.used + ENTRY_HEADER_BYTES + suffix.len() + val.len();
        let offset = PAGE_SIZE - (self.count + 1) * OFFSET_BYTES;
        if next > offset {
            return false;
        }
        encode_entry_into(&mut self.data[self.used..next], table, flags, suffix, val);
        self.data[offset..offset + OFFSET_BYTES].copy_from_slice(&(self.used as u16).to_le_bytes());
        self.count += 1;
        self.used = next;
        true
    }

    pub(super) fn finish(&mut self) -> &[u8; PAGE_SIZE] {
        self.data[self.used..PAGE_SIZE - self.count * OFFSET_BYTES].fill(0);
        self.data[4..6].copy_from_slice(&SECTOR_MAGIC_PACKED.to_le_bytes());
        self.data[6..8].copy_from_slice(&(self.count as u16).to_le_bytes());
        self.data[8..12].copy_from_slice(&(self.used as u32).to_le_bytes());
        let crc = crc_fast::crc32_iscsi(&self.data[4..]);
        self.data[..4].copy_from_slice(&crc.to_le_bytes());
        self.count = 0;
        self.used = SECTOR_HEADER_BYTES;
        &self.data
    }
}

fn first_prefix(page: &[u8; PAGE_SIZE]) -> Option<&[u8]> {
    let first = &page[SECTOR_HEADER_BYTES..];
    let len = u16::from_le_bytes([first[2], first[3]]);
    (usize::from(len) >= PREFIX_BYTES)
        .then_some(&first[ENTRY_HEADER_BYTES..ENTRY_HEADER_BYTES + PREFIX_BYTES])
}

pub(super) struct Row<'a> {
    pub(super) table: u8,
    prefix: &'a [u8],
    suffix: &'a [u8],
    value: Option<&'a [u8]>,
}

impl Row<'_> {
    pub(super) fn compare(&self, table: u8, key: &[u8]) -> Ordering {
        self.table.cmp(&table).then_with(|| {
            if let Some(tail) = key.strip_prefix(self.prefix) {
                self.suffix.cmp(tail)
            } else {
                self.prefix.cmp(key)
            }
        })
    }

    pub(super) fn value(&self) -> Option<Vec<u8>> {
        self.value.map(<[u8]>::to_vec)
    }

    pub(super) fn to_entry(&self) -> SlabEntry {
        let mut key = Vec::with_capacity(self.prefix.len() + self.suffix.len());
        key.extend_from_slice(self.prefix);
        key.extend_from_slice(self.suffix);
        (self.table, key, self.value())
    }
}

/// Layout of a packed page whose checksum and magic the caller has already checked.
#[derive(Debug, Default)]
pub(super) struct Layout {
    pub(super) count: usize,
    used: usize,
}

impl Layout {
    pub(super) fn decode(count: u16, used: u32) -> Result<Self> {
        let count = usize::from(count);
        let used = used as usize;
        if count == 0
            || used < SECTOR_HEADER_BYTES + ENTRY_HEADER_BYTES * count
            || used > PAGE_SIZE
            || used + OFFSET_BYTES * count > PAGE_SIZE
        {
            return Err(Error::Corrupt("invalid packed page bounds"));
        }
        Ok(Self { count, used })
    }

    pub(super) fn row<'a>(&self, page: &'a [u8; PAGE_SIZE], index: usize) -> Result<Row<'a>> {
        let i = PAGE_SIZE - (index + 1) * OFFSET_BYTES;
        let start = usize::from(u16::from_le_bytes([page[i], page[i + 1]]));
        if start < SECTOR_HEADER_BYTES || start + ENTRY_HEADER_BYTES > self.used {
            return Err(Error::Corrupt("packed row offset out of bounds"));
        }
        let row = &page[start..self.used];
        let flags = row[1];
        let key_len = usize::from(u16::from_le_bytes([row[2], row[3]]));
        let val_len = u32::from_le_bytes([row[4], row[5], row[6], row[7]]) as usize;
        let body = &row[ENTRY_HEADER_BYTES..];
        if key_len > body.len() || val_len > body.len() - key_len {
            return Err(Error::Corrupt("packed row truncated"));
        }
        let prefix = if flags & SHARED_PREFIX == 0 {
            &[][..]
        } else {
            if index == 0 {
                return Err(Error::Corrupt("first packed row cannot share a prefix"));
            }
            first_prefix(page).ok_or(Error::Corrupt("missing packed key prefix"))?
        };
        let value =
            (flags & ENTRY_FLAG_TOMBSTONE == 0).then_some(&body[key_len..key_len + val_len]);
        Ok(Row {
            table: row[0],
            prefix,
            suffix: &body[..key_len],
            value,
        })
    }

    pub(super) fn lower_bound(
        &self,
        page: &[u8; PAGE_SIZE],
        table: u8,
        key: &[u8],
    ) -> Result<usize> {
        let (mut lo, mut hi) = (0, self.count);
        while lo < hi {
            let mid = lo + (hi - lo) / 2;
            if self.row(page, mid)?.compare(table, key).is_lt() {
                lo = mid + 1;
            } else {
                hi = mid;
            }
        }
        Ok(lo)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lower_bound_matches_sorted_rows_even_for_shorter_keys() {
        let mut page = Builder::new();
        let mut keys = Vec::new();
        let account = [0x55; PREFIX_BYTES];
        for i in 0..48u16 {
            let mut key = account.to_vec();
            key.extend_from_slice(&(2 * i).to_be_bytes());
            assert!(page.push(1, 0, &key, &i.to_be_bytes()));
            keys.push(key);
        }
        let other = vec![0xff; PREFIX_BYTES];
        assert!(page.push(1, ENTRY_FLAG_TOMBSTONE, &other, &[]));
        keys.push(other);
        let layout = Layout {
            count: page.count,
            used: page.used,
        };
        let data = page.finish();
        let expected_crc = tempodb_primitives::crc32c(&data[4..]);
        assert_eq!(&data[..4], &expected_crc.to_le_bytes());
        for (index, expected) in keys.iter().enumerate() {
            let (table, key, value) = layout.row(data, index).unwrap().to_entry();
            assert_eq!(table, 1);
            assert_eq!(key, *expected);
            assert_eq!(
                value,
                (index < 48).then(|| (index as u16).to_be_bytes().to_vec())
            );
            let mut after = key.clone();
            after.push(0);
            for needle in [&key[..], &after[..], &key[..1], &key[..PREFIX_BYTES]] {
                assert_eq!(
                    layout.lower_bound(data, 1, needle).unwrap(),
                    keys.partition_point(|k| k.as_slice() < needle),
                );
            }
        }
        assert_eq!(layout.lower_bound(data, 0, &[0xff]).unwrap(), 0);
        assert_eq!(layout.lower_bound(data, 2, &[]).unwrap(), keys.len());
    }

    #[test]
    fn packed_page_bounds_and_offsets_are_checked() {
        let mut page = Builder::new();
        assert!(page.push(0, 0, &[], &vec![0; MAX_ENTRY - ENTRY_HEADER_BYTES]));
        assert!(!page.push(0, 0, b"next", &[]));
        let layout = Layout::decode(1, page.used as u32).unwrap();
        let mut data = *page.finish();
        assert_eq!(
            layout.row(&data, 0).unwrap().value().unwrap().len(),
            MAX_ENTRY - ENTRY_HEADER_BYTES
        );
        data[PAGE_SIZE - 2..].fill(0xff);
        assert!(matches!(
            layout.row(&data, 0),
            Err(Error::Corrupt("packed row offset out of bounds"))
        ));
        assert!(matches!(
            Layout::decode(0, 0),
            Err(Error::Corrupt("invalid packed page bounds"))
        ));
        assert!(matches!(
            Layout::decode(1, PAGE_SIZE as u32),
            Err(Error::Corrupt("invalid packed page bounds"))
        ));
    }
}
