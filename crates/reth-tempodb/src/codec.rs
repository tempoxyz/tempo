//! Table ID mapping and order-preserving key/value encoding for `evmdb-disk`.
//!
//! Fixed-schema `DUPSORT` tables (`PlainStorageState`, `HashedStorages`, `StorageChangeSets`,
//! `AccountChangeSets`) pack `[key || subkey]` into the `evmdb-disk` key and store only the
//! remaining value tail in the `evmdb-disk` value. This preserves exact MDBX `DUPSORT`
//! lexicographical ordering while enabling 1.00x 512 B `O_DIRECT` point lookups and batched
//! `io_uring` prewarm via `EvmdbDiskStore::get` / `get_batch`.

use reth_db_api::{Tables, table::Table};

/// Reserved `evmdb-disk` `table_id` for custom tables outside `reth_db_api::Tables`.
pub(crate) const CUSTOM_TABLE_DISK_ID: u8 = 255;

/// Logical table identifier matching `reth_db_api::table::Table`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) enum TableId {
    Standard(usize),
    Custom(String),
}

impl TableId {
    #[inline]
    pub(crate) fn for_table<T: Table>() -> Self {
        match T::TABLE {
            Some(t) => Self::Standard(t as usize),
            None => Self::Custom(T::NAME.to_owned()),
        }
    }

    #[inline]
    pub(crate) fn disk_table_id(&self) -> u8 {
        match self {
            Self::Standard(idx) => {
                debug_assert!(*idx < usize::from(CUSTOM_TABLE_DISK_ID));
                *idx as u8
            }
            Self::Custom(_) => CUSTOM_TABLE_DISK_ID,
        }
    }

    /// Prefix prepended to keys inside `evmdb-disk` (empty for standard tables;
    /// zero-escaped table name + `0x00 0x00` for custom tables).
    pub(crate) fn custom_prefix(&self) -> Vec<u8> {
        match self {
            Self::Standard(_) => Vec::new(),
            Self::Custom(name) => {
                let mut out = Vec::with_capacity(name.len() + 2);
                escape_zeros(name.as_bytes(), &mut out);
                out.push(0);
                out.push(0);
                out
            }
        }
    }

}

/// Returns `true` if `T` is `AccountsTrie` or `StoragesTrie` (including packed views).
#[inline]
pub(crate) fn is_trie_table_type<T: Table>() -> bool {
    matches!(
        T::TABLE,
        Some(Tables::AccountsTrie | Tables::StoragesTrie)
    )
}

/// Encoding schema for a reth table inside `evmdb-disk`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum TableSchema {
    /// Normal single-value table: `evmdb_key = [custom_prefix || key]`, `evmdb_val = val`.
    Normal,
    /// Fixed-key, fixed-subkey `DUPSORT` table where `val[..subkey_len]` is the subkey:
    /// `evmdb_key = [custom_prefix || key || val[..subkey_len]]`,
    /// `evmdb_val = val[subkey_len..]`.
    FixedDup { key_len: usize, subkey_len: usize },
    /// Generic `DUPSORT` table (e.g. `StoragesTrie` or custom `DUPSORT`):
    /// `evmdb_key = [custom_prefix || esc(key) || 0x00 0x00 || val]`, `evmdb_val = []`.
    GenericDup,
}

impl TableSchema {
    #[inline]
    pub(crate) fn for_table<T: Table>() -> Self {
        if !T::DUPSORT {
            return Self::Normal;
        }
        match T::TABLE {
            Some(Tables::PlainStorageState) => Self::FixedDup {
                key_len: 20,
                subkey_len: 32,
            },
            Some(Tables::HashedStorages) => Self::FixedDup {
                key_len: 32,
                subkey_len: 32,
            },
            Some(Tables::StorageChangeSets) => Self::FixedDup {
                key_len: 28,
                subkey_len: 32,
            },
            Some(Tables::AccountChangeSets) => Self::FixedDup {
                key_len: 8,
                subkey_len: 20,
            },
            _ => Self::GenericDup,
        }
    }

    /// Encodes a table `(key, val)` into `(evmdb_key, evmdb_val)`.
    pub(crate) fn encode_entry(
        self,
        custom_prefix: &[u8],
        key: &[u8],
        val: &[u8],
    ) -> (Vec<u8>, Vec<u8>) {
        match self {
            Self::Normal => {
                let mut dk = Vec::with_capacity(custom_prefix.len() + key.len());
                dk.extend_from_slice(custom_prefix);
                dk.extend_from_slice(key);
                (dk, val.to_vec())
            }
            Self::FixedDup {
                key_len,
                subkey_len,
            } => {
                debug_assert_eq!(key.len(), key_len);
                debug_assert!(val.len() >= subkey_len);
                let mut dk = Vec::with_capacity(custom_prefix.len() + key_len + subkey_len);
                dk.extend_from_slice(custom_prefix);
                dk.extend_from_slice(key);
                dk.extend_from_slice(&val[..subkey_len]);
                (dk, val[subkey_len..].to_vec())
            }
            Self::GenericDup => {
                let mut dk = Vec::with_capacity(custom_prefix.len() + key.len() + 2 + val.len());
                dk.extend_from_slice(custom_prefix);
                escape_zeros(key, &mut dk);
                dk.push(0);
                dk.push(0);
                dk.extend_from_slice(val);
                (dk, Vec::new())
            }
        }
    }

    /// Decodes an `(evmdb_key, evmdb_val)` pair back into `(key, val)`.
    pub(crate) fn decode_entry(
        self,
        custom_prefix_len: usize,
        dk: &[u8],
        dv: &[u8],
    ) -> Option<(Vec<u8>, Vec<u8>)> {
        if dk.len() < custom_prefix_len {
            return None;
        }
        let body = &dk[custom_prefix_len..];
        match self {
            Self::Normal => Some((body.to_vec(), dv.to_vec())),
            Self::FixedDup {
                key_len,
                subkey_len,
            } => {
                if body.len() != key_len + subkey_len {
                    return None;
                }
                let key = body[..key_len].to_vec();
                let mut val = Vec::with_capacity(subkey_len + dv.len());
                val.extend_from_slice(&body[key_len..]);
                val.extend_from_slice(dv);
                Some((key, val))
            }
            Self::GenericDup => {
                let (key, rest) = unescape_zeros(body)?;
                Some((key, rest.to_vec()))
            }
        }
    }

    /// Encodes a normal table key (or `DUPSORT` key prefix for seeking the first duplicate).
    pub(crate) fn encode_key_prefix(self, custom_prefix: &[u8], key: &[u8]) -> Vec<u8> {
        match self {
            Self::Normal | Self::FixedDup { .. } => {
                let mut dk = Vec::with_capacity(custom_prefix.len() + key.len());
                dk.extend_from_slice(custom_prefix);
                dk.extend_from_slice(key);
                dk
            }
            Self::GenericDup => {
                let mut dk = Vec::with_capacity(custom_prefix.len() + key.len() + 2);
                dk.extend_from_slice(custom_prefix);
                escape_zeros(key, &mut dk);
                dk.push(0);
                dk.push(0);
                dk
            }
        }
    }

    /// Encodes `(key, subkey)` for `DUPSORT` `seek_by_key_subkey`.
    pub(crate) fn encode_key_subkey(
        self,
        custom_prefix: &[u8],
        key: &[u8],
        subkey: &[u8],
    ) -> Vec<u8> {
        match self {
            Self::Normal | Self::FixedDup { .. } => {
                let mut dk = Vec::with_capacity(custom_prefix.len() + key.len() + subkey.len());
                dk.extend_from_slice(custom_prefix);
                dk.extend_from_slice(key);
                dk.extend_from_slice(subkey);
                dk
            }
            Self::GenericDup => {
                let mut dk =
                    Vec::with_capacity(custom_prefix.len() + key.len() + 2 + subkey.len());
                dk.extend_from_slice(custom_prefix);
                escape_zeros(key, &mut dk);
                dk.push(0);
                dk.push(0);
                dk.extend_from_slice(subkey);
                dk
            }
        }
    }

    /// Returns the exact `evmdb_key` for an exact `O_DIRECT` point lookup on `FixedDup`.
    #[inline]
    pub(crate) fn fixed_dup_point_key(
        self,
        custom_prefix: &[u8],
        key: &[u8],
        subkey: &[u8],
    ) -> Option<Vec<u8>> {
        match self {
            Self::FixedDup {
                key_len,
                subkey_len,
            } if key.len() == key_len && subkey.len() == subkey_len => {
                let mut dk = Vec::with_capacity(custom_prefix.len() + key_len + subkey_len);
                dk.extend_from_slice(custom_prefix);
                dk.extend_from_slice(key);
                dk.extend_from_slice(subkey);
                Some(dk)
            }
            _ => None,
        }
    }

    /// Returns the encoded `evmdb_key` prefix matching all duplicates of `key` extracted from an
    /// existing encoded `evmdb_key`.
    pub(crate) fn dup_prefix_of_disk_key(
        self,
        custom_prefix_len: usize,
        dk: &[u8],
    ) -> Option<Vec<u8>> {
        if dk.len() < custom_prefix_len {
            return None;
        }
        match self {
            Self::Normal => Some(dk.to_vec()),
            Self::FixedDup { key_len, .. } => {
                if dk.len() < custom_prefix_len + key_len {
                    return None;
                }
                Some(dk[..custom_prefix_len + key_len].to_vec())
            }
            Self::GenericDup => {
                let body = &dk[custom_prefix_len..];
                let mut i = 0;
                while i + 1 < body.len() {
                    if body[i] == 0 {
                        if body[i + 1] == 0 {
                            return Some(dk[..custom_prefix_len + i + 2].to_vec());
                        }
                        i += 2;
                    } else {
                        i += 1;
                    }
                }
                None
            }
        }
    }
}

/// Order-preserving zero-byte escape: `0x00` -> `0x00 0x01`.
pub(crate) fn escape_zeros(src: &[u8], out: &mut Vec<u8>) {
    for &b in src {
        if b == 0 {
            out.push(0);
            out.push(1);
        } else {
            out.push(b);
        }
    }
}

/// Reverses `escape_zeros` up to the `0x00 0x00` terminator, returning `(unescaped, tail)`.
pub(crate) fn unescape_zeros(src: &[u8]) -> Option<(Vec<u8>, &[u8])> {
    let mut out = Vec::with_capacity(src.len());
    let mut i = 0;
    while i < src.len() {
        if src[i] == 0 {
            if i + 1 >= src.len() {
                return None;
            }
            match src[i + 1] {
                0 => return Some((out, &src[i + 2..])),
                1 => {
                    out.push(0);
                    i += 2;
                }
                _ => return None,
            }
        } else {
            out.push(src[i]);
            i += 1;
        }
    }
    None
}

/// Smallest lexicographical key strictly greater than `key`.
#[inline]
pub(crate) fn next_lex_key(key: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(key.len() + 1);
    out.extend_from_slice(key);
    out.push(0);
    out
}

/// Exclusive upper bound for all keys starting with `prefix`, or `None` if all `0xFF`.
pub(crate) fn prefix_exclusive_end(prefix: &[u8]) -> Option<Vec<u8>> {
    for i in (0..prefix.len()).rev() {
        if prefix[i] < 0xFF {
            let mut end = prefix[..=i].to_vec();
            end[i] += 1;
            return Some(end);
        }
    }
    None
}

/// Exclusive upper bound for a table's full keyspace (bounded only for custom tables).
pub(crate) fn table_bounds(custom_prefix: &[u8]) -> (Vec<u8>, Option<Vec<u8>>) {
    if custom_prefix.is_empty() {
        (Vec::new(), None)
    } else {
        (custom_prefix.to_vec(), prefix_exclusive_end(custom_prefix))
    }
}

/// Computes the tighter upper bound of two optional exclusive end bounds.
pub(crate) fn min_end_bound(a: Option<Vec<u8>>, b: Option<Vec<u8>>) -> Option<Vec<u8>> {
    match (a, b) {
        (Some(x), Some(y)) => {
            if x <= y {
                Some(x)
            } else {
                Some(y)
            }
        }
        (Some(x), None) => Some(x),
        (None, Some(y)) => Some(y),
        (None, None) => None,
    }
}

/// Computes a narrowed exclusive upper bound bumping byte `idx` of `key` (for subkey bucket probes).
pub(crate) fn bump_byte_at(key: &[u8], idx: usize) -> Option<Vec<u8>> {
    if idx >= key.len() {
        return None;
    }
    for i in (0..=idx).rev() {
        if key[i] < 0xFF {
            let mut end = key[..=i].to_vec();
            end[i] += 1;
            return Some(end);
        }
    }
    None
}

/// Encodes a reth table entry into the `(disk table id, key, value)` triple stored in
/// `evmdb-disk`, for bulk loads that write slabs directly (see [`crate::BulkSlabWriter`]).
pub fn encode_table_entry<T: Table>(key: T::Key, value: T::Value) -> (u8, Vec<u8>, Vec<u8>) {
    use reth_db_api::table::{Compress, Encode, IntoVec};

    let k = key.encode().into_vec();
    let mut v = Vec::new();
    value.compress_to_buf(&mut v);
    let id = TableId::for_table::<T>();
    let (dk, dv) = TableSchema::for_table::<T>().encode_entry(&id.custom_prefix(), &k, &v);
    (id.disk_table_id(), dk, dv)
}
