//! Insert-only, fully revealed persistent MPT for fixed-width keys.
use std::{borrow::Borrow, sync::Arc};

use alloy_primitives::{B256, keccak256};
use rayon::prelude::*;
use reth_trie_common::{EMPTY_ROOT_HASH, RlpNode};

#[derive(Debug, Clone)]
pub(super) struct ReplayTrie(Option<Arc<Node>>);

impl Default for ReplayTrie {
    fn default() -> Self {
        Self(None)
    }
}

impl ReplayTrie {
    pub(super) fn contains(&self, key: &B256) -> bool {
        let mut node = self.0.as_deref();
        while let Some(n) = node {
            match &n.kind {
                Kind::Leaf => return n.key == *key,
                Kind::Branch { mask, children, .. } => {
                    let slot = nibble(key, n.depth);
                    let bit = 1u16 << slot;
                    if mask & bit == 0 {
                        return false;
                    }
                    node = Some(&children[(mask & (bit - 1)).count_ones() as usize]);
                }
            }
        }
        false
    }

    pub(super) fn insert(&mut self, changes: &mut [B256], parallel: bool) {
        if changes.is_empty() {
            return;
        }
        changes.sort_unstable();
        self.0 = Some(if changes.len() == 1 {
            insert_one(self.0.as_ref(), 0, &changes[0])
        } else {
            extend(self.0.as_ref(), 0, changes, parallel && changes.len() >= 8)
        });
    }

    pub(super) fn root(&self) -> B256 {
        self.0.as_ref().map_or(EMPTY_ROOT_HASH, |n| {
            n.reference
                .as_hash()
                .unwrap_or_else(|| keccak256(&n.reference))
        })
    }
}

#[derive(Debug, Clone)]
struct Node {
    /// Any key with the node's compressed prefix.
    key: B256,
    /// Branch's next nibble, or 64 for a leaf.
    depth: u8,
    /// Encoded reference including the extension or leaf suffix from the parent.
    reference: RlpNode,
    kind: Kind,
}

#[derive(Debug, Clone)]
enum Kind {
    Leaf,
    Branch {
        /// Encoded reference to the bare branch (excluding any extension).
        bare: RlpNode,
        mask: u16,
        children: Box<[Arc<Node>]>,
    },
}

/// Single insertions do not need to build and partition a table of sixteen update slices.
fn insert_one(old: Option<&Arc<Node>>, start: u8, key: &B256) -> Arc<Node> {
    if let Some(node) = old
        && let Kind::Branch { mask, children, .. } = &node.kind
        && common(key, &node.key, start) >= node.depth
    {
        let bit = 1u16 << nibble(key, node.depth);
        let index = (mask & (bit - 1)).count_ones() as usize;
        let present = mask & bit != 0;
        let child = insert_one(present.then(|| &children[index]), node.depth + 1, key);
        let mut next = Vec::with_capacity(children.len() + usize::from(!present));
        next.extend_from_slice(&children[..index]);
        next.push(child);
        next.extend_from_slice(&children[index + usize::from(present)..]);
        let mask = mask | bit;
        let bare = branch(mask, &next);
        let reference = short_node(&node.key, start, node.depth, false, &bare);
        Arc::new(Node {
            key: node.key,
            depth: node.depth,
            reference,
            kind: Kind::Branch {
                bare,
                mask,
                children: next.into_boxed_slice(),
            },
        })
    } else {
        extend(old, start, std::slice::from_ref(key), false)
    }
}

#[inline]
fn node_ref(rlp: &[u8]) -> RlpNode {
    if rlp.len() < 32 {
        RlpNode::from_raw(rlp).expect("the encoded node is smaller than an inline reference")
    } else {
        RlpNode::word_rlp(&keccak256(rlp))
    }
}

fn extend(old: Option<&Arc<Node>>, start: u8, changes: &[B256], parallel: bool) -> Arc<Node> {
    debug_assert!(!changes.is_empty());
    let first = &changes[0];
    let last = &changes[changes.len() - 1];
    let depth = old.map_or_else(
        || common(first, last, start),
        |n| {
            n.depth
                .min(common(first, &n.key, start))
                .min(common(last, &n.key, start))
        },
    );
    if depth == 64 {
        if let Some(old) = old {
            return old.clone();
        }
        return Arc::new(Node {
            key: *first,
            depth,
            reference: short_node(first, start, depth, true, &[1]),
            kind: Kind::Leaf,
        });
    }

    let key = old.map_or(*first, |n| n.key);
    let old_children = old.and_then(|n| {
        if n.depth == depth
            && let Kind::Branch { mask, children, .. } = &n.kind
        {
            Some((*mask, children.as_ref()))
        } else {
            None
        }
    });
    let mut rows = [(None, &[][..]); 16];
    let mut mask = 0;
    if let Some((old_mask, children)) = old_children {
        mask = old_mask;
        let mut bits = old_mask;
        for child in children {
            let slot = bits.trailing_zeros() as usize;
            rows[slot].0 = Some(child);
            bits &= bits - 1;
        }
    }
    let displaced;
    if let Some(n) = old.filter(|_| old_children.is_none()) {
        let slot = nibble(&n.key, depth);
        let mut node = (**n).clone();
        node.reference = match &node.kind {
            Kind::Leaf => short_node(&node.key, depth + 1, 64, true, &[1]),
            Kind::Branch { bare, .. } => short_node(&node.key, depth + 1, node.depth, false, bare),
        };
        displaced = Arc::new(node);
        rows[slot].0 = Some(&displaced);
        mask |= 1 << slot;
    }

    let mut offset = 0;
    while offset < changes.len() {
        let slot = nibble(&changes[offset], depth);
        let count = changes[offset..].partition_point(|k| nibble(k, depth) == slot);
        rows[slot].1 = &changes[offset..offset + count];
        mask |= 1 << slot;
        offset += count;
    }

    let get = |(child, entries): (Option<&Arc<Node>>, &[B256])| {
        if entries.is_empty() {
            child.cloned()
        } else {
            Some(extend(child, depth + 1, entries, false))
        }
    };
    let children: Box<[_]> = if parallel && mask.count_ones() > 1 {
        rows.into_par_iter()
            .map(get)
            .collect::<Vec<_>>()
            .into_iter()
            .flatten()
            .collect()
    } else {
        rows.into_iter().filter_map(get).collect()
    };
    let bare = branch(mask, &children);
    let reference = short_node(&key, start, depth, false, &bare);
    Arc::new(Node {
        key,
        depth,
        reference,
        kind: Kind::Branch {
            bare,
            mask,
            children,
        },
    })
}

#[inline]
fn nibble(key: &B256, index: u8) -> usize {
    let byte = key[(index / 2) as usize];
    usize::from(if index & 1 == 0 { byte >> 4 } else { byte & 15 })
}

#[inline]
fn common(a: &B256, b: &B256, start: u8) -> u8 {
    for i in (start / 2) as usize..32 {
        let diff = a[i] ^ b[i];
        if diff != 0 {
            return ((2 * i) as u8 + (diff.leading_zeros() / 4) as u8).max(start);
        }
    }
    64
}

fn short_node(key: &B256, start: u8, end: u8, leaf: bool, tail: &[u8]) -> RlpNode {
    if !leaf && start == end {
        return RlpNode::from_raw(tail).unwrap();
    }

    let len = (end - start) as usize;
    let path_len = 1 + len / 2;
    let odd = len % 2 != 0;
    let flag = if leaf { 0x20 } else { 0 } | if odd { 0x10 } else { 0 };
    let prefixed = usize::from(path_len > 1);
    let payload_len = prefixed + path_len + tail.len();
    let mut buf = [0u8; 72];
    let header = list_header(payload_len, &mut buf);
    if prefixed != 0 {
        buf[header] = 0x80 + path_len as u8;
    }
    let at = header + prefixed;
    buf[at] = flag | if odd { nibble(key, start) as u8 } else { 0 };
    let begin = start as usize + usize::from(odd);
    let suffix = &mut buf[at + 1..at + path_len];
    if begin % 2 == 0 {
        suffix.copy_from_slice(&key[begin / 2..begin / 2 + suffix.len()]);
    } else {
        for (i, b) in suffix.iter_mut().enumerate() {
            let x = begin / 2 + i;
            *b = (key[x] << 4) | (key[x + 1] >> 4);
        }
    }
    buf[at + path_len..header + payload_len].copy_from_slice(tail);
    node_ref(&buf[..header + payload_len])
}

fn branch(mask: u16, children: &[Arc<Node>]) -> RlpNode {
    // Every missing child and the empty branch value encode as one byte.
    let size = 17 - children.len() + children.iter().map(|c| c.reference.len()).sum::<usize>();
    let mut buf = [0u8; 532];
    let mut at = list_header(size, &mut buf);
    let mut iter = children.iter();
    for i in 0..16 {
        if mask & (1 << i) != 0 {
            let r = iter.next().unwrap().reference.as_slice();
            buf[at..at + r.len()].copy_from_slice(r);
            at += r.len();
        } else {
            buf[at] = 0x80;
            at += 1;
        }
    }
    buf[at] = 0x80;
    node_ref(&buf[..=at])
}

#[inline]
fn list_header(len: usize, buf: &mut [u8]) -> usize {
    if len < 56 {
        buf[0] = 0xc0 + len as u8;
        1
    } else if len < 256 {
        buf[0] = 0xf8;
        buf[1] = len as u8;
        2
    } else {
        buf[0] = 0xf9;
        buf[1..3].copy_from_slice(&(len as u16).to_be_bytes());
        3
    }
}

/// RLP reference of a bucket root with an empty or single-nibble remaining key.
pub(super) fn outer_leaf(root: B256, suffix: Option<u8>) -> RlpNode {
    let mut rlp = [0; 36];
    // [compact leaf path, RLP-encoded B256 stored as a byte string]
    let path = suffix.map_or(0x20, |nibble| 0x30 | nibble);
    rlp[..4].copy_from_slice(&[0xe3, path, 0xa1, 0xa0]);
    rlp[4..].copy_from_slice(root.as_slice());
    node_ref(&rlp)
}

/// Commits at least two ordered child references at distinct nibble slots.
pub(super) fn outer_branch<R: Borrow<RlpNode>>(children: impl Iterator<Item = (usize, R)>) -> B256 {
    let mut buf = [0; 532];
    let mut at = 3;
    let mut slot = 0;
    for (index, reference) in children {
        let child = reference.borrow();
        buf[at..at + index - slot].fill(0x80);
        at += index - slot;
        buf[at..at + child.len()].copy_from_slice(child.as_slice());
        at += child.len();
        slot = index + 1;
    }
    buf[at..at + 17 - slot].fill(0x80);
    at += 17 - slot;
    let payload = at - 3;
    let mut hdr = [0; 3];
    let len = list_header(payload, &mut hdr);
    buf[3 - len..3].copy_from_slice(&hdr[..len]);
    keccak256(&buf[3 - len..at])
}

#[cfg(test)]
mod tests {
    use super::*;
    use reth_trie_common::{HashBuilder, Nibbles};

    fn reference(keys: impl IntoIterator<Item = B256>) -> B256 {
        let mut builder = HashBuilder::default();
        for hash in keys {
            builder.add_leaf(Nibbles::unpack(hash), &[1]);
        }
        builder.root()
    }

    #[test]
    fn batched_versions_match_mpt_including_inlined_children() {
        let mut trie = ReplayTrie::default();
        let mut keys = std::collections::BTreeSet::new();
        let mut saved = Vec::new();
        // Close keys exercise odd/even leaf suffixes, extensions, and RLP nodes
        // shorter than 32 bytes. Larger keys repeatedly split above them.
        for g in 0..40u64 {
            let batch_size = match g % 4 {
                0 => 1,
                1 => 12,
                2 => 145,
                _ => 51,
            };
            let mut batch = (0..batch_size)
                .map(|i| {
                    let key = (g * 1024 + i).to_be_bytes();
                    if i % 2 == 0 {
                        B256::left_padding_from(&key)
                    } else {
                        keccak256(key)
                    }
                })
                .collect::<Vec<_>>();
            for key in &batch {
                assert!(!trie.contains(key));
            }
            keys.extend(batch.iter().copied());
            trie.insert(&mut batch, true);
            assert!(batch.iter().all(|k| trie.contains(k)));
            assert_eq!(trie.root(), reference(keys.iter().copied()));
            saved.push((trie.clone(), trie.root()));
            assert!(saved.iter().all(|(old, root)| old.root() == *root));
        }
    }
}
