//! Tempo state fixtures for tests of the SPF and of crates that build its witnesses.

use std::collections::BTreeMap;

use alloy_primitives::{Address, B256, Bytes, U256, keccak256};
use reth_trie_common::{EMPTY_ROOT_HASH, HashBuilder, Nibbles, TrieAccount, proof::ProofRetainer};
use tempo_precompiles::storage::StorageOps;

/// In-memory storage of one account, written through generated storage handlers or
/// [`StorageOps::store`].
#[derive(Default)]
pub struct MemoryStorage(BTreeMap<U256, U256>);

impl StorageOps for MemoryStorage {
    fn store(&mut self, slot: U256, value: U256) -> tempo_precompiles::Result<()> {
        self.0.insert(slot, value);
        Ok(())
    }

    fn load(&self, slot: U256) -> tempo_precompiles::Result<U256> {
        Ok(self.0.get(&slot).copied().unwrap_or_default())
    }
}

/// Returns the root of the trie over `leaves` and its proof nodes for `targets`.
pub fn trie<K: AsRef<[u8]> + Ord>(
    leaves: BTreeMap<K, Vec<u8>>,
    targets: &[K],
) -> (B256, Vec<Bytes>) {
    if leaves.is_empty() {
        return (EMPTY_ROOT_HASH, Vec::new());
    }
    let retainer = ProofRetainer::new(targets.iter().map(Nibbles::unpack).collect());
    let mut builder = HashBuilder::default().with_proof_retainer(retainer);
    for (key, value) in &leaves {
        builder.add_leaf(Nibbles::unpack(key), value);
    }
    let root = builder.root();
    let nodes = builder
        .take_proof_nodes()
        .into_nodes_sorted()
        .into_iter()
        .map(|(_, node)| node)
        .collect();
    (root, nodes)
}

/// The Tempo state root holding only `portal` with `storage`, with the proof nodes of every
/// slot but `unproven_slot`. Every slot in `storage` becomes a leaf, so callers store only
/// nonzero words.
pub fn portal_state(
    portal: Address,
    storage: &MemoryStorage,
    unproven_slot: Option<U256>,
) -> (B256, Vec<Bytes>) {
    let leaves = storage
        .0
        .iter()
        .map(|(slot, value)| (keccak256(B256::from(*slot)), alloy_rlp::encode(value)))
        .collect();
    let targets = storage
        .0
        .keys()
        .filter(|slot| Some(**slot) != unproven_slot)
        .map(|slot| keccak256(B256::from(*slot)))
        .collect::<Vec<_>>();
    let (storage_root, mut nodes) = trie(leaves, &targets);
    let account = TrieAccount {
        storage_root,
        ..Default::default()
    };
    let address_key = keccak256(portal);
    let (state_root, account_nodes) = trie(
        BTreeMap::from([(address_key, alloy_rlp::encode(account))]),
        &[address_key],
    );
    nodes.extend(account_nodes);
    (state_root, nodes)
}
