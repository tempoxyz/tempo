//! Zone creation proof fixtures.

use std::collections::BTreeMap;

use alloy_consensus::{Header, Sealable as _, constants::KECCAK_EMPTY};
use alloy_primitives::{Address, B256, Bytes, U256, address, keccak256};
use reth_trie_common::{EMPTY_ROOT_HASH, HashBuilder, Nibbles, TrieAccount, proof::ProofRetainer};
use tempo_precompiles::zone_factory::{portal_address, zone_portal_slots};
use tempo_primitives::TempoHeader;

use crate::{ZoneCreationProofs, creation::portal_slots};

/// Zone whose creation [`creation_proofs`] proves.
pub const ZONE_ID: u32 = 7;
/// `enabled_tokens[0]` of the portal [`creation_proofs`] creates.
pub const INITIAL_TOKEN: Address = address!("0x20c0000000000000000000000000000000000007");
/// Timestamp of the Tempo block that creates the portal.
pub const CREATION_TIMESTAMP: u64 = 1_001;

/// Returns the portal's `initialized` slot word as `createZone` writes it, packed after the Zone
/// ID.
pub fn initialized_word() -> U256 {
    U256::from(ZONE_ID) | (U256::ONE << (zone_portal_slots::INITIALIZED_OFFSET * 8))
}

/// Returns proofs of Zone [`ZONE_ID`] created at Tempo block 11, where `before` is the portal's
/// `initialized` slot word at block 10 (`None` when the portal doesn't exist yet) and `after` the
/// word at block 11.
pub fn creation_proofs(before: Option<U256>, after: U256) -> ZoneCreationProofs {
    let portal = portal_address(ZONE_ID);
    let (initialized, initial_token) = portal_slots(portal);
    let mut node_pool = BTreeMap::new();
    let mut state = |storage: Option<Vec<(B256, U256)>>| {
        let (root, nodes) = match storage {
            Some(storage) => portal_state(portal, storage),
            None => (EMPTY_ROOT_HASH, Vec::new()),
        };
        for node in nodes {
            node_pool.entry(keccak256(&node)).or_insert(node);
        }
        root
    };
    let initial_root = state(before.map(|word| vec![(initialized, word)]));
    let creation_root = state(Some(vec![
        (initialized, after),
        (initial_token, U256::from_be_slice(INITIAL_TOKEN.as_slice())),
    ]));
    let initial_tempo_header = TempoHeader {
        inner: Header {
            number: 10,
            timestamp: CREATION_TIMESTAMP - 1,
            state_root: initial_root,
            ..Default::default()
        },
        ..Default::default()
    };
    let creation_tempo_header = TempoHeader {
        inner: Header {
            number: 11,
            parent_hash: initial_tempo_header.hash_slow(),
            timestamp: CREATION_TIMESTAMP,
            state_root: creation_root,
            ..Default::default()
        },
        ..Default::default()
    };
    ZoneCreationProofs {
        initial_tempo_header,
        creation_tempo_header,
        node_pool: node_pool.into_values().collect(),
    }
}

/// Returns proofs of a portal absent at Tempo block 10 and initialized at block 11.
pub fn valid_creation_proofs() -> ZoneCreationProofs {
    creation_proofs(None, initialized_word())
}

fn portal_state(portal: Address, storage: Vec<(B256, U256)>) -> (B256, Vec<Bytes>) {
    let (storage_root, mut nodes) = trie(
        storage
            .into_iter()
            .filter(|(_, value)| !value.is_zero())
            .map(|(slot, value)| (keccak256(slot), alloy_rlp::encode(value)))
            .collect(),
    );
    let account = TrieAccount {
        nonce: 1,
        storage_root,
        code_hash: KECCAK_EMPTY,
        ..Default::default()
    };
    let (root, account_nodes) = trie(vec![(keccak256(portal), alloy_rlp::encode(account))]);
    nodes.extend(account_nodes);
    (root, nodes)
}

fn trie(mut leaves: Vec<(B256, Vec<u8>)>) -> (B256, Vec<Bytes>) {
    if leaves.is_empty() {
        return (EMPTY_ROOT_HASH, Vec::new());
    }
    leaves.sort_unstable_by_key(|(key, _)| *key);
    let targets = leaves.iter().map(|(key, _)| Nibbles::unpack(key)).collect();
    let mut builder = HashBuilder::default().with_proof_retainer(ProofRetainer::new(targets));
    for (key, value) in leaves {
        builder.add_leaf(Nibbles::unpack(key), &value);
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
