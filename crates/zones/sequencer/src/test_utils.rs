//! Zone creation proof fixtures.

use std::{collections::BTreeMap, sync::Arc};

use alloy_consensus::{BlockHeader as _, Header, Sealable as _, constants::EMPTY_ROOT_HASH};
use alloy_primitives::{Address, B256, U256, address, keccak256};
use tempo_alloy::rpc::TempoHeaderResponse;
use tempo_chainspec::{TempoChainSpec, hardfork::TempoHardfork, spec::DEV};
use tempo_precompiles::{
    storage::StorageOps as _,
    zone_factory::{portal_address, zone_portal_slots},
};
use tempo_primitives::TempoHeader;
use zone_chainspec::ZoneChainSpec;
use zone_primitives::constants::zone_chain_id;
use zone_spf::test_utils::{MemoryStorage, portal_state};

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
    let mut state = |words: Option<Vec<(B256, U256)>>| {
        let (root, nodes) = match words {
            Some(words) => {
                let mut storage = MemoryStorage::default();
                for (slot, word) in words.into_iter().filter(|(_, word)| !word.is_zero()) {
                    storage
                        .store(slot.into(), word)
                        .expect("memory storage is infallible");
                }
                portal_state(portal, &storage, None)
            }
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

/// Returns the RPC response for `header`.
pub fn header_response(header: &TempoHeader) -> TempoHeaderResponse {
    TempoHeaderResponse {
        inner: alloy_rpc_types_eth::Header {
            hash: header.hash_slow(),
            inner: header.clone(),
            ..Default::default()
        },
        timestamp_millis: header.timestamp() * 1000,
    }
}

/// Returns the chain spec of Zone [`ZONE_ID`] on the Tempo dev chain, with T16 at
/// `t16_activation`.
pub fn chain_spec(t16_activation: u64) -> Arc<ZoneChainSpec> {
    let mut genesis = DEV.inner.genesis.clone();
    zone_chainspec::test_utils::set_tempo_fork(&mut genesis, TempoHardfork::T16, t16_activation);
    genesis.config.chain_id =
        zone_chain_id(genesis.config.chain_id, ZONE_ID).expect("dev chain ID fits a Zone chain ID");
    Arc::new(ZoneChainSpec {
        inner: Arc::new(TempoChainSpec::from_genesis(genesis)),
    })
}
