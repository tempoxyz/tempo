//! TIP-1210 first-batch genesis check: a Zone's block 0 must be the canonical genesis derived
//! from the Tempo blocks around its portal's creation.

use alloy_consensus::BlockHeader as _;
use alloy_primitives::{Address, Bytes, U256};
use tempo_chainspec::spec::TempoHardforks as _;
use tempo_precompiles::{
    error::TempoPrecompileError,
    storage::{Slot, Storable, StorageOps},
    zone_factory::ZonePortalStorage,
};
use tempo_primitives::TempoHeader;
use zone_evm::genesis::GenesisProfile;
use zone_precompiles::L1StorageReader as _;

use crate::{
    BatchWitness, Error, SpfConfig, StatelessSparseTrieError, TempoStateWitness,
    TempoWitnessDatabase, WitnessDatabaseError,
};

/// Checks that a batch starting at Zone block 1 executes on its Zone's canonical genesis.
///
/// `witness.zone_blocks[0]` must be block 1. Proves the portal's creation in `H_first`, the first
/// Tempo header block 1 imports, with [`prove_portal_creation`], and requires
/// `witness.parent_header` to equal the canonical genesis, anchored at the initial Tempo header
/// `H_init`, of a profile allowed for the Tempo fork active at `H_first`.
///
/// Fails with the errors of [`prove_portal_creation`], or with [`Error::NonCanonicalGenesis`]
/// when no allowed profile yields `witness.parent_header`.
pub(crate) fn check_first_batch_genesis(
    config: &SpfConfig,
    witness: &BatchWitness,
) -> Result<(), Error> {
    debug_assert_eq!(
        witness.zone_blocks.first().map(|block| block.number),
        Some(1)
    );
    // Block 1's Tempo import requires `H_first` to be the child of the checkpoint in its
    // parent's `TempoState`, which the canonical genesis sets to `H_init`.
    let first_tempo_header_rlp = witness
        .zone_blocks
        .first()
        .and_then(|block| block.tempo_import.headers_rlp().first())
        .ok_or(Error::MissingTempoHeaders { block_index: 0 })?;
    let initial_tempo_header =
        decode_tempo_header(&witness.tempo_state_witness.initial_tempo_header_rlp)?;
    let first_tempo_header = decode_tempo_header(first_tempo_header_rlp)?;
    let initial_token = prove_portal_creation(
        config.portal(),
        witness.tempo_state_witness.clone(),
        first_tempo_header_rlp,
    )?;

    let creation_fork = config
        .chain_spec()
        .tempo_hardfork_at(first_tempo_header.timestamp());
    GenesisProfile::allowed(creation_fork)
        .iter()
        .any(|profile| {
            profile
                .canonical_genesis(&initial_tempo_header, initial_token)
                .header
                == witness.parent_header
        })
        .then_some(())
        .ok_or(Error::NonCanonicalGenesis)
}

/// Proves from `tempo_state_witness` that `portal` was created in the Tempo block whose header is
/// `first_tempo_header_rlp`, and returns the portal's initial token, its `enabled_tokens[0]` in
/// that block.
///
/// The portal must be absent or uninitialized at `tempo_state_witness.initial_tempo_header_rlp`
/// and initialized at `first_tempo_header_rlp`. Doesn't check that the second header is the
/// child of the first: callers must ensure it.
///
/// Fails with [`Error::InvalidPortalCreationTransition`] when the portal's `initialized` flag
/// doesn't flip between the two headers, [`Error::MissingTempoStorage`] when the node pool lacks
/// a proof, [`Error::MptValidation`] when the node pool is malformed, and
/// [`Error::WitnessDatabase`] when a header is not exact Tempo header RLP.
pub fn prove_portal_creation(
    portal: Address,
    tempo_state_witness: TempoStateWitness,
    first_tempo_header_rlp: &Bytes,
) -> Result<Address, Error> {
    let portal = ZonePortalStorage::new(portal);
    let initial_tempo_database =
        TempoWitnessDatabase::from_tempo_state_witness(tempo_state_witness)?;
    if read_tempo_storage(&initial_tempo_database, &portal.initialized)? {
        return Err(Error::InvalidPortalCreationTransition);
    }
    let first_tempo_database =
        initial_tempo_database.with_imported_checkpoint(first_tempo_header_rlp)?;
    if !read_tempo_storage(&first_tempo_database, &portal.initialized)? {
        return Err(Error::InvalidPortalCreationTransition);
    }
    read_tempo_storage(&first_tempo_database, &portal.enabled_tokens[0])
}

fn decode_tempo_header(header_rlp: &Bytes) -> Result<TempoHeader, Error> {
    alloy_rlp::decode_exact(header_rlp).map_err(|_| WitnessDatabaseError::InvalidTempoHeader.into())
}

/// Reads `slot` at the checkpoint of `tempo_database`.
pub(crate) fn read_tempo_storage<T: Storable>(
    tempo_database: &TempoWitnessDatabase,
    slot: &Slot<T>,
) -> Result<T, Error> {
    let storage = TempoAccountStorage {
        tempo_database,
        account: slot.address(),
    };
    T::load(&storage, slot.slot(), slot.ctx()).map_err(|_| match tempo_database.missing_read() {
        Some(missing) => Error::MissingTempoStorage {
            account: missing.account,
            slot: missing.slot,
            block_number: missing.block_number,
        },
        // Any other failure is a revealed path whose nodes are malformed.
        None => StatelessSparseTrieError::InvalidSparseTrie.into(),
    })
}

/// Read-only [`StorageOps`] over one Tempo account at a witnessed checkpoint.
struct TempoAccountStorage<'a> {
    tempo_database: &'a TempoWitnessDatabase,
    account: Address,
}

impl StorageOps for TempoAccountStorage<'_> {
    fn load(&self, slot: U256) -> tempo_precompiles::Result<U256> {
        let (block_number, _) = self.tempo_database.checkpoint();
        self.tempo_database
            .read_l1_storage(self.account, slot.into(), block_number)
            .map(Into::into)
            .map_err(|error| TempoPrecompileError::Fatal(error.to_string()))
    }

    fn store(&mut self, _slot: U256, _value: U256) -> tempo_precompiles::Result<()> {
        Err(TempoPrecompileError::Fatal(
            "Tempo witness storage is read-only".into(),
        ))
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::{collections::BTreeMap, sync::Arc};

    use alloy_consensus::{Header, Sealable as _};
    use alloy_primitives::{B256, keccak256};
    use reth_chainspec::EthChainSpec as _;
    use reth_trie_common::{
        EMPTY_ROOT_HASH, HashBuilder, Nibbles, TrieAccount, proof::ProofRetainer,
    };
    use tempo_chainspec::{TempoChainSpec, alloy_genesis::GenesisAccount, spec::DEV};
    use tempo_precompiles::{
        PATH_USD_ADDRESS,
        storage::StorageKey as _,
        tip20::{ISSUER_ROLE, tip20_slots},
    };
    use test_case::test_case;
    use zone_chainspec::ZoneChainSpec;
    use zone_evm::genesis::CanonicalGenesis;
    use zone_precompiles::{ZONE_FEE_MANAGER_ADDRESS, zone_fee_manager};
    use zone_primitives::constants::zone_chain_id;

    use crate::{PublicInputs, TempoImport, ZoneBlock, ZoneStateWitness, prove_zone_batch};

    pub(crate) const ZONE_ID: u32 = 1;
    /// Number of the Tempo block `B` that creates the portal.
    pub(crate) const CREATION_BLOCK: u64 = 10;
    /// Timestamp of `B`. Every later Tempo block is one second later.
    pub(crate) const CREATION_TIMESTAMP: u64 = 1_000;

    /// In-memory storage of one account, written through generated storage handlers.
    #[derive(Default)]
    pub(crate) struct MemoryStorage(BTreeMap<U256, U256>);

    impl StorageOps for MemoryStorage {
        fn store(&mut self, slot: U256, value: U256) -> tempo_precompiles::Result<()> {
            self.0.insert(slot, value);
            Ok(())
        }

        fn load(&self, slot: U256) -> tempo_precompiles::Result<U256> {
            Ok(self.0.get(&slot).copied().unwrap_or_default())
        }
    }

    /// The verifier's config as the prover image builds it: the Tempo genesis with the Zone's
    /// chain ID, on a Tempo schedule that activates T16 at `t16_time`.
    pub(crate) fn config(t16_time: u64) -> SpfConfig {
        let mut genesis = DEV.genesis().clone();
        genesis
            .config
            .extra_fields
            .insert_value("t16Time".into(), t16_time)
            .unwrap();
        let tempo = TempoChainSpec::from_genesis(genesis.clone());
        genesis.config.chain_id = zone_chain_id(DEV.chain_id(), ZONE_ID).unwrap();
        SpfConfig::new(Arc::new(
            ZoneChainSpec::from_genesis_with_l1(genesis, &tempo).unwrap(),
        ))
    }

    /// Returns the root of the trie over `leaves` and its proof nodes for `targets`.
    pub(crate) fn trie<K: AsRef<[u8]> + Ord>(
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

    /// Tempo state right after `createZone` initialized `portal` with `initial_token`, with the
    /// proof nodes of every portal slot, except `enabled_tokens[0]` unless `prove_initial_token`.
    pub(crate) fn created_portal_state(
        portal: Address,
        initial_token: Address,
        prove_initial_token: bool,
    ) -> (B256, Vec<Bytes>) {
        let handlers = ZonePortalStorage::new(portal);
        let mut storage = MemoryStorage::default();
        let initialized = &handlers.initialized;
        true.store(&mut storage, initialized.slot(), initialized.ctx())
            .unwrap();
        let length = Slot::<U256>::new(handlers.enabled_tokens.len_slot(), portal);
        U256::ONE
            .store(&mut storage, length.slot(), length.ctx())
            .unwrap();
        let first = &handlers.enabled_tokens[0];
        initial_token
            .store(&mut storage, first.slot(), first.ctx())
            .unwrap();
        portal_state(
            portal,
            &storage,
            (!prove_initial_token).then_some(first.slot()),
        )
    }

    /// The Tempo state root holding only `portal` with `storage`, with the proof nodes of every
    /// slot but `unproven_slot`.
    pub(crate) fn portal_state(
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

    /// A Tempo chain from `H_init` (`CREATION_BLOCK - 1`) with the given state roots.
    pub(crate) fn tempo_chain(state_roots: &[B256]) -> Vec<TempoHeader> {
        let mut headers: Vec<TempoHeader> = Vec::new();
        for (offset, state_root) in (0..).zip(state_roots) {
            headers.push(TempoHeader {
                inner: Header {
                    parent_hash: headers
                        .last()
                        .map(|parent| parent.hash_slow())
                        .unwrap_or_default(),
                    number: CREATION_BLOCK - 1 + offset,
                    timestamp: CREATION_TIMESTAMP - 1 + offset,
                    state_root: *state_root,
                    ..Default::default()
                },
                ..Default::default()
            });
        }
        headers
    }

    pub(crate) fn zone_block(
        number: u64,
        parent_hash: B256,
        tempo_import: TempoImport,
    ) -> ZoneBlock {
        let finalize = matches!(tempo_import, TempoImport::Full { .. });
        ZoneBlock {
            number,
            parent_hash,
            timestamp: CREATION_TIMESTAMP + 10,
            timestamp_millis_part: 0,
            beneficiary: Address::ZERO,
            tempo_import,
            finalize_withdrawal_batch_count: finalize.then_some(U256::ZERO),
            finalize_withdrawal_batch_encrypted_senders: Vec::new(),
            transactions: Vec::new(),
            virtual_address_key: None,
        }
    }

    pub(crate) fn full_import(header: &TempoHeader) -> TempoImport {
        TempoImport::Full {
            header_rlp: encode(header),
            deposits: Vec::new(),
            decryptions: Vec::new(),
            enabled_tokens: Vec::new(),
        }
    }

    pub(crate) fn encode(header: &TempoHeader) -> Bytes {
        Bytes::from(alloy_rlp::encode(header))
    }

    /// A batch of `zone_blocks` on `parent_header`, checkpointed at `initial` and anchored at
    /// `last`.
    pub(crate) fn batch_witness(
        parent_header: TempoHeader,
        zone_blocks: Vec<ZoneBlock>,
        zone_state_witness: ZoneStateWitness,
        initial: &TempoHeader,
        last: &TempoHeader,
        tempo_nodes: Vec<Bytes>,
    ) -> BatchWitness {
        BatchWitness {
            public_inputs: PublicInputs {
                parent_chain_id: DEV.chain_id(),
                zone_id: ZONE_ID,
                tempo_block_number: last.number(),
                anchor_block_number: last.number(),
                anchor_block_hash: last.hash_slow(),
                expected_withdrawal_batch_index: 1,
            },
            parent_header,
            zone_blocks,
            zone_state_witness,
            tempo_state_witness: TempoStateWitness {
                initial_tempo_header_rlp: encode(initial),
                node_pool: tempo_nodes,
            },
            tempo_ancestry_headers: Vec::new(),
        }
    }

    /// The complete state trie of `alloc`, whose root is `state_root`, as a Zone state witness.
    pub(crate) fn zone_state_witness(
        alloc: &BTreeMap<Address, GenesisAccount>,
        state_root: B256,
    ) -> ZoneStateWitness {
        let mut node_pool = BTreeMap::new();
        let mut bytecodes = BTreeMap::new();
        let mut accounts = BTreeMap::new();
        for (address, account) in alloc {
            let leaves: BTreeMap<_, _> = account
                .storage_slots()
                .filter(|(_, value)| !value.is_zero())
                .map(|(slot, value)| (keccak256(slot), alloy_rlp::encode(value)))
                .collect();
            let targets = leaves.keys().copied().collect::<Vec<_>>();
            let (storage_root, nodes) = trie(leaves, &targets);
            node_pool.extend(nodes.into_iter().map(|node| (keccak256(&node), node)));
            let code_hash = account
                .code_hash()
                .unwrap_or(alloy_consensus::constants::KECCAK_EMPTY);
            if let Some(code) = &account.code {
                bytecodes.insert(code_hash, code.clone());
            }
            let trie_account = TrieAccount {
                nonce: account.nonce.unwrap_or_default(),
                balance: account.balance,
                storage_root,
                code_hash,
                ..Default::default()
            };
            accounts.insert(keccak256(address), alloy_rlp::encode(trie_account));
        }
        let targets = accounts.keys().copied().collect::<Vec<_>>();
        let (root, nodes) = trie(accounts, &targets);
        assert_eq!(root, state_root);
        node_pool.extend(nodes.into_iter().map(|node| (keccak256(&node), node)));
        ZoneStateWitness {
            node_pool: node_pool.into_values().collect(),
            bytecodes: bytecodes.into_values().collect(),
        }
    }

    /// The witness of block 1 importing `B` as `Full`, on the canonical genesis of the first
    /// two Tempo blocks in `tempo_chain(&state_roots)`. The Zone state witness is empty.
    fn first_batch(
        state_roots: [B256; 2],
        tempo_nodes: Vec<Bytes>,
    ) -> (CanonicalGenesis, BatchWitness) {
        let headers = tempo_chain(&state_roots);
        let genesis = GenesisProfile::T16.canonical_genesis(&headers[0], PATH_USD_ADDRESS);
        let witness = batch_witness(
            genesis.header.clone(),
            vec![zone_block(
                1,
                genesis.header.hash_slow(),
                full_import(&headers[1]),
            )],
            ZoneStateWitness {
                node_pool: Vec::new(),
                bytecodes: Vec::new(),
            },
            &headers[0],
            &headers[1],
            tempo_nodes,
        );
        (genesis, witness)
    }

    /// [`first_batch`] for a portal created in `B`.
    fn honest_first_batch(config: &SpfConfig) -> (CanonicalGenesis, BatchWitness) {
        let (created, nodes) = created_portal_state(config.portal(), PATH_USD_ADDRESS, true);
        first_batch([EMPTY_ROOT_HASH, created], nodes)
    }

    fn insert_storage(genesis: &mut CanonicalGenesis, account: Address, slot: U256, value: U256) {
        genesis
            .genesis
            .alloc
            .get_mut(&account)
            .unwrap()
            .storage
            .get_or_insert_default()
            .insert(slot.into(), value.into());
    }

    #[test_case(false)]
    #[test_case(true)]
    fn accepts_block_1_on_the_canonical_genesis(checkpoint_only: bool) {
        let config = config(0);
        let (created, nodes) = created_portal_state(config.portal(), PATH_USD_ADDRESS, true);
        let headers = tempo_chain(&[EMPTY_ROOT_HASH, created, created, created]);
        let genesis = GenesisProfile::T16.canonical_genesis(&headers[0], PATH_USD_ADDRESS);
        let genesis_hash = genesis.header.hash_slow();
        let (zone_blocks, last) = if checkpoint_only {
            let checkpoint = TempoImport::CheckpointOnly {
                headers_rlp: vec![encode(&headers[1]), encode(&headers[2])],
            };
            (
                vec![
                    zone_block(1, genesis_hash, checkpoint),
                    zone_block(2, B256::ZERO, full_import(&headers[3])),
                ],
                &headers[3],
            )
        } else {
            (
                vec![zone_block(1, genesis_hash, full_import(&headers[1]))],
                &headers[1],
            )
        };
        let mut witness = batch_witness(
            genesis.header.clone(),
            zone_blocks,
            zone_state_witness(&genesis.genesis.alloc, genesis.header.state_root()),
            &headers[0],
            last,
            nodes,
        );
        if checkpoint_only {
            // Block 2's parent is block 1's replayed header, whose hash the SPF reports.
            let Err(Error::BlockParentHashMismatch {
                block_index: 1,
                expected,
                ..
            }) = prove_zone_batch(&config, witness.clone())
            else {
                panic!("block 2 must be checked against the replayed block 1");
            };
            witness.zone_blocks[1].parent_hash = expected;
        }

        let output = prove_zone_batch(&config, witness).unwrap();
        assert_eq!(output.block_transition.prevBlockHash, B256::ZERO);
        assert_eq!(output.next_zone_height, if checkpoint_only { 2 } else { 1 });
        assert_eq!(output.last_batch_commitment.withdrawal_batch_index, 1);
    }

    #[test_case(CREATION_TIMESTAMP => Ok(()))]
    #[test_case(CREATION_TIMESTAMP + 1 => Err(Error::NonCanonicalGenesis))]
    fn creation_fork_selects_the_genesis_profile(t16_time: u64) -> Result<(), Error> {
        let config = config(t16_time);
        let (_, witness) = honest_first_batch(&config);
        check_first_batch_genesis(&config, &witness)
    }

    #[test_case(0, |genesis| insert_storage(genesis, PATH_USD_ADDRESS, Address::repeat_byte(1).mapping_slot(tip20_slots::BALANCES), U256::ONE) ; "pre-minted balance")]
    #[test_case(0, |genesis| insert_storage(genesis, PATH_USD_ADDRESS, ISSUER_ROLE.mapping_slot(Address::repeat_byte(1).mapping_slot(tip20_slots::ROLES)), U256::ONE) ; "extra issuer")]
    #[test_case(0, |genesis| insert_storage(genesis, ZONE_FEE_MANAGER_ADDRESS, zone_fee_manager::slots::DEFAULT_FEE_TOKEN, Address::repeat_byte(2).into_word().into()) ; "wrong fee token")]
    #[test_case(0, |genesis| genesis.genesis.gas_limit += 1 ; "gas limit")]
    #[test_case(0, |genesis| genesis.genesis.timestamp += 1 ; "timestamp")]
    #[test_case(0, |genesis| genesis.genesis = zone_chainspec::genesis_template().unwrap() ; "unlisted genesis")]
    #[test_case(u64::MAX, |genesis| genesis.genesis = zone_chainspec::genesis_template().unwrap() ; "unlisted legacy genesis")]
    fn rejects_a_non_canonical_genesis(t16_time: u64, tamper: fn(&mut CanonicalGenesis)) {
        let config = config(t16_time);
        let (mut genesis, mut witness) = honest_first_batch(&config);
        tamper(&mut genesis);
        witness.parent_header = TempoChainSpec::try_from_genesis(genesis.genesis)
            .unwrap()
            .genesis_header()
            .clone();
        assert_ne!(witness.parent_header, genesis.header);
        witness.zone_blocks[0].parent_hash = witness.parent_header.hash_slow();

        assert_eq!(
            prove_zone_batch(&config, witness),
            Err(Error::NonCanonicalGenesis)
        );
    }

    /// With `H_init = B` the portal already exists at the anchor; with `H_init = B - 2` it doesn't
    /// exist yet at `H_first`.
    #[test_case(true)]
    #[test_case(false)]
    fn rejects_a_shifted_anchor(portal_exists_at_anchor: bool) {
        let config = config(0);
        let (created, nodes) = created_portal_state(config.portal(), PATH_USD_ADDRESS, true);
        let state_root = if portal_exists_at_anchor {
            created
        } else {
            EMPTY_ROOT_HASH
        };
        let (_, witness) = first_batch([state_root, state_root], nodes);

        assert_eq!(
            prove_zone_batch(&config, witness),
            Err(Error::InvalidPortalCreationTransition)
        );
    }

    #[test]
    fn requires_proofs_of_the_portal_creation() {
        let config = config(0);
        let portal = ZonePortalStorage::new(config.portal());
        let missing = |slot: U256, block_number| {
            Err(Error::MissingTempoStorage {
                account: config.portal(),
                slot: Some(slot.into()),
                block_number,
            })
        };
        let (created, nodes) = created_portal_state(config.portal(), PATH_USD_ADDRESS, true);

        let (_, witness) = first_batch([B256::repeat_byte(0x44), created], nodes);
        assert_eq!(
            prove_zone_batch(&config, witness),
            missing(portal.initialized.slot(), CREATION_BLOCK - 1)
        );

        let (_, witness) = first_batch([EMPTY_ROOT_HASH, created], Vec::new());
        assert_eq!(
            prove_zone_batch(&config, witness),
            missing(portal.initialized.slot(), CREATION_BLOCK)
        );

        let (created, nodes) = created_portal_state(config.portal(), PATH_USD_ADDRESS, false);
        let (_, witness) = first_batch([EMPTY_ROOT_HASH, created], nodes);
        assert_eq!(
            prove_zone_batch(&config, witness),
            missing(portal.enabled_tokens[0].slot(), CREATION_BLOCK)
        );
    }
}
