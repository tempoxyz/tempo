//! Canonical Zone genesis (TIP-1210).
//!
//! A Zone's block 0 is fixed by a [`GenesisProfile`] and two values read from Tempo: the anchor
//! header `H_init` (the block before the one that created the Zone's portal) and the portal's
//! initial token. [`GenesisProfile::canonical_genesis`] patches them into the profile's frozen
//! snapshot and derives the header exactly as a Zone node does from `genesis.json`.

use alloy_consensus::Sealable;
use alloy_genesis::Genesis;
use alloy_primitives::{Address, U256};
use reth_chainspec::EthChainSpec;
use tempo_chainspec::{TempoChainSpec, hardfork::TempoHardfork};
use tempo_primitives::TempoHeader;
use zone_precompiles::{ZONE_FEE_MANAGER_ADDRESS, tempo_state, zone_fee_manager};
use zone_primitives::constants::TEMPO_STATE_ADDRESS;

/// Genesis snapshot of [`GenesisProfile::T16`]. Released snapshots are immutable.
const T16_SNAPSHOT: &str = include_str!("snapshots/t16.json");

/// A frozen genesis snapshot plus the rule that sets the genesis timestamp.
///
/// The set of profiles is closed: a new genesis needs a new profile and a hardfork.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GenesisProfile {
    /// Genesis of every Zone created from T16, timestamped at `H_init.timestamp`.
    T16,
}

impl GenesisProfile {
    /// Returns the profiles a first batch may use for a Zone whose creation fork is `fork`, the
    /// Tempo fork active in the block that created its portal.
    ///
    /// From T16 this is `[T16]`. Before T16 it is the legacy profiles listing `fork`, which is
    /// empty: no pre-T16 Zone genesis is listed.
    pub fn allowed(fork: TempoHardfork) -> &'static [Self] {
        if fork.is_t16() { &[Self::T16] } else { &[] }
    }

    /// Builds the canonical genesis of a Zone with this profile.
    ///
    /// `initial_tempo_header` is `H_init`, the Tempo header before the block that created the
    /// portal, and `initial_token` is the portal's `enabled_tokens[0]` in that block. The
    /// returned genesis has chain ID 0 and only the snapshot's Ethereum fork activations in its
    /// chain config; callers set the chain ID and Tempo fork schedule, which don't affect the
    /// header.
    pub fn canonical_genesis(
        self,
        initial_tempo_header: &TempoHeader,
        initial_token: Address,
    ) -> CanonicalGenesis {
        let mut genesis: Genesis =
            serde_json::from_str(self.snapshot()).expect("genesis snapshots are valid JSON");

        let tempo_state = genesis
            .alloc
            .get_mut(&TEMPO_STATE_ADDRESS)
            .expect("genesis snapshots hold TempoState")
            .storage
            .get_or_insert_default();
        tempo_state.insert(
            tempo_state::slots::TEMPO_BLOCK_HASH.into(),
            initial_tempo_header.hash_slow(),
        );
        tempo_state.insert(
            tempo_state::slots::TEMPO_BLOCK_NUMBER.into(),
            U256::from(initial_tempo_header.inner.number).into(),
        );
        genesis
            .alloc
            .get_mut(&ZONE_FEE_MANAGER_ADDRESS)
            .expect("genesis snapshots hold ZoneFeeManager")
            .storage
            .get_or_insert_default()
            .insert(
                zone_fee_manager::slots::DEFAULT_FEE_TOKEN.into(),
                initial_token.into_word(),
            );

        genesis.timestamp = match self {
            Self::T16 => initial_tempo_header.inner.timestamp,
        };

        let chain_spec = TempoChainSpec::try_from_genesis(genesis)
            .expect("genesis snapshots carry no zone verifier policy");
        CanonicalGenesis {
            header: chain_spec.genesis_header().clone(),
            genesis: chain_spec.genesis().clone(),
        }
    }

    /// Returns the profile's snapshot: genesis JSON without the three Zone-specific slots.
    fn snapshot(self) -> &'static str {
        match self {
            Self::T16 => T16_SNAPSHOT,
        }
    }
}

/// A Zone's canonical block 0.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CanonicalGenesis {
    /// Genesis state and header inputs, as written to `genesis.json`.
    pub genesis: Genesis,
    /// Block 0 header derived from [`Self::genesis`].
    pub header: TempoHeader,
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy_primitives::{B64, B256, Bytes, address, b256};
    use std::collections::BTreeSet;
    use tempo_chainspec::spec::{DEV, MODERATO, TEMPO_T0_BASE_FEE};
    use tempo_contracts::{
        ARACHNID_CREATE2_FACTORY_ADDRESS, CREATEX_ADDRESS, SAFE_DEPLOYER_ADDRESS,
        precompiles::{
            ACCOUNT_KEYCHAIN_ADDRESS, NONCE_PRECOMPILE_ADDRESS, PATH_USD_ADDRESS,
            RECEIVE_POLICY_GUARD_ADDRESS, STABLECOIN_DEX_ADDRESS, STORAGE_CREDITS_ADDRESS,
            TIP403_REGISTRY_ADDRESS,
        },
    };
    use test_case::test_case;
    use zone_chainspec::ZoneChainSpec;
    use zone_primitives::constants::{ZONE_INBOX_ADDRESS, ZONE_OUTBOX_ADDRESS, zone_chain_id};

    const INITIAL_TOKEN: Address = address!("0x20c0000000000000000000000000000000001234");

    /// Returns a fixed `H_init` whose timestamp has a non-zero millisecond remainder.
    fn initial_tempo_header() -> TempoHeader {
        TempoHeader {
            inner: alloy_consensus::Header {
                parent_hash: B256::repeat_byte(0x11),
                number: 41,
                timestamp: 1_800_000_123,
                ..Default::default()
            },
            timestamp_millis_part: 456,
            ..Default::default()
        }
    }

    #[test]
    fn t16_genesis_hash_is_pinned() {
        let genesis = GenesisProfile::T16.canonical_genesis(&initial_tempo_header(), INITIAL_TOKEN);
        assert_eq!(
            genesis.header.hash_slow(),
            b256!("0x07b8f1d702213fee48c6300c46d1c9ccbbec03a36d3b4d7a0a3bd8ba7a8a73c9")
        );
    }

    #[test_case(TempoHardfork::Genesis => &[] as &[GenesisProfile])]
    #[test_case(TempoHardfork::T15 => &[] as &[GenesisProfile])]
    #[test_case(TempoHardfork::T16 => &[GenesisProfile::T16] as &[GenesisProfile])]
    fn allowed_profiles(fork: TempoHardfork) -> &'static [GenesisProfile] {
        GenesisProfile::allowed(fork)
    }

    #[test]
    fn t16_genesis_patches_the_snapshot_with_the_anchor_and_token() {
        let anchor = initial_tempo_header();
        let CanonicalGenesis { genesis, header } =
            GenesisProfile::T16.canonical_genesis(&anchor, INITIAL_TOKEN);

        let mut snapshot: Genesis = serde_json::from_str(T16_SNAPSHOT).unwrap();
        for (address, slot, value) in [
            (
                TEMPO_STATE_ADDRESS,
                tempo_state::slots::TEMPO_BLOCK_HASH,
                anchor.hash_slow(),
            ),
            (
                TEMPO_STATE_ADDRESS,
                tempo_state::slots::TEMPO_BLOCK_NUMBER,
                U256::from(41).into(),
            ),
            (
                ZONE_FEE_MANAGER_ADDRESS,
                zone_fee_manager::slots::DEFAULT_FEE_TOKEN,
                INITIAL_TOKEN.into_word(),
            ),
        ] {
            let storage = snapshot
                .alloc
                .get_mut(&address)
                .unwrap()
                .storage
                .get_or_insert_default();
            assert_eq!(storage.insert(slot.into(), value), None, "{address} {slot}");
        }
        snapshot.timestamp = anchor.inner.timestamp;
        assert_eq!(genesis, snapshot);

        assert_eq!(header.inner.number, 0);
        assert_eq!(header.inner.parent_hash, B256::ZERO);
        assert_eq!(header.inner.timestamp, 1_800_000_123);
        // Inherited from the chain-spec code: the anchor's own millisecond part is not copied.
        assert_eq!(header.timestamp_millis_part, 123);
        assert_eq!(header.inner.gas_limit, 30_000_000);
        assert_eq!(header.inner.base_fee_per_gas, Some(TEMPO_T0_BASE_FEE));
        assert_eq!(header.inner.nonce, B64::from(0x42_u64));
        assert_eq!(
            header.inner.extra_data,
            Bytes::from_static(b"tempo-zone-genesis")
        );
        assert_eq!(header.inner.beneficiary, Address::ZERO);
        assert_eq!(header.inner.mix_hash, B256::ZERO);
        assert_eq!(header.inner.difficulty, U256::ZERO);
        assert_eq!(header.general_gas_limit, 0);
        assert_eq!(header.shared_gas_limit, 0);
        assert_eq!(header.consensus_context, None);
    }

    #[test_case(&DEV)]
    #[test_case(&MODERATO)]
    fn zone_node_derives_the_same_header(parent: &TempoChainSpec) {
        let CanonicalGenesis {
            mut genesis,
            header,
        } = GenesisProfile::T16.canonical_genesis(&initial_tempo_header(), INITIAL_TOKEN);
        genesis.config.chain_id = zone_chain_id(parent.chain_id(), 1).unwrap();

        let zone = ZoneChainSpec::from_genesis(genesis).unwrap();
        assert_eq!(zone.genesis_header(), &header);
    }

    #[test]
    fn t16_snapshot_holds_the_tip_account_set_without_zone_specific_slots() {
        let snapshot: Genesis = serde_json::from_str(T16_SNAPSHOT).unwrap();
        assert_eq!(
            snapshot.alloc.keys().copied().collect::<BTreeSet<_>>(),
            BTreeSet::from([
                Address::ZERO,
                TIP403_REGISTRY_ADDRESS,
                PATH_USD_ADDRESS,
                ZONE_FEE_MANAGER_ADDRESS,
                STABLECOIN_DEX_ADDRESS,
                NONCE_PRECOMPILE_ADDRESS,
                ACCOUNT_KEYCHAIN_ADDRESS,
                RECEIVE_POLICY_GUARD_ADDRESS,
                STORAGE_CREDITS_ADDRESS,
                TEMPO_STATE_ADDRESS,
                ZONE_INBOX_ADDRESS,
                ZONE_OUTBOX_ADDRESS,
                CREATEX_ADDRESS,
                SAFE_DEPLOYER_ADDRESS,
                ARACHNID_CREATE2_FACTORY_ADDRESS,
            ])
        );
        assert!(
            snapshot
                .alloc
                .values()
                .all(|account| account.balance.is_zero())
        );
        assert_eq!(snapshot.alloc[&Address::ZERO].nonce, Some(1));

        for (address, slot) in [
            (TEMPO_STATE_ADDRESS, tempo_state::slots::TEMPO_BLOCK_HASH),
            (TEMPO_STATE_ADDRESS, tempo_state::slots::TEMPO_BLOCK_NUMBER),
            (
                ZONE_FEE_MANAGER_ADDRESS,
                zone_fee_manager::slots::DEFAULT_FEE_TOKEN,
            ),
        ] {
            let storage = snapshot.alloc[&address].storage.clone().unwrap_or_default();
            assert!(!storage.contains_key(&B256::from(slot)), "{address} {slot}");
        }
    }
}
