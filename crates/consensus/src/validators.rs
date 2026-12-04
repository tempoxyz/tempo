use std::{
    collections::HashMap,
    net::{IpAddr, SocketAddr},
    sync::Arc,
};

use alloy_consensus::BlockHeader;
use alloy_primitives::{Address, B256};
use commonware_codec::DecodeExt as _;
use commonware_cryptography::{
    ed25519::PublicKey,
    ml_dsa::{self, MlDsa65},
};
use commonware_p2p::Ingress;
use commonware_utils::{TryFromIterator, ordered};
use eyre::{OptionExt as _, WrapErr as _, eyre};
use reth_ethereum::chainspec::EthChainSpec as _;
use reth_evm::{ConfigureEvm as _, database::StateProviderDatabase};
use reth_provider::{
    BlockHashReader as _, BlockNumReader as _, EvmStateProviderBox, HeaderProvider as _,
    StateProvider as _, StateProviderFactory as _,
};
use tempo_node::{TempoFullNode, evm::TempoEvm};
use tempo_precompiles::{
    storage::StorageCtx,
    validator_config_v2::{IValidatorConfigV2, ValidatorConfigV2},
    validator_config_v3::{IValidatorConfigV3, ValidatorConfigV3},
};
use tempo_primitives::TempoHeader;

use tracing::{Level, debug, instrument, warn};

use crate::utils::public_key_to_b256;

/// Minimal execution-node interface needed to read validator config state.
///
/// Production code uses [`TempoFullNode`]. This trait exists so unit tests can
/// use a mock that only provides a historical state provider and an EVM
/// configured for the corresponding block, while still exercising the same
/// validator config reader used in production.
pub(crate) trait ExecutionNode {
    fn header(&self, block_hash: B256) -> eyre::Result<TempoHeader>;

    fn state_by_block_hash(&self, block_hash: B256) -> eyre::Result<EvmStateProviderBox>;

    fn evm_for_block(
        &self,
        db: StateProviderDatabase<EvmStateProviderBox>,
        header: &TempoHeader,
    ) -> eyre::Result<TempoEvm<'static>>;
}

impl ExecutionNode for TempoFullNode {
    fn header(&self, block_hash: B256) -> eyre::Result<TempoHeader> {
        self.provider
            .header(block_hash)
            .map_err(eyre::Report::new)
            .and_then(|maybe| maybe.ok_or_eyre("execution layer returned empty header"))
    }

    fn state_by_block_hash(&self, block_hash: B256) -> eyre::Result<EvmStateProviderBox> {
        let provider = self
            .provider
            .state_by_block_hash(block_hash)
            .map_err(eyre::Report::new)?;
        Ok(Box::new(provider.into_evm_state_provider()))
    }

    fn evm_for_block(
        &self,
        db: StateProviderDatabase<EvmStateProviderBox>,
        header: &TempoHeader,
    ) -> eyre::Result<TempoEvm<'static>> {
        self.evm_config
            .evm_for_block(db, header)
            .map_err(eyre::Report::new)
    }
}

impl<N> ExecutionNode for &N
where
    N: ExecutionNode,
{
    fn header(&self, block_hash: B256) -> eyre::Result<TempoHeader> {
        (*self).header(block_hash)
    }

    fn state_by_block_hash(&self, block_hash: B256) -> eyre::Result<EvmStateProviderBox> {
        (*self).state_by_block_hash(block_hash)
    }

    fn evm_for_block(
        &self,
        db: StateProviderDatabase<EvmStateProviderBox>,
        header: &TempoHeader,
    ) -> eyre::Result<TempoEvm<'static>> {
        (*self).evm_for_block(db, header)
    }
}

/// Returns the validators that are `active` in the validator config v2
/// contract, with their p2p addresses. Entries that fail to decode are
/// skipped.
pub(crate) fn read_active_peers(
    config: &ValidatorConfigV2,
) -> eyre::Result<ordered::Map<PublicKey, commonware_p2p::Address>> {
    let mut all = HashMap::new();
    for raw in config
        .get_active_validators()
        .wrap_err("failed getting active validator set")?
    {
        if let Ok(decoded) = DecodedValidatorV2::decode_from_contract(raw)
            && all
                .insert(decoded.public_key.clone(), decoded.to_p2p_address())
                .is_some()
        {
            warn!(
                duplicate = %decoded.public_key,
                "found duplicate public keys",
            );
        }
    }
    debug!(active_validators = ?all, "read active validators from contract");
    Ok(ordered::Map::try_from_iter(all).expect("hashmaps don't contain duplicates"))
}

/// Returns the validators that are active in the ValidatorConfigV3 contract
/// with both their p2p addresses and ML-DSA-65 public keys.
pub(crate) fn read_active_peers_v3(
    config: &ValidatorConfigV3,
) -> eyre::Result<ordered::Map<PublicKey, (commonware_p2p::Address, ml_dsa::PublicKey<MlDsa65>)>> {
    let mut all = HashMap::new();
    for raw in config
        .get_active_validators()
        .wrap_err("failed getting active validator set from ValidatorConfigV3")?
    {
        if let Ok(decoded) = DecodedValidatorV3::decode_from_contract(raw)
            && all
                .insert(
                    decoded.public_key.clone(),
                    (decoded.to_p2p_address(), decoded.ml_dsa_public_key.clone()),
                )
                .is_some()
        {
            warn!(
                duplicate = %decoded.public_key,
                "found duplicate public keys in ValidatorConfigV3",
            );
        }
    }
    debug!(
        active_validators = all.len(),
        "read active validators from ValidatorConfigV3"
    );
    Ok(ordered::Map::try_from_iter(all).expect("hashmaps don't contain duplicates"))
}

/// Resolves the ordered BiMap of Ed25519 identity to ML-DSA-65 public keys for
/// players by looking each validator up in ValidatorConfigV3.
///
/// Works for both active and historical/deactivated validators because
/// ValidatorConfigV3 is append-only and never overwrites pubkey_to_index.
pub(crate) fn read_pq_participants(
    config: &ValidatorConfigV3,
    players: &ordered::Set<PublicKey>,
) -> eyre::Result<ordered::BiMap<PublicKey, ml_dsa::PublicKey<MlDsa65>>> {
    let pairs = players
        .iter()
        .map(|pk| {
            let raw = config
                .validator_by_public_key(public_key_to_b256(pk))
                .map_err(eyre::Report::new)
                .wrap_err_with(|| format!("validator {pk} not found in ValidatorConfigV3"))?;
            let ml_pk = ml_dsa::PublicKey::<MlDsa65>::decode(commonware_codec::Copying(
                raw.mlDsaPublicKey.as_ref(),
            ))
            .wrap_err_with(|| {
                format!("invalid ML-DSA-65 public key for validator {pk} in ValidatorConfigV3")
            })?;
            Ok((pk.clone(), ml_pk))
        })
        .collect::<eyre::Result<Vec<_>>>()?;
    ordered::BiMap::try_from_iter(pairs)
        .wrap_err("duplicate Ed25519 or ML-DSA-65 validator public key in ValidatorConfigV3")
}

/// Resolves validator ML-DSA-65 public keys from on-chain ValidatorConfigV3 state.
#[derive(Clone)]
pub(crate) struct PqKeyProvider {
    resolve_latest: Arc<
        dyn Fn(
                &ordered::Set<PublicKey>,
            ) -> eyre::Result<ordered::BiMap<PublicKey, ml_dsa::PublicKey<MlDsa65>>>
            + Send
            + Sync,
    >,
    resolve_at_hash: Arc<
        dyn Fn(
                B256,
                &ordered::Set<PublicKey>,
            ) -> eyre::Result<ordered::BiMap<PublicKey, ml_dsa::PublicKey<MlDsa65>>>
            + Send
            + Sync,
    >,
}

impl PqKeyProvider {
    /// Creates a provider backed by ValidatorConfigV3 in node execution state.
    pub(crate) fn from_node(node: Arc<TempoFullNode>) -> Self {
        let node_latest = node.clone();
        let resolve_latest = Arc::new(move |players: &ordered::Set<PublicKey>| {
            let height = node_latest
                .provider
                .last_block_number()
                .map_err(eyre::Report::new)
                .wrap_err("failed reading last block number")?;
            let block_hash = node_latest
                .provider
                .block_hash(height)
                .map_err(eyre::Report::new)
                .wrap_err_with(|| format!("failed reading block hash at height {height}"))?
                .unwrap_or_else(|| node_latest.chain_spec().genesis_hash());
            let (_, _, participants) = read_validator_config_at_block_hash(
                node_latest.as_ref(),
                block_hash,
                |config: &ValidatorConfigV3| read_pq_participants(config, players),
            )?;
            Ok(participants)
        });
        let resolve_at_hash =
            Arc::new(move |block_hash: B256, players: &ordered::Set<PublicKey>| {
                let (_, _, participants) = read_validator_config_at_block_hash(
                    node.as_ref(),
                    block_hash,
                    |config: &ValidatorConfigV3| read_pq_participants(config, players),
                )?;
                Ok(participants)
            });
        Self {
            resolve_latest,
            resolve_at_hash,
        }
    }

    /// Creates a provider backed by an in-memory map (for unit tests).
    #[cfg(test)]
    pub(crate) fn from_map(keys: ordered::BiMap<PublicKey, ml_dsa::PublicKey<MlDsa65>>) -> Self {
        let keys = Arc::new(keys);
        let keys_at = keys.clone();
        Self {
            resolve_latest: Arc::new(move |players| resolve_from_map(&keys, players)),
            resolve_at_hash: Arc::new(move |_, players| resolve_from_map(&keys_at, players)),
        }
    }

    /// Creates a provider that always fails when no execution state is attached.
    pub(crate) fn empty() -> Self {
        Self {
            resolve_latest: Arc::new(|_| {
                Err(eyre!("no ValidatorConfigV3 key provider configured"))
            }),
            resolve_at_hash: Arc::new(|_, _| {
                Err(eyre!("no ValidatorConfigV3 key provider configured"))
            }),
        }
    }

    /// Resolves ML-DSA-65 public keys for players against the latest execution state.
    pub(crate) fn resolve(
        &self,
        players: &ordered::Set<PublicKey>,
    ) -> eyre::Result<ordered::BiMap<PublicKey, ml_dsa::PublicKey<MlDsa65>>> {
        (self.resolve_latest)(players)
    }

    /// Resolves ML-DSA-65 public keys for players at block_hash, falling back to latest state.
    pub(crate) fn resolve_at_hash(
        &self,
        block_hash: B256,
        players: &ordered::Set<PublicKey>,
    ) -> eyre::Result<ordered::BiMap<PublicKey, ml_dsa::PublicKey<MlDsa65>>> {
        (self.resolve_at_hash)(block_hash, players).or_else(|_| (self.resolve_latest)(players))
    }
}

#[cfg(test)]
fn resolve_from_map(
    keys: &ordered::BiMap<PublicKey, ml_dsa::PublicKey<MlDsa65>>,
    players: &ordered::Set<PublicKey>,
) -> eyre::Result<ordered::BiMap<PublicKey, ml_dsa::PublicKey<MlDsa65>>> {
    let pairs = players
        .iter()
        .map(|pk| {
            let ml_pk = keys
                .get_value(pk)
                .ok_or_eyre(format!("missing ML-DSA-65 public key for {pk}"))?;
            Ok((pk.clone(), ml_pk.clone()))
        })
        .collect::<eyre::Result<Vec<_>>>()?;
    ordered::BiMap::try_from_iter(pairs).wrap_err("duplicate validator key in test map")
}

/// Reads the validator state at the given block hash.
///
/// Note that `block_hash` must be a block hash of a canonical block.
#[instrument(skip_all, fields(%block_hash), err(Display))]
pub(crate) fn read_validator_config_at_block_hash<C, T>(
    node: impl ExecutionNode,
    block_hash: B256,
    read_fn: impl FnOnce(&C) -> eyre::Result<T>,
) -> eyre::Result<(u64, B256, T)>
where
    C: Default,
{
    let header = node
        .header(block_hash)
        .wrap_err_with(|| format!("failed reading block with hash `{block_hash}`"))?;

    debug!(height = header.number(), "header found");

    let state = node.state_by_block_hash(block_hash).wrap_err_with(|| {
        format!("failed to get state from node provider for hash `{block_hash}`")
    })?;
    let res = read_validator_config_with_state(node, state, &header, read_fn)?;
    Ok((header.number(), block_hash, res))
}

/// Reads the validator state from `state`, which must be the post-state of
/// the block with `header`.
pub(crate) fn read_validator_config_with_state<C, T>(
    node: impl ExecutionNode,
    state: EvmStateProviderBox,
    header: &TempoHeader,
    read_fn: impl FnOnce(&C) -> eyre::Result<T>,
) -> eyre::Result<T>
where
    C: Default,
{
    let db = StateProviderDatabase::new(state);
    let mut evm = node
        .evm_for_block(db, header)
        .wrap_err("failed instantiating evm for block")?;
    let res = StorageCtx::enter_evm(&mut evm, || read_fn(&C::default()))?;
    Ok(res)
}

/// An entry in the validator config v2 contract with all its fields decoded
/// into Rust types.
pub(crate) struct DecodedValidatorV2 {
    public_key: PublicKey,
    ingress: SocketAddr,
    egress: IpAddr,
    added_at_height: u64,
    deleted_at_height: u64,
    index: u64,
    address: Address,
}

impl DecodedValidatorV2 {
    #[instrument(ret(Display, level = Level::DEBUG), err(level = Level::WARN))]
    pub(crate) fn decode_from_contract(
        IValidatorConfigV2::Validator {
            publicKey,
            validatorAddress: address,
            ingress,
            egress,
            index,
            addedAtHeight: added_at_height,
            deactivatedAtHeight: deleted_at_height,
            ..
        }: IValidatorConfigV2::Validator,
    ) -> eyre::Result<Self> {
        let public_key = PublicKey::decode(commonware_codec::Copying(publicKey.as_ref()))
            .wrap_err("failed decoding publicKey field as ed25519 public key")?;
        let ingress = ingress.parse().wrap_err("ingress was not valid")?;
        let egress = egress.parse().wrap_err("egress was not valid")?;
        Ok(Self {
            public_key,
            ingress,
            egress,
            added_at_height,
            deleted_at_height,
            index,
            address,
        })
    }

    #[allow(dead_code)]
    pub(crate) fn public_key(&self) -> &PublicKey {
        &self.public_key
    }

    pub(crate) fn to_p2p_address(&self) -> commonware_p2p::Address {
        // NOTE: commonware takes egress as socket address but only uses the IP part.
        // So setting port to 0 is ok.
        commonware_p2p::Address::Asymmetric {
            ingress: Ingress::Socket(self.ingress),
            egress: SocketAddr::from((self.egress, 0)),
        }
    }
}
impl std::fmt::Display for DecodedValidatorV2 {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_fmt(format_args!(
            "public key = `{}`, ingress = `{}`, egress = `{}`, added_at_height: `{}`, deleted_at_height = `{}`, index = `{}`, address = `{}`",
            self.public_key,
            self.ingress,
            self.egress,
            self.added_at_height,
            self.deleted_at_height,
            self.index,
            self.address
        ))
    }
}

/// An entry in the ValidatorConfigV3 contract with all its fields decoded into Rust types.
pub(crate) struct DecodedValidatorV3 {
    public_key: PublicKey,
    ml_dsa_public_key: ml_dsa::PublicKey<MlDsa65>,
    ingress: SocketAddr,
    egress: IpAddr,
    added_at_height: u64,
    deleted_at_height: u64,
    index: u64,
    address: Address,
}

impl DecodedValidatorV3 {
    #[instrument(ret(Display, level = Level::DEBUG), err(level = Level::WARN))]
    pub(crate) fn decode_from_contract(
        IValidatorConfigV3::Validator {
            publicKey,
            mlDsaPublicKey,
            validatorAddress: address,
            ingress,
            egress,
            index,
            addedAtHeight: added_at_height,
            deactivatedAtHeight: deleted_at_height,
            ..
        }: IValidatorConfigV3::Validator,
    ) -> eyre::Result<Self> {
        let public_key = PublicKey::decode(commonware_codec::Copying(publicKey.as_ref()))
            .wrap_err("failed decoding publicKey field as ed25519 public key")?;
        let ml_dsa_public_key = ml_dsa::PublicKey::<MlDsa65>::decode(commonware_codec::Copying(
            mlDsaPublicKey.as_ref(),
        ))
        .wrap_err("failed decoding mlDsaPublicKey field as ML-DSA-65 public key")?;
        let ingress = ingress.parse().wrap_err("ingress was not valid")?;
        let egress = egress.parse().wrap_err("egress was not valid")?;
        Ok(Self {
            public_key,
            ml_dsa_public_key,
            ingress,
            egress,
            added_at_height,
            deleted_at_height,
            index,
            address,
        })
    }

    pub(crate) fn public_key(&self) -> &PublicKey {
        &self.public_key
    }

    pub(crate) fn ml_dsa_public_key(&self) -> &ml_dsa::PublicKey<MlDsa65> {
        &self.ml_dsa_public_key
    }

    pub(crate) fn to_p2p_address(&self) -> commonware_p2p::Address {
        commonware_p2p::Address::Asymmetric {
            ingress: Ingress::Socket(self.ingress),
            egress: SocketAddr::from((self.egress, 0)),
        }
    }
}

impl std::fmt::Display for DecodedValidatorV3 {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_fmt(format_args!(
            "public key = {}, ml_dsa_public_key = {}, ingress = {}, egress = {}, added_at_height: {}, deleted_at_height = {}, index = {}, address = {}",
            self.public_key,
            self.ml_dsa_public_key,
            self.ingress,
            self.egress,
            self.added_at_height,
            self.deleted_at_height,
            self.index,
            self.address
        ))
    }
}
