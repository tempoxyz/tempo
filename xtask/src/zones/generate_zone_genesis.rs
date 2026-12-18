use alloy::{
    consensus::BlockHeader as _,
    genesis::{Genesis, GenesisAccount},
    primitives::{Address, B256, Bytes, U256, address, keccak256},
    providers::{Provider, ProviderBuilder},
};
use alloy_eips::BlockNumberOrTag;
use alloy_rpc_types_eth::BlockId;
use evm2::{bytecode::Bytecode, evm::AccountInfo};
use eyre::{OptionExt as _, WrapErr as _, ensure, eyre};
use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
    time::Duration,
};
use tempo_alloy::TempoNetwork;
use tempo_chainspec::{
    cli::TempoHardforkArgs,
    hardfork::TempoHardfork,
    spec::TEMPO_T0_BASE_FEE,
    zone_verifier::{self, PcrPolicy},
};
use tempo_contracts::{
    CREATEX_ADDRESS, SAFE_DEPLOYER_ADDRESS,
    contracts::{CreateX, SafeDeployer},
    zones::{
        TEMPO_STATE_ADDRESS, ZONE_FACTORY_ADDRESS, ZONE_INBOX_ADDRESS, ZONE_OUTBOX_ADDRESS,
        ZonePortal,
    },
};
use tempo_evm::genesis::{
    GenesisEvm, create_genesis_evm, deploy_arachnid_create2_factory, ethereum_chain_config,
    genesis_account, genesis_evm_env, predeployed_contract, with_genesis_storage,
};
use tempo_precompiles::{
    PATH_USD_ADDRESS, TIP20_FACTORY_ADDRESS,
    account_keychain::AccountKeychain,
    nonce::NonceManager,
    receive_policy_guard::ReceivePolicyGuard,
    stablecoin_dex::StablecoinDEX,
    storage_credits::StorageCredits,
    tip20::{ISSUER_ROLE, ITIP20, TIP20Token},
    tip20_factory::TIP20Factory,
    tip403_registry::TIP403Registry,
    zone_factory::portal_address,
};
use tempo_primitives::TempoHeader;
use zone_evm::genesis::GenesisProfile;
use zone_precompiles::{
    TempoState as NativeTempoState, ZoneFeeManager, ZoneInbox as NativeZoneInbox,
    ZoneOutbox as NativeZoneOutbox,
};
use zone_primitives::constants::{decode_l1_chain_id, decode_zone_chain_id};
use zone_sequencer::{ZONE_CREATION_PROOFS_FILE_NAME, ZoneCreationProofs};

use crate::{
    genesis_forks::{ResolvedForks, resolve_l1_forks},
    zone_utils::find_zone_deployment_block,
};

const DEPLOYER: Address = address!("0xdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef");
const DEFAULT_GAS_LIMIT: u64 = 30_000_000;

#[derive(Debug, clap::Parser)]
pub(crate) struct GenerateZoneGenesis {
    #[arg(short, long)]
    pub(crate) output: PathBuf,

    #[arg(long)]
    pub(crate) chain_id: u64,

    /// Genesis base fee per gas [default: `TEMPO_T0_BASE_FEE`]. Rejected for portals created from
    /// T16, whose genesis is canonical.
    #[arg(long)]
    pub(crate) base_fee_per_gas: Option<u128>,

    /// Genesis block gas limit [default: 30000000]. Rejected for portals created from T16.
    #[arg(long)]
    pub(crate) gas_limit: Option<u64>,

    /// Existing ZonePortal used to derive the pre-creation genesis anchor.
    #[arg(
        long,
        requires = "l1_rpc_url",
        conflicts_with = "tempo_genesis_header_rlp"
    )]
    pub(crate) tempo_portal: Option<Address>,

    /// ZoneFactory that created `--tempo-portal`, used to find its ZoneCreated event.
    #[arg(long, env = "ZONE_FACTORY", default_value_t = ZONE_FACTORY_ADDRESS)]
    pub(crate) zone_factory: Address,

    /// Tempo L1 RPC URL used to inherit fork activations and optionally derive the anchor.
    #[arg(long, required_unless_present = "hardfork")]
    pub(crate) l1_rpc_url: Option<String>,

    /// Canonical fee token used when a zone transaction omits `fee_token` [default: pathUSD].
    /// Rejected for portals created from T16, which use the portal's initial token.
    #[arg(long)]
    pub(crate) default_fee_token: Option<Address>,

    /// RLP-encoded Tempo genesis header. When omitted, `--tempo-portal` derives its pre-creation
    /// anchor from L1; otherwise the development genesis uses `TempoHeader::default()`.
    /// The anchor timestamp determines the genesis timestamp and initialization fork.
    #[arg(long)]
    pub(crate) tempo_genesis_header_rlp: Option<String>,

    #[arg(long)]
    pub(crate) admin: Address,

    #[arg(long)]
    pub(crate) sequencer: Option<Address>,

    /// Include CreateX factory in genesis.
    #[arg(long)]
    pub(crate) with_createx: bool,

    /// Include Safe Singleton Factory in genesis.
    #[arg(long)]
    pub(crate) with_safe_deployer: bool,

    /// Include Arachnid CREATE2 factory in genesis.
    #[arg(long)]
    pub(crate) with_create2_factory: bool,

    /// Saved Tempo headers and portal proofs around the creation of a portal created from T16, as
    /// written next to `genesis.json`. Builds its canonical genesis without fetching the proofs,
    /// which Tempo RPCs serve only for recent blocks. The RPC still supplies the fork schedule.
    #[arg(
        long,
        value_name = "PATH",
        requires = "l1_rpc_url",
        conflicts_with_all = ["tempo_portal", "tempo_genesis_header_rlp"]
    )]
    pub(crate) creation_proofs: Option<PathBuf>,

    /// Parent L1 genesis whose `zoneVerifier` PCRs the zone copies, so its sequencer authenticates
    /// the provers the L1 accepts. Omit it when the L1 uses the compiled-in PCRs.
    #[arg(long, value_name = "PATH")]
    pub(crate) l1_genesis: Option<PathBuf>,

    #[command(flatten)]
    pub(crate) forks: TempoHardforkArgs,
}

impl GenerateZoneGenesis {
    pub(crate) async fn run(self) -> eyre::Result<()> {
        let builder = ProviderBuilder::new_with_network::<TempoNetwork>();
        let provider = match &self.l1_rpc_url {
            Some(url) => Some(builder.connect(url).await?),
            None => None,
        };
        let forks = if let Some(provider) = &provider {
            resolve_l1_forks(provider, &self.forks).await?
        } else {
            ResolvedForks::offline(&self.forks)?
        };
        self.validate(&forks)?;
        let source = match (
            &self.creation_proofs,
            &self.tempo_genesis_header_rlp,
            self.tempo_portal,
            provider.as_ref(),
        ) {
            (Some(path), None, None, Some(provider)) => {
                let creation_proofs = ZoneCreationProofs::load(path)?;
                creation_proofs.ensure_finalized(provider).await?;
                GenesisSource::Canonical(Box::new(creation_proofs))
            }
            (None, header_rlp, None, provider) => {
                if let Some(provider) = provider {
                    let (_, zone_id) = decode_zone_chain_id(self.chain_id)?;
                    ensure_setup_genesis_allowed(provider, &forks, self.zone_factory, zone_id)
                        .await?;
                }
                let header_rlp = match header_rlp {
                    Some(header_rlp) => {
                        const_hex::decode(header_rlp).wrap_err("failed to decode hex string")?
                    }
                    None => alloy_rlp::encode(TempoHeader::default()),
                };
                GenesisSource::Setup { header_rlp }
            }
            (None, None, Some(portal), Some(provider)) => {
                let anchor =
                    finalized_pre_creation_anchor(provider, self.zone_factory, portal, None)
                        .await?;
                let (_, zone_id) = decode_zone_chain_id(self.chain_id)?;
                genesis_source(provider, &forks, zone_id, anchor.block_number, anchor.rlp).await?
            }
            _ => unreachable!("clap validates genesis anchor arguments"),
        };
        self.generate(forks, source).await
    }

    fn validate(&self, forks: &ResolvedForks) -> eyre::Result<()> {
        if self.admin.is_zero() {
            return Err(eyre!("--admin must not be the zero address"));
        }
        forks.validate_chain_id(self.chain_id)
    }

    /// Writes `genesis.json` for `source` into `self.output`, and next to it the creation proofs
    /// of a canonical genesis.
    pub(crate) async fn generate(
        self,
        forks: ResolvedForks,
        source: GenesisSource,
    ) -> eyre::Result<()> {
        self.validate(&forks)?;
        let mut genesis = match &source {
            GenesisSource::Setup { header_rlp } => self.setup_genesis(&forks, header_rlp)?,
            GenesisSource::Canonical(creation_proofs) => {
                self.canonical_genesis(&forks, creation_proofs)?
            }
        };
        forks.write_to(&mut genesis.config);
        if let Some(path) = &self.l1_genesis {
            let parent_chain_id = decode_l1_chain_id(self.chain_id)?;
            let pcrs = l1_zone_verifier(path, parent_chain_id)?;
            PcrPolicy::for_chain(&pcrs, parent_chain_id, |fork| forks.is_scheduled(fork))
                .wrap_err("invalid L1 zoneVerifier PCRs")?;
            genesis
                .config
                .extra_fields
                .insert(zone_verifier::GENESIS_KEY.to_owned(), pcrs);
        }

        let genesis_json =
            serde_json::to_value(&genesis).wrap_err("failed encoding genesis as JSON")?;
        let mut json = serde_json::to_string_pretty(&genesis_json)
            .wrap_err("failed encoding genesis as JSON")?;
        json.push('\n');

        std::fs::create_dir_all(&self.output).wrap_err_with(|| {
            format!(
                "failed to create directory and parents for `{}`",
                self.output.display()
            )
        })?;
        let genesis_dst = self.output.join("genesis.json");
        std::fs::write(&genesis_dst, json).wrap_err_with(|| {
            format!("failed writing genesis to file `{}`", genesis_dst.display())
        })?;

        println!("Zone genesis written to {}", genesis_dst.display());

        if let GenesisSource::Canonical(creation_proofs) = &source {
            let proofs_dst = self.output.join(ZONE_CREATION_PROOFS_FILE_NAME);
            creation_proofs.save(&proofs_dst)?;
            println!(
                "Zone creation proofs written to {}; keep them until batch 1 settles",
                proofs_dst.display()
            );
        }

        Ok(())
    }

    /// Returns the canonical genesis of the portal `creation_proofs` prove, with `self.chain_id`.
    /// Fails if the proofs are invalid, the portal was created before T16, or any option that
    /// would change the genesis is set.
    fn canonical_genesis(
        &self,
        forks: &ResolvedForks,
        creation_proofs: &ZoneCreationProofs,
    ) -> eyre::Result<Genesis> {
        ensure_canonical_genesis_options(&[
            ("--base-fee-per-gas", self.base_fee_per_gas.is_some()),
            ("--gas-limit", self.gas_limit.is_some()),
            ("--default-fee-token", self.default_fee_token.is_some()),
            ("--with-createx", self.with_createx),
            ("--with-safe-deployer", self.with_safe_deployer),
            ("--with-create2-factory", self.with_create2_factory),
        ])?;
        let (_, zone_id) = decode_zone_chain_id(self.chain_id)?;
        let initial_token = creation_proofs
            .verify(zone_id)
            .wrap_err("invalid Zone creation proofs")?;
        let creation_fork = forks.hardfork_at(creation_proofs.creation_tempo_header.timestamp())?;
        ensure!(
            creation_fork.is_t16(),
            "portal was created at {creation_fork}, before T16, so it has no canonical genesis"
        );
        // `GenesisProfile::allowed` is exactly `[T16]` from T16.
        debug_assert_eq!(
            GenesisProfile::allowed(creation_fork),
            [GenesisProfile::T16]
        );
        let mut genesis = GenesisProfile::T16
            .canonical_genesis(&creation_proofs.initial_tempo_header, initial_token)
            .genesis;
        genesis.config.chain_id = self.chain_id;
        Ok(genesis)
    }

    /// Runs the setup steps at the fork `forks` schedules at the anchor's timestamp, and returns
    /// the genesis they produce: state, header constants and the Ethereum chain config for
    /// `self.chain_id`, timestamped and anchored at the Tempo header `header_rlp`.
    pub(crate) fn setup_genesis(
        &self,
        forks: &ResolvedForks,
        header_rlp: &[u8],
    ) -> eyre::Result<Genesis> {
        let anchor: TempoHeader = alloy_rlp::decode_exact(header_rlp)
            .wrap_err("failed to decode Tempo genesis anchor header")?;
        let timestamp = anchor.timestamp();
        let gas_limit = self.gas_limit.unwrap_or(DEFAULT_GAS_LIMIT);
        let mut evm = setup_zone_evm(self.chain_id, gas_limit, forks, timestamp)?;

        evm.overlay_db_mut().insert_account_info(
            &DEPLOYER,
            AccountInfo {
                balance: U256::from(1_000_000_000_000_000_000_000u128),
                ..Default::default()
            },
        );

        // Initialize all precompiles and deploy standard contracts to match the
        // L1 genesis setup. The zone EVM uses the same TempoEvmFactory, so all
        // precompiles must be initialized for user transactions to work correctly.
        // Zones omit Permit2 and Multicall3, which T15 removes from existing zones.
        if self.with_create2_factory {
            deploy_arachnid_create2_factory(&mut evm);
        }

        with_genesis_storage(&mut evm, || {
            // Required for fee token transfer checks.
            println!("Initializing TIP403 registry");
            TIP403Registry::new().initialize()?;

            println!("Creating pathUSD fee token at {PATH_USD_ADDRESS}");
            create_path_usd_token()?;

            let default_fee_token = self.default_fee_token.unwrap_or(PATH_USD_ADDRESS);
            println!("Initializing fee manager with default fee token {default_fee_token}");
            ZoneFeeManager::new().initialize(default_fee_token)?;

            println!("Initializing stablecoin exchange");
            StablecoinDEX::new().initialize()?;

            println!("Initializing nonce manager");
            NonceManager::new().initialize()?;

            println!("Initializing account keychain");
            AccountKeychain::new().initialize()?;

            println!("Initializing TIP-1028 ReceivePolicyGuard");
            ReceivePolicyGuard::new().initialize()?;

            // TIP-1060 bookkeeping writes StorageCredits from the EVM handler even when no
            // transaction calls it. Keeping the account non-empty prevents EIP-161 from dropping
            // the sequential transition while the sparse-trie state hook observes its storage.
            println!("Initializing TIP-1060 StorageCredits");
            StorageCredits::new().initialize()?;

            println!("Initializing native TempoState at {TEMPO_STATE_ADDRESS}");
            NativeTempoState::new().initialize(header_rlp)?;

            println!("Initializing native ZoneInbox at {ZONE_INBOX_ADDRESS}");
            NativeZoneInbox::new().initialize()?;

            println!("Initializing native ZoneOutbox at {ZONE_OUTBOX_ADDRESS}");
            NativeZoneOutbox::new().initialize()
        })?;

        let db = evm.overlay_db();
        for (name, addr) in [
            ("TempoState", TEMPO_STATE_ADDRESS),
            ("ZoneInbox", ZONE_INBOX_ADDRESS),
            ("ZoneOutbox", ZONE_OUTBOX_ADDRESS),
        ] {
            let account = db
                .cache
                .accounts
                .get(&addr)
                .and_then(Option::as_ref)
                .ok_or_else(|| eyre!("{name} not found at {addr}"))?;
            let has_code = db
                .cache
                .contracts
                .get(&account.code_hash)
                .is_some_and(|c| !c.is_empty());
            if !has_code {
                return Err(eyre!("{name} has no code at {addr}"));
            }
        }

        let mut genesis_alloc: BTreeMap<Address, GenesisAccount> = db
            .cache
            .accounts
            .iter()
            .filter(|(addr, _)| **addr != DEPLOYER && **addr != TIP20_FACTORY_ADDRESS)
            .filter_map(|(address, account)| account.as_ref().map(|account| (address, account)))
            .map(|(address, account)| {
                let storage = db
                    .cache
                    .storage
                    .get(address)
                    .into_iter()
                    .flat_map(|storage| storage.slots.iter())
                    .map(|(key, val)| (*key, *val));
                let mut account_genesis = genesis_account(account, storage);
                account_genesis.code = db
                    .cache
                    .contracts
                    .get(&account.code_hash)
                    .map(Bytecode::original_bytes);
                (*address, account_genesis)
            })
            .collect();

        // Include Address::ZERO in genesis so it exists in the state trie.
        // System transactions use this address as the sender, and TIP-20 burn
        // transfers to it. Without a trie entry, the parallel state root task
        // (sparse trie) can diverge when this account is touched and then
        // cleared under EIP-161 state-clear rules.
        genesis_alloc.entry(Address::ZERO).or_default().nonce = Some(1);

        // Deploy standard utility contracts matching L1 genesis.
        for (address, code, enabled) in [
            (
                CREATEX_ADDRESS,
                &CreateX::DEPLOYED_BYTECODE,
                self.with_createx,
            ),
            (
                SAFE_DEPLOYER_ADDRESS,
                &SafeDeployer::DEPLOYED_BYTECODE,
                self.with_safe_deployer,
            ),
        ] {
            if enabled {
                genesis_alloc.insert(address, predeployed_contract(code));
            }
        }

        let mut genesis = Genesis::default()
            .with_timestamp(timestamp)
            .with_gas_limit(gas_limit)
            .with_base_fee(Some(
                self.base_fee_per_gas.unwrap_or(TEMPO_T0_BASE_FEE.into()),
            ))
            .with_nonce(0x42)
            .with_extra_data(Bytes::from_static(b"tempo-zone-genesis"));

        genesis.alloc = genesis_alloc;
        genesis.config = ethereum_chain_config(self.chain_id);
        Ok(genesis)
    }
}

/// What fixes a Zone's block 0.
pub(crate) enum GenesisSource {
    /// Run the setup steps anchored at this Tempo header: portals created before T16 and
    /// development Zones.
    Setup { header_rlp: Vec<u8> },
    /// The canonical genesis of a portal created from T16, derived from its creation proofs.
    Canonical(Box<ZoneCreationProofs>),
}

/// Fails on the first of `options`, `(flag, set)` pairs, that is set: options that change the
/// genesis don't apply to a portal created from T16, whose genesis is canonical.
pub(crate) fn ensure_canonical_genesis_options(options: &[(&str, bool)]) -> eyre::Result<()> {
    for &(flag, set) in options {
        ensure!(
            !set,
            "{flag} is not allowed: a portal created from T16 has a canonical genesis"
        );
    }
    Ok(())
}

/// Returns the genesis source of Zone `zone_id`, whose portal was created in the block after
/// the finalized pre-creation anchor `anchor_block_number` with RLP `anchor_rlp`. Fetches the
/// creation proofs if the portal was created from T16 by `forks`.
pub(crate) async fn genesis_source<P: Provider<TempoNetwork>>(
    provider: &P,
    forks: &ResolvedForks,
    zone_id: u32,
    anchor_block_number: u64,
    anchor_rlp: Vec<u8>,
) -> eyre::Result<GenesisSource> {
    if !creation_fork(provider, forks, anchor_block_number)
        .await?
        .is_t16()
    {
        return Ok(GenesisSource::Setup {
            header_rlp: anchor_rlp,
        });
    }
    let creation_proofs = ZoneCreationProofs::fetch(provider, zone_id, anchor_block_number)
        .await
        .wrap_err("failed to fetch Zone creation proofs")?;
    Ok(GenesisSource::Canonical(Box::new(creation_proofs)))
}

/// Returns the fork `forks` schedules at the Tempo block after `anchor_block_number`: the
/// creation fork of a portal created in that block.
async fn creation_fork<P: Provider<TempoNetwork>>(
    provider: &P,
    forks: &ResolvedForks,
    anchor_block_number: u64,
) -> eyre::Result<TempoHardfork> {
    let creation_block = anchor_block_number
        .checked_add(1)
        .ok_or_eyre("Tempo anchor block number overflows")?;
    let creation_timestamp = provider
        .get_header_by_number(creation_block.into())
        .await
        .wrap_err_with(|| format!("failed to fetch Tempo creation header {creation_block}"))?
        .ok_or_else(|| eyre!("Tempo creation header {creation_block} was not found"))?
        .timestamp();
    forks.hardfork_at(creation_timestamp)
}

/// Fails if the portal of Zone `zone_id` exists on Tempo and was created from T16 by `forks`:
/// the setup steps would write a genesis other than its canonical one, which can never settle.
async fn ensure_setup_genesis_allowed<P: Provider<TempoNetwork>>(
    provider: &P,
    forks: &ResolvedForks,
    factory: Address,
    zone_id: u32,
) -> eyre::Result<()> {
    let portal = portal_address(zone_id);
    if provider
        .get_code_at(portal)
        .await
        .wrap_err_with(|| format!("failed to fetch code for portal {portal}"))?
        .is_empty()
    {
        return Ok(());
    }
    let anchor = finalized_pre_creation_anchor(provider, factory, portal, None).await?;
    let creation_fork = creation_fork(provider, forks, anchor.block_number).await?;
    ensure!(
        !creation_fork.is_t16(),
        "portal {portal} of Zone {zone_id} was created at {creation_fork}, so its genesis is \
         canonical; use --tempo-portal {portal}, or --creation-proofs with its saved \
         {ZONE_CREATION_PROOFS_FILE_NAME}"
    );
    Ok(())
}

pub(crate) struct PreCreationAnchor {
    pub(crate) block_number: u64,
    pub(crate) hash: B256,
    pub(crate) rlp: Vec<u8>,
}

pub(crate) async fn finalized_pre_creation_anchor<P: Provider<TempoNetwork>>(
    provider: &P,
    factory: Address,
    portal: Address,
    expected_creation_block: Option<u64>,
) -> eyre::Result<PreCreationAnchor> {
    let finalized_header = provider
        .get_header_by_number(BlockNumberOrTag::Finalized)
        .await
        .wrap_err("failed to fetch finalized Tempo L1 block")?
        .ok_or_else(|| eyre!("Tempo L1 returned no finalized block"))?;
    let finalized_block = finalized_header.number();
    if let Some(expected) = expected_creation_block {
        ensure!(
            expected <= finalized_block,
            "ZonePortal creation block {expected} is not finalized yet (finalized Tempo block: {finalized_block})"
        );
    }
    let finalized_block_id = BlockId::number(finalized_block);

    ensure!(
        !provider
            .get_code_at(portal)
            .block_id(finalized_block_id)
            .await
            .wrap_err_with(|| {
                format!(
                    "failed to fetch code for portal {portal} at finalized block {finalized_block}"
                )
            })?
            .is_empty(),
        "portal {portal} has no code at finalized Tempo block {finalized_block}; check --tempo-portal and --l1-rpc-url"
    );

    let zone_id = ZonePortal::new(portal, provider)
        .zoneId()
        .block(finalized_block_id)
        .call()
        .await
        .wrap_err_with(|| {
            format!("failed to read Zone ID from portal {portal} at block {finalized_block}")
        })?;
    // A known creation block bounds the scan; the code checks below still prove that the
    // portal was deployed in exactly that block.
    let creation_block = find_zone_deployment_block(
        provider,
        factory,
        zone_id,
        portal,
        expected_creation_block.unwrap_or(0),
        finalized_block,
    )
    .await?;
    if let Some(expected) = expected_creation_block {
        ensure!(
            creation_block == expected,
            "ZoneCreated event is in block {creation_block}, but the creation receipt reported block {expected}"
        );
    }
    let anchor_block = creation_block.checked_sub(1).ok_or_else(|| {
        eyre!("portal {portal} exists at genesis, so no pre-creation anchor is available")
    })?;
    ensure!(
        provider
            .get_code_at(portal)
            .number(anchor_block)
            .await
            .wrap_err_with(|| {
                format!("failed to fetch portal code at Tempo anchor block {anchor_block}")
            })?
            .is_empty(),
        "portal {portal} already has code at proposed pre-creation anchor block {anchor_block}"
    );
    ensure!(
        !provider
            .get_code_at(portal)
            .number(creation_block)
            .await
            .wrap_err_with(|| {
                format!("failed to fetch portal code at creation block {creation_block}")
            })?
            .is_empty(),
        "portal {portal} has no code at ZoneCreated block {creation_block}"
    );

    let anchor_header_response = provider
        .get_header_by_number(anchor_block.into())
        .await
        .wrap_err_with(|| format!("failed to fetch Tempo anchor header {anchor_block}"))?
        .ok_or_else(|| eyre!("Tempo anchor header {anchor_block} was not found"))?;
    ensure!(
        anchor_header_response.number() == anchor_block,
        "Tempo RPC returned header {} for requested anchor block {anchor_block}",
        anchor_header_response.number()
    );
    let response_hash = anchor_header_response.hash;
    let header_rlp = alloy_rlp::encode(anchor_header_response.inner.inner);
    let anchor_hash = keccak256(&header_rlp);
    ensure!(
        anchor_hash == response_hash,
        "Tempo anchor header RLP hash {anchor_hash} does not match RPC block hash {response_hash}"
    );
    println!(
        "Derived pre-creation Tempo anchor block {anchor_block} (hash: {anchor_hash}) for portal {portal}"
    );
    Ok(PreCreationAnchor {
        block_number: anchor_block,
        hash: anchor_hash,
        rlp: header_rlp,
    })
}

pub(crate) async fn wait_for_finalized_pre_creation_anchor<P: Provider<TempoNetwork>>(
    provider: &P,
    factory: Address,
    portal: Address,
    creation_block: u64,
) -> eyre::Result<PreCreationAnchor> {
    const ATTEMPTS: usize = 600;
    const POLL_INTERVAL: Duration = Duration::from_millis(500);

    for _ in 0..ATTEMPTS {
        let finalized = provider
            .get_header_by_number(BlockNumberOrTag::Finalized)
            .await
            .wrap_err("failed to fetch finalized Tempo L1 block")?
            .ok_or_else(|| eyre!("Tempo L1 returned no finalized block"))?;
        if finalized.number() >= creation_block {
            return finalized_pre_creation_anchor(provider, factory, portal, Some(creation_block))
                .await;
        }
        tokio::time::sleep(POLL_INTERVAL).await;
    }

    Err(eyre!(
        "ZonePortal creation block {creation_block} was not finalized within {} seconds",
        ATTEMPTS as u128 * POLL_INTERVAL.as_millis() / 1_000
    ))
}

/// Reads the `zoneVerifier` config of the L1 genesis at `path`.
fn l1_zone_verifier(path: &Path, parent_chain_id: u64) -> eyre::Result<serde_json::Value> {
    let genesis: Genesis = serde_json::from_slice(
        &std::fs::read(path).wrap_err_with(|| format!("failed reading {}", path.display()))?,
    )
    .wrap_err_with(|| format!("failed parsing L1 genesis {}", path.display()))?;
    ensure!(
        genesis.config.chain_id == parent_chain_id,
        "L1 genesis {} has chain ID {}, but the zone's parent chain ID is {parent_chain_id}",
        path.display(),
        genesis.config.chain_id
    );
    genesis
        .config
        .extra_fields
        .get(zone_verifier::GENESIS_KEY)
        .cloned()
        .ok_or_eyre(format!(
            "L1 genesis {} has no {} config",
            path.display(),
            zone_verifier::GENESIS_KEY
        ))
}

fn setup_zone_evm(
    chain_id: u64,
    gas_limit: u64,
    forks: &ResolvedForks,
    timestamp: u64,
) -> eyre::Result<GenesisEvm> {
    let mut env = genesis_evm_env(chain_id);
    env.spec = forks.hardfork_at(timestamp)?;
    env.block_env.timestamp = U256::from(timestamp);
    env.block_env.gas_limit = U256::from(gas_limit);
    Ok(create_genesis_evm(env))
}

/// Create pathUSD as the default fee token at its reserved TIP20 address.
///
/// This mirrors the L1 genesis setup: the Tempo EVM handler defaults to pathUSD
/// (`0x20C0...`) as the fee token and validates its `currency == "USD"` storage.
/// Without this, user transactions on the zone revert with `InvalidFeeToken`.
/// ZoneInbox is the fixed token admin; the configured zone admin receives no token roles.
fn create_path_usd_token() -> tempo_precompiles::error::Result<()> {
    TIP20Factory::new().create_token_reserved_address(
        PATH_USD_ADDRESS,
        "pathUSD",
        "pathUSD",
        "USD",
        Address::ZERO,
        ZONE_INBOX_ADDRESS,
    )?;

    let mut token = TIP20Token::from_address(PATH_USD_ADDRESS)?;
    // Allow address(0) to mint (system transactions use sender=0)
    token.grant_role_internal(Address::ZERO, ISSUER_ROLE)?;
    // Grant ISSUER_ROLE to ZoneInbox so it can mint pathUSD on deposits
    token.grant_role_internal(ZONE_INBOX_ADDRESS, ISSUER_ROLE)?;
    // Grant ISSUER_ROLE to ZoneOutbox so it can burn pathUSD on withdrawals
    token.grant_role_internal(ZONE_OUTBOX_ADDRESS, ISSUER_ROLE)?;

    // Set a large supply cap
    token.set_supply_cap(
        ZONE_INBOX_ADDRESS,
        ITIP20::setSupplyCapCall {
            newSupplyCap: U256::from(u128::MAX),
        },
    )?;

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy::{
        consensus::Sealable as _, primitives::U256, rpc::types::EIP1186AccountProofResponse,
        sol_types::SolEvent as _, transports::mock::Asserter,
    };
    use clap::Parser;
    use reth_chainspec::EthChainSpec as _;
    use tempo_alloy::rpc::TempoHeaderResponse;
    use tempo_chainspec::{TempoHardfork, TempoHardforks};
    use tempo_contracts::zones::ZoneFactory;
    use test_case::test_case;
    use zone_chainspec::ZoneChainSpec;
    use zone_sequencer::{
        CreationProofError,
        test_utils::{
            INITIAL_TOKEN, ZONE_ID, creation_proofs, header_response, valid_creation_proofs,
        },
    };

    /// Parses a command for Zone [`ZONE_ID`] on parent chain 4217 with the offline `hardfork`.
    fn zone_command(output: &Path, hardfork: &str, extra: &[&str]) -> GenerateZoneGenesis {
        let chain_id = zone_primitives::constants::zone_chain_id(4217, ZONE_ID)
            .unwrap()
            .to_string();
        GenerateZoneGenesis::try_parse_from(
            [
                "generate-zone-genesis",
                "--output",
                output.to_str().unwrap(),
                "--chain-id",
                &chain_id,
                "--admin",
                "0x1000000000000000000000000000000000000001",
                "--hardfork",
                hardfork,
            ]
            .into_iter()
            .chain(extra.iter().copied()),
        )
        .unwrap()
    }

    #[tokio::test]
    async fn canonical_genesis_matches_the_builder() {
        let output = tempfile::tempdir().unwrap();
        let command = zone_command(output.path(), "T16", &[]);
        let chain_id = command.chain_id;
        let forks = ResolvedForks::offline(&command.forks).unwrap();
        let creation_proofs = valid_creation_proofs();
        command
            .generate(
                forks,
                GenesisSource::Canonical(Box::new(creation_proofs.clone())),
            )
            .await
            .unwrap();

        let genesis: Genesis =
            serde_json::from_slice(&std::fs::read(output.path().join("genesis.json")).unwrap())
                .unwrap();
        let canonical = GenesisProfile::T16
            .canonical_genesis(&creation_proofs.initial_tempo_header, INITIAL_TOKEN);
        assert_eq!(genesis.config.chain_id, chain_id);
        assert_eq!(genesis.alloc, canonical.genesis.alloc);
        let spec = ZoneChainSpec::from_genesis(genesis).unwrap();
        assert_eq!(spec.genesis_header(), &canonical.header);
        assert_eq!(
            ZoneCreationProofs::load(&output.path().join(ZONE_CREATION_PROOFS_FILE_NAME)).unwrap(),
            creation_proofs
        );
    }

    #[test_case(&["--gas-limit", "30000000"], "--gas-limit")]
    #[test_case(&["--base-fee-per-gas", "1"], "--base-fee-per-gas")]
    #[test_case(&["--default-fee-token", "0x20c0000000000000000000000000000000000000"], "--default-fee-token")]
    #[test_case(&["--with-createx"], "--with-createx")]
    #[test_case(&["--with-safe-deployer"], "--with-safe-deployer")]
    #[test_case(&["--with-create2-factory"], "--with-create2-factory")]
    #[tokio::test]
    async fn canonical_genesis_rejects_genesis_options(extra: &[&str], flag: &str) {
        let output = tempfile::tempdir().unwrap();
        let command = zone_command(output.path(), "T16", extra);
        let forks = ResolvedForks::offline(&command.forks).unwrap();
        let error = command
            .generate(
                forks,
                GenesisSource::Canonical(Box::new(valid_creation_proofs())),
            )
            .await
            .unwrap_err();
        assert_eq!(
            error.to_string(),
            format!("{flag} is not allowed: a portal created from T16 has a canonical genesis")
        );
        assert!(!output.path().join("genesis.json").exists());
    }

    #[tokio::test]
    async fn canonical_genesis_requires_valid_proofs_of_a_t16_portal() {
        let output = tempfile::tempdir().unwrap();
        let command = zone_command(output.path(), "T15", &[]);
        let forks = ResolvedForks::offline(&command.forks).unwrap();
        let error = command
            .generate(
                forks,
                GenesisSource::Canonical(Box::new(valid_creation_proofs())),
            )
            .await
            .unwrap_err();
        assert_eq!(
            error.to_string(),
            "portal was created at T15, before T16, so it has no canonical genesis"
        );

        let command = zone_command(output.path(), "T16", &[]);
        let forks = ResolvedForks::offline(&command.forks).unwrap();
        let error = command
            .generate(
                forks,
                GenesisSource::Canonical(Box::new(creation_proofs(None, U256::ZERO))),
            )
            .await
            .unwrap_err();
        assert!(matches!(
            error.downcast_ref::<CreationProofError>(),
            Some(CreationProofError::Unproven(
                zone_spf::Error::InvalidPortalCreationTransition
            ))
        ));
        assert!(!output.path().join("genesis.json").exists());
    }

    #[tokio::test]
    async fn genesis_source_fetches_creation_proofs_only_from_t16() {
        let creation_proofs = valid_creation_proofs();
        let initial = &creation_proofs.initial_tempo_header;
        let creation = &creation_proofs.creation_tempo_header;
        let anchor_rlp = alloy_rlp::encode(initial);
        let asserter = Asserter::new();
        let provider = ProviderBuilder::new_with_network::<TempoNetwork>()
            .connect_mocked_client(asserter.clone());

        let pre_t16 = zone_command(Path::new("/unused"), "T15", &[]);
        asserter.push_success(&Some(header_response(creation)));
        let source = genesis_source(
            &provider,
            &ResolvedForks::offline(&pre_t16.forks).unwrap(),
            ZONE_ID,
            initial.number(),
            anchor_rlp.clone(),
        )
        .await
        .unwrap();
        assert!(matches!(source, GenesisSource::Setup { header_rlp } if header_rlp == anchor_rlp));
        assert!(asserter.read_q().is_empty());

        let t16 = zone_command(Path::new("/unused"), "T16", &[]);
        let proof = |nodes: Vec<Bytes>| EIP1186AccountProofResponse {
            account_proof: nodes,
            ..Default::default()
        };
        asserter.push_success(&Some(header_response(creation)));
        asserter.push_success(&Some(header_response(initial)));
        asserter.push_success(&proof(creation_proofs.node_pool.clone()));
        asserter.push_success(&Some(header_response(creation)));
        asserter.push_success(&proof(Vec::new()));
        // Finality: the finalized head, then the canonical creation header.
        asserter.push_success(&Some(header_response(creation)));
        asserter.push_success(&Some(header_response(creation)));
        let source = genesis_source(
            &provider,
            &ResolvedForks::offline(&t16.forks).unwrap(),
            ZONE_ID,
            initial.number(),
            anchor_rlp,
        )
        .await
        .unwrap();
        assert!(matches!(source, GenesisSource::Canonical(fetched) if *fetched == creation_proofs));
        assert!(asserter.read_q().is_empty());
    }

    /// Answers the RPC calls of [`ensure_setup_genesis_allowed`] for Zone [`ZONE_ID`], whose
    /// portal `factory` created in the creation header of [`valid_creation_proofs`].
    fn push_created_portal(asserter: &Asserter, factory: Address) {
        let creation_proofs = valid_creation_proofs();
        let initial = &creation_proofs.initial_tempo_header;
        let creation = &creation_proofs.creation_tempo_header;
        let portal = portal_address(ZONE_ID);
        let code = Bytes::from_static(&[0x60]);
        let created = ZoneFactory::ZoneCreated {
            zoneId: ZONE_ID,
            portal,
            initialToken: INITIAL_TOKEN,
            accessMode: false,
            gatewayMode: false,
            admin: Address::ZERO,
            sequencers: Vec::new(),
            threshold: 1,
            verifier: Address::ZERO,
        };
        let log = alloy::rpc::types::Log {
            inner: alloy::primitives::Log {
                address: factory,
                data: created.encode_log_data(),
            },
            block_number: Some(creation.number()),
            block_hash: Some(creation.hash_slow()),
            ..Default::default()
        };
        // The portal has code at the head.
        asserter.push_success(&code);
        // Pre-creation anchor: the finalized head, the portal at it, its Zone ID, its
        // ZoneCreated log and block, the portal before and at creation, and the anchor header.
        asserter.push_success(&Some(header_response(creation)));
        asserter.push_success(&code);
        asserter.push_success(&Bytes::from(U256::from(ZONE_ID).to_be_bytes_vec()));
        asserter.push_success(&vec![log]);
        asserter.push_success(&Some(header_response(creation)));
        asserter.push_success(&Bytes::new());
        asserter.push_success(&code);
        asserter.push_success(&Some(header_response(initial)));
        // The creation header, for the creation fork.
        asserter.push_success(&Some(header_response(creation)));
    }

    #[test_case("T15" => Ok(()))]
    #[test_case("T16" => Err(format!(
        "portal {} of Zone {ZONE_ID} was created at T16, so its genesis is canonical; use \
         --tempo-portal {0}, or --creation-proofs with its saved {ZONE_CREATION_PROOFS_FILE_NAME}",
        portal_address(ZONE_ID)
    )))]
    #[tokio::test]
    async fn setup_genesis_is_refused_for_a_portal_created_from_t16(
        hardfork: &str,
    ) -> Result<(), String> {
        let asserter = Asserter::new();
        let provider = ProviderBuilder::new_with_network::<TempoNetwork>()
            .connect_mocked_client(asserter.clone());
        let command = zone_command(Path::new("/unused"), hardfork, &[]);
        let forks = ResolvedForks::offline(&command.forks).unwrap();
        push_created_portal(&asserter, command.zone_factory);
        let result = ensure_setup_genesis_allowed(&provider, &forks, command.zone_factory, ZONE_ID)
            .await
            .map_err(|error| error.to_string());
        assert!(asserter.read_q().is_empty());
        result
    }

    #[tokio::test]
    async fn setup_genesis_is_allowed_without_a_portal() {
        let asserter = Asserter::new();
        let provider = ProviderBuilder::new_with_network::<TempoNetwork>()
            .connect_mocked_client(asserter.clone());
        let command = zone_command(Path::new("/unused"), "T16", &[]);
        asserter.push_success(&Bytes::new());
        ensure_setup_genesis_allowed(
            &provider,
            &ResolvedForks::offline(&command.forks).unwrap(),
            command.zone_factory,
            ZONE_ID,
        )
        .await
        .unwrap();
        assert!(asserter.read_q().is_empty());
    }

    #[tokio::test]
    async fn genesis_preserves_explicit_fork_timestamps() {
        for (t12, t13, t14) in [
            (None, None, None),
            (Some(0), Some(0), Some(0)),
            (Some(0), Some(u64::MAX), Some(u64::MAX)),
            (Some(1789463700), None, None),
            (None, Some(1789467300), None),
            (Some(u64::MAX), Some(u64::MAX), Some(u64::MAX)),
        ] {
            let output = tempfile::tempdir().unwrap();
            let mut args = vec![
                "generate-zone-genesis".to_owned(),
                "--output".to_owned(),
                output.path().display().to_string(),
                "--chain-id".to_owned(),
                "134509785776129".to_owned(),
                "--admin".to_owned(),
                "0x1000000000000000000000000000000000000001".to_owned(),
                "--hardfork".to_owned(),
                "T16".to_owned(),
            ];
            for (flag, timestamp) in [
                ("--t12-time", t12),
                ("--t13-time", t13),
                ("--t14-time", t14),
            ] {
                if let Some(timestamp) = timestamp {
                    args.extend([flag.to_owned(), timestamp.to_string()]);
                }
            }
            GenerateZoneGenesis::try_parse_from(args)
                .unwrap()
                .run()
                .await
                .unwrap();
            let genesis = serde_json::from_slice::<Genesis>(
                &std::fs::read(output.path().join("genesis.json")).unwrap(),
            )
            .unwrap();
            let config = serde_json::to_value(&genesis.config).unwrap();
            assert_eq!(genesis.config.chain_id, 134509785776129);
            assert!(!genesis.alloc.is_empty());

            let spec = ZoneChainSpec::from_genesis(genesis).unwrap();
            // Check each fork: the highest active fork can hide missing earlier ones.
            for &fork in TempoHardfork::VARIANTS {
                if fork == TempoHardfork::Genesis {
                    continue;
                }
                let activation = match fork {
                    TempoHardfork::T12 => t12.unwrap_or(0),
                    TempoHardfork::T13 => t13.unwrap_or(0),
                    TempoHardfork::T14 => t14.unwrap_or(0),
                    _ => 0,
                };
                let field = format!("{}Time", fork.to_string().to_lowercase());
                assert_eq!(config[&field], serde_json::json!(activation));
                for timestamp in [0, activation.saturating_sub(1), activation, u64::MAX] {
                    assert_eq!(
                        spec.tempo_fork_activation(fork)
                            .active_at_timestamp(timestamp),
                        timestamp >= activation,
                        "{fork} at {timestamp}"
                    );
                }
            }
        }
    }

    #[test]
    fn every_tempo_fork_has_an_independent_timestamp_override() {
        for &overridden in TempoHardfork::VARIANTS {
            if overridden == TempoHardfork::Genesis {
                continue;
            }
            let flag = format!("--{}-time", overridden.to_string().to_lowercase());
            let command = GenerateZoneGenesis::try_parse_from([
                "generate-zone-genesis",
                "--output",
                "/tmp/zone",
                "--chain-id",
                "134509785776129",
                "--admin",
                "0x1000000000000000000000000000000000000001",
                &flag,
                "12345",
                "--hardfork",
                "T16",
            ])
            .unwrap();
            let mut genesis = Genesis::default();
            genesis.config.chain_id = command.chain_id;
            command.forks.write_to(&mut genesis.config);
            let spec = ZoneChainSpec::from_genesis(genesis).unwrap();
            for &fork in TempoHardfork::VARIANTS {
                for timestamp in [0, 12344, 12345] {
                    assert_eq!(
                        spec.tempo_fork_activation(fork)
                            .active_at_timestamp(timestamp),
                        fork != overridden || timestamp >= 12345,
                        "{fork} at {timestamp} with {overridden} overridden"
                    );
                }
            }
        }
    }

    #[tokio::test]
    async fn genesis_writes_explicit_hardfork_profile() {
        use TempoHardfork::{T11, T12, T13};

        let output = tempfile::tempdir().unwrap();
        let args = [
            "generate-zone-genesis",
            "--output",
            output.path().to_str().unwrap(),
            "--chain-id",
            "134509785776129",
            "--admin",
            "0x1000000000000000000000000000000000000001",
        ];
        let mut anchor = TempoHeader::default();
        anchor.inner.timestamp = 50;
        let anchor_rlp = const_hex::encode(alloy_rlp::encode(&anchor));
        assert!(GenerateZoneGenesis::try_parse_from(args).is_err());
        assert!(ResolvedForks::offline(&TempoHardforkArgs::default()).is_err());
        let rpc_args = args
            .into_iter()
            .chain(["--l1-rpc-url", "http://localhost:8545"]);
        assert!(GenerateZoneGenesis::try_parse_from(rpc_args.clone()).is_ok());
        assert!(
            GenerateZoneGenesis::try_parse_from(
                rpc_args.chain(["--tempo-genesis-header-rlp", &anchor_rlp,])
            )
            .is_ok()
        );

        for (cap, flag, activation, active, delayed) in [
            ("T11", "--t12-time", 200, T11, T12),
            ("T13", "--t13-time", 100, T12, T13),
        ] {
            let time = activation.to_string();
            let command = GenerateZoneGenesis::try_parse_from(args.into_iter().chain([
                "--hardfork",
                cap,
                flag,
                &time,
                "--tempo-genesis-header-rlp",
                &anchor_rlp,
            ]))
            .unwrap();
            let forks = ResolvedForks::offline(&command.forks).unwrap();
            command.run().await.unwrap();
            let genesis: Genesis =
                serde_json::from_slice(&std::fs::read(output.path().join("genesis.json")).unwrap())
                    .unwrap();
            assert_eq!(genesis.timestamp, 50);
            let config = &genesis.config.extra_fields;
            assert_eq!(config[active.genesis_key().unwrap()], serde_json::json!(0));
            assert_eq!(
                config[delayed.genesis_key().unwrap()],
                serde_json::json!(activation)
            );
            for &fork in TempoHardfork::VARIANTS {
                if fork > delayed {
                    assert_eq!(config[fork.genesis_key().unwrap()], serde_json::Value::Null);
                }
            }
            let spec = ZoneChainSpec::from_genesis(genesis).unwrap();
            for (timestamp, expected) in [
                (0, active),
                (50, active),
                (activation - 1, active),
                (activation, delayed),
                (u64::MAX, delayed),
            ] {
                let evm = setup_zone_evm(1337, 30_000_000, &forks, timestamp).unwrap();
                assert_eq!(evm.config_spec_id(), expected);
                assert_eq!(evm.block().timestamp, U256::from(timestamp));
                assert_eq!(spec.tempo_hardfork_at(timestamp), expected);
            }
        }
    }

    #[tokio::test]
    async fn generated_genesis_is_independent_of_l1_head() {
        let chain_id = zone_primitives::constants::zone_chain_id(4217, 3)
            .unwrap()
            .to_string();
        let mut anchor = TempoHeader::default();
        anchor.inner.timestamp = 50;
        let anchor_rlp = alloy_rlp::encode(&anchor);
        let mut original = None;
        let activations = [
            (10, TempoHardfork::T0),
            (19, TempoHardfork::T0),
            (20, TempoHardfork::T11),
            (50, TempoHardfork::T11),
            (100, TempoHardfork::T11),
            (200, TempoHardfork::T12),
            (u64::MAX, TempoHardfork::T12),
        ];

        // Advancing the head, even across a scheduled fork, must not change genesis.
        for head_timestamp in [100, 150, 300] {
            let output = tempfile::tempdir().unwrap();
            let asserter = Asserter::new();
            asserter.push_success(&"0x1079");
            asserter.push_success(&serde_json::json!({
                "active": if head_timestamp < 200 { "T11" } else { "T12" },
                "schedule": [
                    { "name": "T0", "activationTime": 10, "active": true },
                    { "name": "T11", "activationTime": 20, "active": true },
                    { "name": "T12", "activationTime": 200, "active": head_timestamp >= 200 }
                ]
            }));
            let mut header = TempoHeaderResponse {
                inner: Default::default(),
                timestamp_millis: head_timestamp * 1000,
            };
            header.inner.inner.inner.timestamp = head_timestamp;
            asserter.push_success(&Some(header));
            let provider = ProviderBuilder::new_with_network::<TempoNetwork>()
                .connect_mocked_client(asserter.clone());
            let command = GenerateZoneGenesis::try_parse_from([
                "generate-zone-genesis",
                "--output",
                output.path().to_str().unwrap(),
                "--chain-id",
                &chain_id,
                "--admin",
                "0x1000000000000000000000000000000000000001",
                "--l1-rpc-url",
                "http://unused.example",
            ])
            .unwrap();
            let forks = resolve_l1_forks(&provider, &command.forks).await.unwrap();
            assert!(asserter.read_q().is_empty());
            forks.validate_chain_id(command.chain_id).unwrap();
            assert!(
                forks
                    .validate_chain_id(zone_primitives::constants::zone_chain_id(42431, 3).unwrap())
                    .is_err()
            );
            assert!(forks.validate_chain_id(1337).is_err());
            assert!(forks.hardfork_at(9).is_err());
            for (timestamp, expected) in activations {
                assert_eq!(forks.hardfork_at(timestamp).unwrap(), expected);
            }
            command
                .generate(
                    forks,
                    GenesisSource::Setup {
                        header_rlp: anchor_rlp.clone(),
                    },
                )
                .await
                .unwrap();
            let json = std::fs::read(output.path().join("genesis.json")).unwrap();
            let genesis: Genesis = serde_json::from_slice(&json).unwrap();
            assert_eq!(genesis.timestamp, 50);
            for (key, expected) in [
                ("t11Time", serde_json::json!(20)),
                ("t12Time", serde_json::json!(200)),
                ("t13Time", serde_json::Value::Null),
                ("t14Time", serde_json::Value::Null),
            ] {
                assert_eq!(genesis.config.extra_fields[key], expected);
            }
            let spec = ZoneChainSpec::from_genesis(genesis).unwrap();
            for (timestamp, expected) in activations {
                assert_eq!(spec.tempo_hardfork_at(timestamp), expected);
            }
            if let Some(original) = &original {
                assert_eq!(
                    &json, original,
                    "genesis changed at L1 head {head_timestamp}"
                );
            } else {
                original = Some(json);
            }
        }
    }

    #[tokio::test]
    async fn genesis_copies_l1_zone_verifier() {
        let output = tempfile::tempdir().unwrap();
        let l1_genesis = output.path().join("l1-genesis.json");
        let anchor_rlp = const_hex::encode(alloy_rlp::encode(TempoHeader::default()));
        let command = |l1_genesis: &Path| {
            GenerateZoneGenesis::try_parse_from([
                "generate-zone-genesis",
                "--output",
                output.path().to_str().unwrap(),
                "--chain-id",
                "134509785776129",
                "--admin",
                "0x1000000000000000000000000000000000000001",
                "--hardfork",
                "T13",
                "--tempo-genesis-header-rlp",
                &anchor_rlp,
                "--l1-genesis",
                l1_genesis.to_str().unwrap(),
            ])
            .unwrap()
        };

        let mut genesis = Genesis::default();
        genesis.config.chain_id = 31318;
        std::fs::write(&l1_genesis, serde_json::to_vec(&genesis).unwrap()).unwrap();
        assert!(command(&l1_genesis).run().await.is_err());

        // T13 is scheduled, so a policy that starts before it must list it.
        genesis.config.extra_fields.insert(
            zone_verifier::GENESIS_KEY.to_owned(),
            zone_chainspec::test_utils::zone_verifier_entries([TempoHardfork::T12], "11"),
        );
        std::fs::write(&l1_genesis, serde_json::to_vec(&genesis).unwrap()).unwrap();
        assert!(command(&l1_genesis).run().await.is_err());

        let entries = zone_chainspec::test_utils::zone_verifier_entries(
            [TempoHardfork::T12, TempoHardfork::T13],
            "22",
        );
        genesis
            .config
            .extra_fields
            .insert(zone_verifier::GENESIS_KEY.to_owned(), entries.clone());
        std::fs::write(&l1_genesis, serde_json::to_vec(&genesis).unwrap()).unwrap();

        // The L1 genesis must be the zone's parent.
        let mut other_l1 = genesis.clone();
        other_l1.config.chain_id = 31319;
        std::fs::write(&l1_genesis, serde_json::to_vec(&other_l1).unwrap()).unwrap();
        assert!(command(&l1_genesis).run().await.is_err());

        std::fs::write(&l1_genesis, serde_json::to_vec(&genesis).unwrap()).unwrap();
        command(&l1_genesis).run().await.unwrap();
        let zone_genesis: Genesis =
            serde_json::from_slice(&std::fs::read(output.path().join("genesis.json")).unwrap())
                .unwrap();
        assert_eq!(
            zone_genesis.config.extra_fields[zone_verifier::GENESIS_KEY],
            entries
        );
        let spec = ZoneChainSpec::from_genesis(zone_genesis).unwrap();
        assert_eq!(
            spec.inner.zone_verifier_pcrs.at(TempoHardfork::T13),
            Some([[0x22; 48]; 3])
        );
    }
}
