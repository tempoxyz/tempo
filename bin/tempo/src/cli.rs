//! CLI type definitions for the Tempo node.

use crate::{defaults, follow, tempo_cmd};
use reth_ethereum_cli::Cli;
use reth_rpc_server_types::{RethRpcModule, RpcModuleSelection, RpcModuleValidator};
use std::num::NonZeroUsize;
use tempo_chainspec::spec::TempoChainSpecParser;
use tempo_faucet::args::FaucetArgs;
use tempo_node::{
    TempoNodeArgs,
    rpc::consensus::{
        DEFAULT_MAX_CONCURRENT_LOOKUPS, DEFAULT_MAX_SUBSCRIPTIONS,
        DEFAULT_MAX_SUBSCRIPTIONS_PER_CONNECTION,
    },
};

pub type TempoCli =
    Cli<TempoChainSpecParser, TempoArgs, TempoRpcModuleValidator, tempo_cmd::TempoSubcommand>;

pub(crate) const TEMPO_CUSTOM_RPC_MODULES: &[&str] = &["consensus", "operator", "tempo", "token"];

#[derive(Debug, Clone, Copy)]
pub struct TempoRpcModuleValidator;

impl RpcModuleValidator for TempoRpcModuleValidator {
    fn parse_selection(s: &str) -> Result<RpcModuleSelection, String> {
        let selection = s
            .parse::<RpcModuleSelection>()
            .map_err(|e| format!("Failed to parse RPC modules: {e}"))?;

        if let RpcModuleSelection::Selection(modules) = &selection {
            for module in modules {
                let RethRpcModule::Other(name) = module else {
                    continue;
                };

                if !TEMPO_CUSTOM_RPC_MODULES.contains(&name.as_str()) {
                    return Err(format!("Unknown RPC module: '{name}'"));
                }
            }
        }

        Ok(selection)
    }
}

/// Returns whether a transport is enabled with a module selection that does
/// not include the `consensus` module.
///
/// `None` means the transport is disabled.
// TODO: remove once implicit activation of the consensus module is dropped
// and it is registered with `merge_if_module_configured`.
pub(crate) fn selection_lacks_consensus(selection: Option<&RpcModuleSelection>) -> bool {
    selection
        .is_some_and(|selection| !selection.contains(&RethRpcModule::Other("consensus".to_owned())))
}

// TODO: migrate this to tempo_node eventually.
#[derive(Debug, Clone, clap::Args)]
pub struct TempoArgs {
    /// Run in follow mode from an upstream node.
    /// If provided without a value, defaults to the RPC URL for the selected chain.
    #[arg(long, value_name = "WEBSOCKET_URL", default_missing_value = "auto", num_args(0..=1), env = "TEMPO_FOLLOW")]
    pub(crate) follow: Option<follow::FollowMode>,

    /// Disable consensus certification in follow mode. The follower syncs execution
    /// state from the upstream node without validating consensus state.
    /// DO NOT USE IN PRODUCTION.
    #[arg(long = "follow.nocertify", requires = "follow")]
    pub(crate) follow_nocertify: bool,

    /// Maximum time to wait for an upstream RPC request in certified follow mode.
    #[arg(
        long = "follow.upstream-request-timeout",
        default_value = "2s",
        requires = "follow",
        conflicts_with = "follow_nocertify"
    )]
    pub(crate) follow_upstream_request_timeout: tempo_consensus::PositiveDuration,

    /// DEPRECATED. Certification is now enabled by default in follow mode. Use
    /// --follow.nocertify to disable. This argument is a no-op.
    #[arg(long = "follow.experimental.certify", requires = "follow", hide = true)]
    pub(crate) follow_experimental_certify: bool,

    /// HTTP endpoint that returns a JSON object mapping chain IDs to bootnode lists.
    ///
    /// The endpoint must return JSON in the format:
    /// `{ "<chain_id>": ["enode://...", ...] }`
    ///
    /// Bootnodes for the current chain are added as peer hints to the discovery service.
    ///
    /// Set to "none" to disable.
    #[arg(
        long = "tempo.bootnodes-endpoint",
        value_name = "URL",
        default_value = "https://peers.tempo.xyz",
        env = "TEMPO_BOOTNODES_ENDPOINT"
    )]
    pub(crate) bootnodes_endpoint: String,

    /// Maximum concurrent `consensus_subscribe` subscriptions across all connections.
    #[arg(
        long = "rpc.consensus-max-subscriptions",
        value_name = "COUNT",
        default_value_t = DEFAULT_MAX_SUBSCRIPTIONS
    )]
    pub(crate) consensus_max_subscriptions: NonZeroUsize,

    /// Maximum concurrent `consensus_subscribe` subscriptions on one HTTP or WS connection.
    #[arg(
        long = "rpc.consensus-max-subscriptions-per-connection",
        value_name = "COUNT",
        default_value_t = DEFAULT_MAX_SUBSCRIPTIONS_PER_CONNECTION
    )]
    pub(crate) consensus_max_subscriptions_per_connection: NonZeroUsize,

    /// Maximum concurrent `consensus_getFinalization` height lookups across all connections.
    /// Further ones fail with the server-busy error.
    #[arg(
        long = "rpc.consensus-max-concurrent-lookups",
        value_name = "COUNT",
        default_value_t = DEFAULT_MAX_CONCURRENT_LOOKUPS
    )]
    pub(crate) consensus_max_concurrent_lookups: NonZeroUsize,

    #[command(flatten)]
    pub(crate) telemetry: defaults::TelemetryArgs,

    #[command(flatten)]
    pub(crate) consensus: tempo_consensus::Args,

    #[command(flatten)]
    pub(crate) faucet_args: FaucetArgs,

    #[command(flatten)]
    pub(crate) node_args: TempoNodeArgs,

    #[command(flatten)]
    #[cfg(feature = "pyroscope")]
    pub(crate) pyroscope_args: PyroscopeArgs,

    #[cfg(feature = "custom-pcrs")]
    #[command(flatten)]
    pub(crate) custom_pcrs: CustomPcrsArgs,
}

impl TempoArgs {
    pub(crate) fn is_following_uncertified(&self) -> bool {
        self.follow.is_some() && self.follow_nocertify
    }

    /// Whether the consensus engine should be active.
    ///
    /// The engine runs when not in dev mode and not following uncertified.
    pub fn has_consensus_engine(&self, dev: bool) -> bool {
        !dev && !self.is_following_uncertified()
    }

    /// Whether the node should register the `tempo/1` subprotocol.
    pub fn has_gossip(&self, dev: bool) -> bool {
        self.consensus.gossip_enabled && self.has_consensus_engine(dev)
    }
}

/// Devnet-only override of the zone verifier PCR policy, shared by the node and the commands
/// that execute blocks (`tempo corpus fill` and `tempo corpus replay`).
#[cfg(feature = "custom-pcrs")]
#[derive(Debug, Clone, Default, clap::Args)]
pub(crate) struct CustomPcrsArgs {
    /// Replace the compiled-in zone verifier PCR policy. DEVNET ONLY.
    ///
    /// Parses the measurements from:
    /// - `PCR0,PCR1,PCR2` (effective from genesis)
    /// - `;`-separated `HARDFORK=PCR0,PCR1,PCR2` entries
    ///
    /// Rejected on mainnet and Moderato.
    #[arg(
        long = "zone-verifier.custom-pcrs",
        value_name = "PCRS",
        env = "TEMPO_ZONE_VERIFIER_CUSTOM_PCRS"
    )]
    pub(crate) custom_pcrs: Option<tempo_precompiles::zone_verifier::PcrPolicy>,
}

#[cfg(feature = "custom-pcrs")]
impl CustomPcrsArgs {
    /// Installs the custom policy, if one was given, for every zone verifier call this process
    /// executes. Fails on mainnet and Moderato, or when a policy was already installed.
    pub(crate) fn install(&self, chain_id: u64) -> eyre::Result<()> {
        let Some(policy) = self.custom_pcrs.clone() else {
            return Ok(());
        };
        policy.validate(chain_id)?;
        tracing::warn!(
            ?policy,
            "replacing compiled-in zone verifier PCRs with a custom policy"
        );
        tempo_precompiles::zone_verifier::CUSTOM_PCRS
            .set(policy)
            .map_err(|_| eyre::eyre!("zone verifier PCRs were already set"))
    }
}

/// Command line arguments for configuring Pyroscope continuous profiling.
#[cfg(feature = "pyroscope")]
#[derive(Debug, Clone, PartialEq, Eq, clap::Args)]
pub(crate) struct PyroscopeArgs {
    /// Enable Pyroscope continuous profiling
    #[arg(long = "pyroscope.enabled", default_value_t = false)]
    pub(crate) pyroscope_enabled: bool,

    /// Pyroscope server URL
    #[arg(long = "pyroscope.server-url", default_value = "http://localhost:4040")]
    pub(crate) server_url: String,

    /// Application name for Pyroscope
    #[arg(long = "pyroscope.application-name", default_value = "tempo")]
    pub(crate) application_name: String,

    /// Sample rate for profiling (default: 100 Hz)
    #[arg(long = "pyroscope.sample-rate", default_value_t = 100)]
    pub(crate) sample_rate: u32,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn selection(modules: &str) -> RpcModuleSelection {
        TempoRpcModuleValidator::parse_selection(modules).unwrap()
    }

    #[test]
    fn selection_lacks_consensus_when_not_listed() {
        assert!(selection_lacks_consensus(Some(
            &RpcModuleSelection::Standard
        )));
        assert!(selection_lacks_consensus(Some(&selection("eth,net,web3"))));
    }

    #[test]
    fn selection_has_consensus_when_listed_or_all() {
        assert!(!selection_lacks_consensus(Some(&selection(
            "eth,consensus"
        ))));
        assert!(!selection_lacks_consensus(Some(&selection("all"))));
    }

    #[test]
    fn disabled_transport_does_not_lack_consensus() {
        assert!(!selection_lacks_consensus(None));
    }
}
