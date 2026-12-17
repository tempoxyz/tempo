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

/// Storage backend for the execution node database.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, clap::ValueEnum)]
pub enum DbBackend {
    /// Default libmdbx storage backend.
    #[default]
    Mdbx,
    /// Native TempoDB storage backend (zero libmdbx).
    Tempodb,
}

// TODO: migrate this to tempo_node eventually.
#[derive(Debug, Clone, clap::Args)]
pub struct TempoArgs {
    /// Enable storage v3 (native TempoDB / zero-libmdbx storage backend).
    ///
    /// Primary canonical flag matching Reth's `--storage.v2`. Also supports the
    /// backwards-compatible `--db.backend tempodb` / `TEMPO_DB_BACKEND=tempodb` alias.
    #[arg(
        long = "storage.v3",
        default_value_t = false,
        env = "TEMPO_STORAGE_V3"
    )]
    pub(crate) storage_v3: bool,

    /// Enable storage v3 history archive (`evmdb-archive`: static files + tx/history indices).
    #[arg(
        long = "storage.v3-history",
        default_value_t = false,
        env = "TEMPO_STORAGE_V3_HISTORY"
    )]
    pub(crate) storage_v3_history: bool,

    /// Backwards-compatible alias for selecting the storage backend (`mdbx` or `tempodb`).
    /// Prefer `--storage.v3` for TempoDB.
    #[arg(
        long = "db.backend",
        value_enum,
        default_value_t = DbBackend::Mdbx,
        env = "TEMPO_DB_BACKEND"
    )]
    pub(crate) db_backend: DbBackend,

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
}

impl TempoArgs {
    /// Returns whether the node should use storage v3 (native TempoDB, zero libmdbx).
    pub fn use_storage_v3(&self) -> bool {
        self.storage_v3 || self.db_backend == DbBackend::Tempodb
    }

    /// Returns whether the node should use the v3 hybrid archive (`evmdb-archive`) for static
    /// files and history indices.
    pub fn use_storage_v3_history(&self) -> bool {
        self.storage_v3_history
    }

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

    #[test]
    fn storage_v3_and_db_backend_alias() {
        use clap::Parser;
        use reth_ethereum::cli::Commands;

        let cli = TempoCli::try_parse_from(["tempo", "node", "--dev", "--storage.v3"]).unwrap();
        let Commands::Node(node) = cli.command else {
            panic!("expected node command");
        };
        assert!(node.ext.storage_v3);
        assert!(node.ext.use_storage_v3());

        let cli =
            TempoCli::try_parse_from(["tempo", "node", "--dev", "--db.backend", "tempodb"]).unwrap();
        let Commands::Node(node) = cli.command else {
            panic!("expected node command");
        };
        assert!(!node.ext.storage_v3);
        assert_eq!(node.ext.db_backend, DbBackend::Tempodb);
        assert!(node.ext.use_storage_v3());

        let cli = TempoCli::try_parse_from(["tempo", "node", "--dev"]).unwrap();
        let Commands::Node(node) = cli.command else {
            panic!("expected node command");
        };
        assert!(!node.ext.storage_v3);
        assert_eq!(node.ext.db_backend, DbBackend::Mdbx);
        assert!(!node.ext.use_storage_v3());
        assert!(!node.ext.use_storage_v3_history());
    }

    #[test]
    fn storage_v3_history_standalone_and_combined() {
        use clap::Parser;
        use reth_ethereum::cli::Commands;

        let cli = TempoCli::try_parse_from([
            "tempo",
            "node",
            "--dev",
            "--storage.v3-history",
        ])
        .unwrap();
        let Commands::Node(node) = cli.command else {
            panic!("expected node command");
        };
        assert!(!node.ext.use_storage_v3());
        assert!(node.ext.storage_v3_history);
        assert!(node.ext.use_storage_v3_history());

        let cli = TempoCli::try_parse_from([
            "tempo",
            "node",
            "--dev",
            "--storage.v3",
            "--storage.v3-history",
        ])
        .unwrap();
        let Commands::Node(node) = cli.command else {
            panic!("expected node command");
        };
        assert!(node.ext.use_storage_v3());
        assert!(node.ext.storage_v3_history);
        assert!(node.ext.use_storage_v3_history());
    }
}
