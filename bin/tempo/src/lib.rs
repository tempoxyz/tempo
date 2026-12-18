//! Main library for the Reth-Commonware node.
//!
//! This crate launches a blockchain node that combines:
//! - Reth's execution layer for transaction processing and state management
//! - Commonware's consensus engine for block agreement
//!
//! The node operates by:
//! 1. Starting the Reth node infrastructure (database, networking, RPC)
//! 2. Creating the application state that bridges Reth and Commonware
//! 3. Launching the Commonware consensus engine via a separate task and a separate tokio runtime.
//! 4. Running both components until shutdown
//!
//! Configuration can be provided via command-line arguments or configuration files.

#![cfg_attr(not(test), warn(unused_crate_dependencies))]
#![cfg_attr(docsrs, feature(doc_cfg))]

// Used via Cargo features to enforce compile-time max-level filtering alongside tracing.
use log as _;

// tracy-client is an optional dependency activated by the `tracy` feature.
// It is not used directly but must be present for the `ondemand` feature flag.
#[cfg(feature = "tracy")]
use tracy_client as _;

// opentelemetry-otlp is an optional dependency activated by the `otlp` feature.
// It is not used directly but must be present to enable reqwest rustls support.
#[cfg(feature = "otlp")]
use opentelemetry_otlp as _;

pub mod cli;
#[cfg(feature = "corpus")]
pub mod corpus;
mod defaults;
mod follow;
pub mod migrate_v3;
mod overrides;
pub mod p2p_proxy;
pub mod payload_bench;
pub mod regenesis;
mod snapshot_download;
mod snapshot_manifest;
pub mod tempo_cmd;
mod utils;

pub use crate::{
    cli::{TempoArgs, TempoCli, TempoRpcModuleValidator},
    overrides::{TempoNodeMapper, TempoOverrides},
};
pub use reth_cli_util as cli_util;
pub use tempo_node;
pub use tempo_node as node;
pub use tempo_state_bloat as init_state;

use crate::utils::{
    block_on_consensus_public_key, fetch_bootnodes, install_crypto_provider,
    print_extensions_footer,
};
use alloy_genesis::Genesis;
use alloy_primitives::{Address, B256};
use alloy_signer_local::MnemonicBuilder;
use clap::{CommandFactory, FromArgMatches};
use commonware_runtime::{Runner, Supervisor as _};
use eyre::{OptionExt, WrapErr as _};
use futures::{
    FutureExt as _,
    future::{Either, FusedFuture as _},
};
use reth_cli_runner::{CliRunner, CliRunnerConfig};
use reth_ethereum::{chainspec::EthChainSpec as _, cli::Commands};
use reth_network_api::Peers;
use reth_node_builder::{NodeHandle, WithLaunchContext};
use std::{sync::Arc, thread, time::Duration};
use tempo_chainspec::spec::{DEV, TempoChainSpec};
use tempo_consensus::{feed as consensus_feed, run_consensus_stack, run_follow_stack};
use tempo_contracts::precompiles::{ZONE_FACTORY_ADDRESS, initial_zone_factory_config};
use tempo_evm::consensus::TempoConsensus;
use tempo_faucet::faucet::{TempoFaucetExt, TempoFaucetExtApiServer};
pub use tempo_node::{
    AccountInfoReader, AddressFilter, InvalidPoolTransactionError, PoolTransaction,
    PoolTransactionError, StatefulValidationFn, StatelessValidationFn, TempoNode, TempoNodeArgs,
    TempoPayloadBuilderBuilder, TempoPoolBuilder, TempoPoolTransactionError,
    TempoPooledTransaction, TransactionOrigin,
};
use tempo_node::{
    TempoFullNode,
    rpc::consensus::{Limits, TempoConsensusApiServer, TempoConsensusRpc},
    telemetry::{
        HardwareMetricsConfig, PrometheusMetricsConfig, install_hardware_metrics,
        install_prometheus_metrics,
    },
};
use tokio::sync::oneshot;
use tokio_util::sync::CancellationToken;
use tracing::{debug, info, info_span, warn, warn_span};

#[cfg(all(feature = "localnet", unix))]
use nix as _;

const DEFAULT_DEV_ZONE_FACTORY_OWNER: Address =
    alloy_primitives::address!("0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266");

fn apply_tempo_cli_overrides(cli: &mut TempoCli) -> eyre::Result<()> {
    if let Commands::Node(node_cmd) = &mut cli.command
        && node_cmd
            .ext
            .node_args
            .engine_disable_execution_cache_sharing_with_builder
    {
        node_cmd.engine.share_execution_cache_with_payload_builder = false;
    }

    if let Commands::Node(node_cmd) = &mut cli.command
        && node_cmd.dev.dev
        && node_cmd.chain.genesis_hash() == DEV.genesis_hash()
    {
        let owner = MnemonicBuilder::try_from_phrase_first(&node_cmd.dev.dev_mnemonic)
            .wrap_err("failed to derive ZoneFactory owner from --dev.mnemonic")?
            .address();
        if owner != DEFAULT_DEV_ZONE_FACTORY_OWNER {
            let mut genesis = node_cmd.chain.genesis().clone();
            set_zone_factory_genesis_owner(&mut genesis, owner)?;
            node_cmd.chain = Arc::new(TempoChainSpec::from_genesis(genesis));
        }
    }

    Ok(())
}

/// Rejects reth's debug consensus clients (`--debug.rpc-consensus-url`, `--debug.etherscan`)
/// when the Tempo consensus engine is active.
///
/// Reth's debug launcher drives the same beacon engine handle with new payloads and forkchoice
/// updates without any certificate checks, so it must not run next to the Tempo consensus or
/// certified follow stack.
fn ensure_no_debug_forkchoice_driver(cli: &TempoCli) -> eyre::Result<()> {
    if let Commands::Node(node_cmd) = &cli.command
        && node_cmd.ext.has_consensus_engine(node_cmd.dev.dev)
        && (node_cmd.debug.rpc_consensus_url.is_some() || node_cmd.debug.etherscan.is_some())
    {
        eyre::bail!(
            "--debug.rpc-consensus-url and --debug.etherscan drive forkchoice outside the Tempo consensus engine and are only allowed with --dev or --follow.nocertify"
        );
    }

    Ok(())
}

fn set_zone_factory_genesis_owner(genesis: &mut Genesis, owner: Address) -> eyre::Result<()> {
    let factory = genesis
        .alloc
        .get_mut(&ZONE_FACTORY_ADDRESS)
        .ok_or_eyre("DEV genesis is missing ZoneFactory")?;
    let storage = factory
        .storage
        .as_mut()
        .ok_or_eyre("DEV ZoneFactory is missing storage")?;
    storage.insert(B256::ZERO, B256::from(initial_zone_factory_config(owner)));
    Ok(())
}

/// Runs the Tempo node CLI.
pub fn tempo_main() -> eyre::Result<()> {
    tempo_main_with(TempoOverrides::default())
}

/// Runs the Tempo node CLI with programmatic startup overrides.
///
/// This is the embedding entrypoint for binaries that want the standard Tempo
/// CLI behavior plus programmatic hooks for behavior that cannot be expressed
/// through command-line arguments. [`tempo_main`] is equivalent to calling this
/// function with [`TempoOverrides::default`].
///
/// Overrides are applied after CLI parsing and before the execution node is
/// launched. See [`TempoOverrides`] for the currently supported hooks and an
/// example that injects additional transaction pool validation.
pub fn tempo_main_with(mut overrides: TempoOverrides) -> eyre::Result<()> {
    // A JIT backend launches this binary as its out-of-process compiler.
    #[cfg(feature = "jit")]
    if tempo_evm::jit::maybe_run_jit_helper()?.is_break() {
        return Ok(());
    }

    install_crypto_provider();

    reth_cli_util::sigsegv_handler::install();

    // XXX: ensures that the error source chain is preserved in
    // tracing-instrument generated error events. That is, this hook ensures
    // that functions instrumented like `#[instrument(err)]` will emit an event
    // that contains the entire error source chain.
    //
    // TODO: Can remove this if https://github.com/tokio-rs/tracing/issues/2648
    // ever gets addressed.
    tempo_eyre::install()
        .expect("must install the eyre error hook before constructing any eyre reports");

    // Enable backtraces unless a RUST_BACKTRACE value has already been explicitly provided.
    if std::env::var_os("RUST_BACKTRACE").is_none() {
        unsafe { std::env::set_var("RUST_BACKTRACE", "1") };
    }

    tempo_node::init_version_metadata(tempo_node::tempo_version_metadata!());
    defaults::init_defaults();

    // `tempo snapshot-manifest` and `tempo download` wrap the Reth variants, so they
    // cannot be added without colliding. Mutate those subcommands with the wrapped ones.
    let matches = match TempoCli::command()
        .about("Tempo")
        .mut_subcommand("snapshot-manifest", |_| snapshot_manifest::Args::command())
        .mut_subcommand("download", |_| snapshot_download::Args::command())
        .try_get_matches_from(std::env::args_os())
    {
        Ok(matches) => matches,
        Err(err) => {
            if err.kind() == clap::error::ErrorKind::InvalidSubcommand {
                // Unknown subcommand — try the extension launcher.
                let code = match tempo_ext::run(std::env::args_os()) {
                    Ok(code) => code,
                    Err(e) => {
                        eprintln!("{e}");
                        1
                    }
                };
                std::process::exit(code);
            }

            if matches!(
                err.kind(),
                clap::error::ErrorKind::DisplayHelp
                    | clap::error::ErrorKind::DisplayHelpOnMissingArgumentOrSubcommand
            ) {
                let _ = err.print();
                print_extensions_footer();
                std::process::exit(0);
            }

            err.exit();
        }
    };

    // Detect overwritten subcommands and directly run them as
    // `from_arg_matches` would map them to their original variants.
    match matches.subcommand() {
        Some(("snapshot-manifest", sub)) => return snapshot_manifest::run(sub),
        Some(("download", sub)) => {
            let runner =
                CliRunner::try_default_runtime().wrap_err("failed to build download runtime")?;
            let mut cli = match TempoCli::from_arg_matches(&matches) {
                Ok(cli) => cli,
                Err(err) => err.exit(),
            };

            if let Some(chain_spec) = cli.command.chain_spec() {
                cli.logs.log_file_directory = cli
                    .logs
                    .log_file_directory
                    .join(chain_spec.chain().to_string());
            }

            let mut tracing_app = cli.configure();
            tracing_app
                .init_tracing(&runner)
                .wrap_err("failed to initialize tracing")?;

            return snapshot_download::run_with_runner(sub, runner);
        }
        _ => {}
    }

    let mut cli = match TempoCli::from_arg_matches(&matches) {
        Ok(cli) => cli,
        Err(err) => err.exit(),
    };

    apply_tempo_cli_overrides(&mut cli)?;
    ensure_no_debug_forkchoice_driver(&cli)?;

    if let Commands::Node(node_cmd) = &cli.command
        && node_cmd.engine.share_sparse_trie_with_payload_builder
        && node_cmd.builder.max_payload_tasks != 1
    {
        eyre::bail!(
            "--engine.share-sparse-trie-with-payload-builder requires --builder.max-tasks to be 1 (got {})",
            node_cmd.builder.max_payload_tasks
        );
    }

    // If telemetry is enabled, set logs OTLP (conflicts_with in TelemetryArgs prevents both being set)
    let mut telemetry_config = None;
    if let Commands::Node(node_cmd) = &cli.command
        && let Some(config) = node_cmd
            .ext
            .telemetry
            .try_to_config()
            .wrap_err("failed to parse telemetry config")?
    {
        let consensus_pubkey = block_on_consensus_public_key(&node_cmd.ext.consensus)
            .wrap_err("failed parsing consensus key")?
            .map(|k| k.to_string());

        let peer_id = format!(
            "{:x}",
            node_cmd.peer_id().wrap_err("failed to derive peer id")?
        );

        // VictoriaMetrics does not support merging `extra_fields` query args like `extra_labels` for
        // metrics. A workaround for now is to directly hook into the `OTEL_RESOURCE_ATTRIBUTES` env var
        // used at startup to capture contextual information.
        let mut extra_attrs = vec![format!("peer_id={peer_id}")];
        if let Some(pubkey) = &consensus_pubkey {
            extra_attrs.push(format!("consensus_pubkey={pubkey}"));
        }

        let current = std::env::var("OTEL_RESOURCE_ATTRIBUTES").unwrap_or_default();
        let new_attrs = if current.is_empty() {
            extra_attrs.join(",")
        } else {
            format!("{current},{}", extra_attrs.join(","))
        };

        // SAFETY: called at startup before the OTEL SDK is initialised
        unsafe {
            std::env::set_var("OTEL_RESOURCE_ATTRIBUTES", &new_attrs);
        }

        // Set Reth logs OTLP. Consensus logs are exported as well via the same tracing system.
        cli.traces.logs_otlp = Some(config.logs_otlp_url.clone());

        telemetry_config = Some(config);
    }

    let use_storage_v3 = matches!(
        &cli.command,
        Commands::Node(cmd) if cmd.ext.use_storage_v3()
    );
    let is_node = matches!(cli.command, Commands::Node(_));

    let (consensus_startup_tx, consensus_startup_rx) = oneshot::channel::<(
        TempoFullNode,
        tempo_node::ExecutedState,
        TempoArgs,
        Option<tempo_node::gossip::TransportHandle>,
        tempo_node::Estimator,
    )>();
    let (consensus_dead_tx, mut consensus_dead_rx) = oneshot::channel();

    let shutdown_token = tokio_util::sync::CancellationToken::new();
    let cl_feed_state = consensus_feed::FeedStateHandle::new();

    let shutdown_token_clone = shutdown_token.clone();
    let cl_feed_state_clone = cl_feed_state.clone();

    let consensus_handle = thread::spawn(move || {
        // Exit early if we are not executing `tempo node` command.
        if !is_node {
            return Ok(());
        }

        let Some((node, executed_state, args, gossip_transport, estimator)) =
            futures::executor::block_on(
                shutdown_token_clone.run_until_cancelled(consensus_startup_rx),
            )
            .transpose()
            .wrap_err(
                "channel closed before consensus-relevant command line args \
                and a handle to the execution node could be received",
            )?
        else {
            return Ok(());
        };

        let datadir = node
            .config
            .datadir
            .clone()
            .resolve_datadir(node.chain_spec().chain());
        let consensus_storage = args
            .consensus
            .storage_dir
            .clone()
            .unwrap_or_else(|| datadir.data_dir().join("consensus"));

        install_hardware_metrics(HardwareMetricsConfig {
            datadir: datadir.data_dir().to_path_buf(),
            static_files_dir: datadir.static_files(),
            consensus_dir: consensus_storage.clone(),
        });

        if !args.has_consensus_engine(node.config.dev.dev) {
            return futures::executor::block_on(async move {
                shutdown_token_clone.cancelled().await;
                Ok(())
            });
        }

        info_span!("prepare_consensus").in_scope(|| {
            info!(
                path = %consensus_storage.display(),
                "determined directory for consensus data",
            )
        });

        #[expect(
            deprecated,
            reason = "Maintain backward compatibility until all nodes have been updated; \
                      V1 blob creation will be enabled in a followup."
        )]
        let runtime_config = commonware_runtime::tokio::Config::default()
            .with_tcp_nodelay(Some(true))
            .with_worker_threads(args.consensus.worker_threads)
            .with_storage_directory(consensus_storage)
            .with_storage_blob_layouts(
                commonware_runtime::BlobLayout::V0..=commonware_runtime::BlobLayout::V0,
            )
            .with_catch_panics(true);

        let runner = commonware_runtime::tokio::Runner::new(runtime_config);
        let ret = runner.start(async move |ctx| {
            let mut metrics_server = tempo_consensus::metrics::install(
                ctx.child("metrics"),
                args.consensus.metrics_address,
            )
            .fuse();

            // Start the unified metrics exporter if configured
            if let Some(config) = telemetry_config {
                let consensus_pubkey = args
                    .consensus
                    .public_key()
                    .await
                    .wrap_err("failed parsing consensus key")?
                    .map(|k| k.to_string());

                let prometheus_config = PrometheusMetricsConfig {
                    endpoint: config.metrics_prometheus_url,
                    interval: config.metrics_prometheus_interval,
                    auth_header: config.metrics_auth_header,
                    consensus_pubkey,
                    peer_id: format!("{:x}", node.network.peer_id()),
                };

                install_prometheus_metrics(ctx.child("telemetry_metrics"), prometheus_config)
                    .wrap_err("failed to start Prometheus metrics exporter")?;
            }

            let consensus_stack = if let Some(follow) = args.follow {
                let follow_url = follow
                    .resolve_url(&node.chain_spec())
                    .ok_or_eyre("No default follow URL for this chain")?;

                Either::Left(run_follow_stack(
                    ctx.child("follow"),
                    args.consensus,
                    follow_url,
                    args.follow_upstream_request_timeout.into_duration(),
                    Arc::new(node),
                    cl_feed_state_clone,
                    gossip_transport,
                ))
            } else {
                Either::Right(run_consensus_stack(
                    ctx.child("consensus"),
                    args.consensus,
                    Arc::new(node),
                    executed_state,
                    cl_feed_state_clone,
                    gossip_transport,
                    estimator,
                ))
            };

            tokio::pin!(consensus_stack);
            loop {
                tokio::select!(
                    biased;

                    () = shutdown_token_clone.cancelled() => {
                        break Ok(());
                    }

                    ret = &mut consensus_stack => {
                        break ret.and_then(|()| Err(eyre::eyre!(
                            "consensus stack exited unexpectedly"))
                        )
                        .wrap_err("consensus stack failed");
                    }

                    ret = &mut metrics_server, if !metrics_server.is_terminated() => {
                        let reason = match ret.wrap_err("task_panicked") {
                            Ok(Ok(())) => "unexpected regular exit".to_string(),
                            Ok(Err(err)) | Err(err) => format!("{err}"),
                        };

                        warn_span!("consensus_metrics").in_scope(|| {
                            warn!(reason, "the metrics server exited");
                        })
                    }
                )
            }
        });

        let _ = consensus_dead_tx.send(());
        ret
    });

    // Unified node launch path for BOTH `--storage.v2` (MDBX) and `--storage.v3` (evmdb-disk) backed by the top-level `TempoDb` bypass enum, running Commonware consensus
    // identically across both storage backends!
    if is_node {
        let Commands::Node(node_cmd) = cli.command else {
            unreachable!()
        };
        cli.logs.log_file_directory = cli
            .logs
            .log_file_directory
            .join(node_cmd.chain.chain().to_string());
        let runner = CliRunner::try_default_runtime()?
            .with_config(CliRunnerConfig::new().with_signal_handling(false));
        let _guard = cli.logs.init_tracing()?;

        // Reth's graceful shutdown terminates the engine once the launcher returns, also when it
        // returns early with an error. Cancelling then lets the consensus root's biased select exit
        // cleanly before engine calls fail.
        let cancel_consensus = shutdown_token.clone().drop_guard();
        let launcher_token = shutdown_token.clone();

        runner
            .run_command_until_exit(|ctx| async move {
                let _cancel_consensus = cancel_consensus;
                tokio::spawn({
                    let token = launcher_token.clone();
                    async move {
                        match shutdown_signal().await {
                            Ok(()) => info!("received shutdown signal"),
                            Err(err) => {
                                warn!(%err, "failed to listen for shutdown signals");
                                return;
                            }
                        }
                        token.cancel();
                    }
                });

                let reth_cli_commands::node::NodeCommand {
                    datadir,
                    config,
                    chain,
                    metrics,
                    instance,
                    with_unused_ports,
                    network,
                    rpc,
                    txpool,
                    builder,
                    debug,
                    db,
                    dev,
                    pruning,
                    engine,
                    era,
                    static_files,
                    storage,
                    jit,
                    ext: args,
                } = *node_cmd;

                engine.validate()?;

                let mut node_config = reth_node_builder::NodeConfig {
                    datadir,
                    config,
                    chain,
                    metrics,
                    instance,
                    network,
                    rpc,
                    txpool,
                    builder,
                    debug,
                    db,
                    dev,
                    pruning,
                    engine,
                    era,
                    static_files,
                    storage,
                    jit,
                };

                let data_dir = node_config.datadir();
                let tempo_db = if use_storage_v3 {
                    let evmdb_dir = data_dir.data_dir().join("evmdb");
                    let superblock_path = evmdb_dir.join(reth_tempodb::SUPERBLOCK_FILENAME);
                    let mdbx_dat = data_dir.db().join("mdbx.dat");
                    if !superblock_path.exists() && mdbx_dat.exists() {
                        info!(
                            source_mdbx = %data_dir.db().display(),
                            target_evmdb = %evmdb_dir.display(),
                            static_files = %data_dir.static_files().display(),
                            "Detected existing MDBX snapshot without evmdb.superblock; running automatic v2 -> v3 migration"
                        );
                        migrate_v2_to_v3(&data_dir.db(), &evmdb_dir, &data_dir.static_files())
                            .wrap_err("automatic MDBX -> evmdb-disk v3 migration failed")?;
                    }
                    info!(
                        path = ?evmdb_dir,
                        "Opening TempoDB (--storage.v3) evmdb-disk backend (zero libmdbx)"
                    );
                    reth_tempodb::TempoDb::Evmdb(Arc::new(reth_tempodb::TempoDbEnv::open_with_config(
                        &evmdb_dir,
                        storage_v3_node_config(),
                    )?))
                } else {
                    let db_path = data_dir.db();
                    info!(path = ?db_path, "Opening MDBX (--storage.v2) database");
                    let mdbx = reth_db::init_db(db_path, node_config.db.database_args())?
                        .with_metrics_if(node_config.db.metrics_enabled());
                    reth_tempodb::TempoDb::Mdbx(Arc::new(mdbx))
                };

                if with_unused_ports {
                    node_config = node_config.with_unused_ports();
                }

                let builder = reth_node_builder::NodeBuilder::new(node_config)
                    .with_database(tempo_db)
                    .with_launch_context(ctx.task_executor);

                if let Some(value) = args.consensus.message_backlog {
                    warn!(
                        flag = "--consensus.message-backlog",
                        value,
                        "deprecated flag ignored; P2P queue capacities are derived from peer-set limits and channel quotas"
                    );
                }
                if let Some(value) = &args.consensus.verification_mode {
                    warn!(
                        flag = "--consensus.verification-mode",
                        value,
                        "deprecated flag ignored; the node always uses deferred verification. \
                         The flag will be removed in a future release"
                    );
                }
                if let Some(value) = args.consensus.inactive_views_until_leader_skip {
                    warn!(
                        flag = "--consensus.inactive-views-until-leader-skip",
                        value,
                        "deprecated flag ignored; leader skipping is driven by --consensus.inactive-time-before-leader-skip"
                    );
                }

                // Register before launch because each RLPx session negotiates its
                // subprotocols during the handshake. The startup channel passes the
                // consensus half of the transport to the consensus thread.
                let (gossip_protocol_handler, gossip_transport) =
                    if args.has_gossip(builder.config().dev.dev) {
                        let (protocol_handler, transport) = tempo_node::gossip::init(
                            args.consensus.gossip_transport(args.follow.is_some()),
                            builder.task_executor(),
                        );
                        (Some(protocol_handler), Some(transport))
                    } else {
                        (None, None)
                    };

                let faucet_args = args.faucet_args.clone();
                let consensus_rpc_limits = Limits {
                    max_subscriptions: args.consensus_max_subscriptions,
                    max_subscriptions_per_connection: args.consensus_max_subscriptions_per_connection,
                    max_concurrent_lookups: args.consensus_max_concurrent_lookups,
                };
                let validator_key = args
                    .consensus
                    .public_key()
                    .await?
                    .map(|key| B256::from_slice(key.as_ref()));

                // Initialize Pyroscope profiling if enabled
                #[cfg(feature = "pyroscope")]
                let pyroscope_agent = if args.pyroscope_args.pyroscope_enabled {
                    let agent = pyroscope::PyroscopeAgent::builder(
                        &args.pyroscope_args.server_url,
                        &args.pyroscope_args.application_name,
                    )
                    .backend(pyroscope_pprofrs::pprof_backend(
                        pyroscope_pprofrs::PprofConfig::new()
                            .sample_rate(args.pyroscope_args.sample_rate)
                            .report_thread_id()
                            .report_thread_name(),
                    ))
                    .build()
                    .wrap_err("failed to build Pyroscope agent")?;

                    let agent = agent.start().wrap_err("failed to start Pyroscope agent")?;
                    info!(
                        server_url = %args.pyroscope_args.server_url,
                        application_name = %args.pyroscope_args.application_name,
                        "Pyroscope profiling enabled"
                    );

                    Some(agent)
                } else {
                    None
                };
                let chain_id = builder.config().chain.chain_id();

                // Resolve the bootnodes endpoint:
                // --tempo.bootnodes-endpoint=none -> disabled
                // otherwise -> use the provided/default URL
                let bootnodes_endpoint = match args.bootnodes_endpoint.trim() {
                    value if value.eq_ignore_ascii_case("none") => None,
                    url => Some(url.to_string()),
                };

                let tempo_node = overrides.apply_tempo_node({
                    let node = TempoNode::new(&args.node_args, validator_key);
                    match gossip_protocol_handler {
                        Some(protocol_handler) => node.with_finalization_cert_gossip(protocol_handler),
                        None => node,
                    }
                });
                let estimator = tempo_node
                    .payload_builder_builder()
                    .resolve_estimator(args.consensus.estimator_config())
                    .wrap_err("invalid proposal budget flags")?;
                // Share the overridden settings with both the payload builder and consensus.
                let tempo_node = tempo_node.with_estimator(estimator.clone());
                let executed_state = tempo_node.executed_state();

                let NodeHandle {
                    node,
                    node_exit_future,
                } = match launch_unless_cancelled(
                    &launcher_token,
                    tempo_node_launcher::launch(builder.node(tempo_node).apply(
                        |mut builder: WithLaunchContext<_>| {
                            // Uncertified follower mode: set debug RPC when certification is off
                            if args.is_following_uncertified() {
                                let follow_url = args
                                    .follow
                                    .as_ref()
                                    .and_then(|follow| follow.resolve_url(&builder.config().chain));
                                builder.config_mut().debug.rpc_consensus_url =
                                    follow_url.map(|url| url.expose().to_owned());
                            }

                            let has_consensus_engine =
                                args.has_consensus_engine(builder.config().dev.dev);

                            builder.extend_rpc_modules(move |ctx| {
                                if faucet_args.enabled {
                                    let faucet_ext = TempoFaucetExt::new(
                                        faucet_args.addresses(),
                                        faucet_args.amount(),
                                        faucet_args.provider(),
                                    );

                                    ctx.modules
                                        .merge_configured(faucet_ext.into_rpc())
                                        .wrap_err("failed to register faucet rpc module")?;
                                }

                                if has_consensus_engine {
                                    let module_config = ctx.modules.module_config();
                                    let mut missing = Vec::new();
                                    if cli::selection_lacks_consensus(module_config.http()) {
                                        missing.push("--http.api");
                                    }
                                    if cli::selection_lacks_consensus(module_config.ws()) {
                                        missing.push("--ws.api");
                                    }
                                    if !missing.is_empty() {
                                        warn!(
                                            flags = %missing.join(", "),
                                            "the consensus RPC module (consensus_*) is served on transports \
                                             whose module selection does not list it; this implicit activation \
                                             is deprecated and will be removed in a future release, add \
                                             `consensus` to the listed flags to keep serving it",
                                        );
                                    }

                                    let consensus_rpc =
                                        TempoConsensusRpc::new(cl_feed_state, consensus_rpc_limits);
                                    let without_connection_cap =
                                        consensus_rpc.without_connection_cap();
                                    ctx.modules
                                        .merge_http(consensus_rpc.clone().into_rpc())
                                        .wrap_err("failed to register consensus rpc module on http")?;
                                    ctx.modules
                                        .merge_ws(consensus_rpc.into_rpc())
                                        .wrap_err("failed to register consensus rpc module on ws")?;
                                    ctx.modules
                                        .merge_ipc(without_connection_cap.into_rpc())
                                        .wrap_err("failed to register consensus rpc module on ipc")?;
                                }

                                Ok(())
                            })
                        },
                    )),
                )
                .await
                {
                    Some(handle) => handle.wrap_err("failed launching execution node")?,
                    None => {
                        stop_consensus(&launcher_token, consensus_dead_rx).await;
                        return Ok::<(), eyre::Report>(());
                    }
                };

                // Fetch bootnodes from the endpoint in a background task and inject
                // them into the already-running discovery services.
                if let Some(endpoint) = bootnodes_endpoint {
                    let network = node.network.clone();
                    node.tasks().spawn_task(async move {
                        match fetch_bootnodes(&endpoint, chain_id).await {
                            Ok(nodes) if nodes.is_empty() => {}
                            Ok(nodes) => {
                                info!(
                                    chain_id,
                                    count = nodes.len(),
                                    endpoint,
                                    "fetched bootnodes from endpoint"
                                );
                                for node in &nodes {
                                    if let Some(discv4) = network.discv4() {
                                        discv4.add_node(*node);
                                    }
                                    network.add_peer_kind(
                                        node.id,
                                        None,
                                        node.tcp_addr(),
                                        Some(node.udp_addr()),
                                    );
                                }
                                if let Some(discv5) = network.discv5() {
                                    let enr_requests = nodes.iter().filter_map(|node| {
                                        match reth_discv5::BootNode::from_unsigned(*node) {
                                            Ok(boot_node) => Some(async move {
                                                if let Err(err) = discv5
                                                    .with_discv5(|d| {
                                                        d.request_enr(boot_node.to_string())
                                                    })
                                                    .await
                                                {
                                                    debug!(%err, %node, "failed adding boot node to discv5");
                                                }
                                            }),
                                            Err(err) => {
                                                warn!(%err, %node, "failed converting boot node for discv5");
                                                None
                                            }
                                        }
                                    });
                                    futures::future::join_all(enr_requests).await;
                                }
                            }
                            Err(err) => {
                                warn!(%err, endpoint, "failed to fetch bootnodes from endpoint");
                            }
                        }
                    });
                }

                // Hand execution node handle to Commonware consensus thread (identical for v2 & v3!).
                let _ = consensus_startup_tx
                    .send((node, executed_state, args, gossip_transport, estimator));

                let consensus_exited = tokio::select! {
                    result = node_exit_future => {
                        result.wrap_err("execution node exited with error")?;
                        tracing::info!("execution node exited");
                        false
                    }
                    _ = &mut consensus_dead_rx => {
                        tracing::info!("consensus node exited");
                        true
                    }
                    () = launcher_token.cancelled() => false,
                };
                if !consensus_exited {
                    stop_consensus(&launcher_token, consensus_dead_rx).await;
                }

                #[cfg(feature = "pyroscope")]
                if let Some(agent) = pyroscope_agent {
                    agent.shutdown();
                }

                Ok(())
            })
            .wrap_err("execution node failed")?;
    } else {
        let jit_args = match &cli.command {
            Commands::ReExecute(cmd) => cmd.jit.clone(),
            _ => Default::default(),
        };
        let components = move |spec: Arc<TempoChainSpec>| {
            let (evm_config, _) = tempo_node::node::build_evm_config(spec.clone(), &jit_args, None)
                .expect("failed to build EVM config");
            (evm_config, TempoConsensus::new(spec))
        };
        drop(consensus_startup_tx);
        drop(cl_feed_state);
        drop(overrides);
        cli.configure()
            .run_with_components::<TempoNode>(components, async move |_builder, _args| {
                unreachable!("Commands::Node is handled by the unified TempoDb launcher above")
            })
            .wrap_err("cli command failed")?;
    }

    shutdown_token.cancel();

    match consensus_handle.join() {
        Ok(Ok(())) => {}
        Ok(Err(err)) => return Err(err).wrap_err("consensus task exited with error"),
        Err(unwind) => std::panic::resume_unwind(unwind),
    }
    Ok(())
}

/// How long the node waits for consensus to stop before it shuts down execution anyway.
const CONSENSUS_SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(10);

/// Resolves on the first SIGINT, or SIGTERM on unix.
async fn shutdown_signal() -> std::io::Result<()> {
    #[cfg(unix)]
    {
        let mut sigterm =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
        tokio::select! {
            result = tokio::signal::ctrl_c() => result,
            _ = sigterm.recv() => Ok(()),
        }
    }
    #[cfg(not(unix))]
    tokio::signal::ctrl_c().await
}

/// Runs `launch` to completion, or returns `None` once `token` is cancelled.
async fn launch_unless_cancelled<T>(
    token: &CancellationToken,
    launch: impl Future<Output = T>,
) -> Option<T> {
    tokio::select! {
        biased;
        () = token.cancelled() => None,
        result = launch => Some(result),
    }
}

/// Cancels consensus and waits until its thread exits, at most [`CONSENSUS_SHUTDOWN_TIMEOUT`].
///
/// `consensus_dead` resolves when the consensus thread exits, either by a send or by dropping its
/// sender.
async fn stop_consensus(token: &CancellationToken, consensus_dead: oneshot::Receiver<()>) {
    token.cancel();
    if tokio::time::timeout(CONSENSUS_SHUTDOWN_TIMEOUT, consensus_dead)
        .await
        .is_err()
    {
        warn!(
            timeout = ?CONSENSUS_SHUTDOWN_TIMEOUT,
            "consensus did not stop in time, shutting down execution anyway",
        );
    }
}

/// L0 size used while migrating, so the import writes a few large slabs rather than thousands of
/// 64 MiB ones.
const MIGRATION_MAX_L0_BYTES: u64 = 4 * 1024 * 1024 * 1024;

/// L0 size at which a running `storage.v3` node flushes a checkpoint slab.
const NODE_MAX_L0_BYTES: u64 = 1024 * 1024 * 1024;

/// `storage.v3` store configuration for running a node.
///
/// Reth's `AccountsTrie` and `StoragesTrie` tables are stored so state roots stay incremental,
/// and automatic L1 -> L2 compaction is disabled because it rewrites every slab into one in memory.
/// Without compaction every checkpoint flush adds a slab and a superblock holds at most 96, so L0
/// is flushed at 1 GiB rather than 64 MiB.
///
/// Transaction cursors map immutable 4 KiB pages. `TEMPO_STORAGE_V3_O_DIRECT=1` selects
/// direct I/O for raw and batched prewarm requests, not for cursor reads.
fn storage_v3_node_config() -> reth_tempodb::TempoDbConfig {
    let o_direct = std::env::var("TEMPO_STORAGE_V3_O_DIRECT").is_ok_and(|v| v == "1");
    reth_tempodb::TempoDbConfig::default()
        .with_o_direct(o_direct)
        .with_skip_trie_writes(false)
        .with_l1_compaction_trigger(0)
        .with_max_l0_bytes(NODE_MAX_L0_BYTES)
}

/// Automatically migrates an existing MDBX (v2) datadir at `mdbx_dir` into an `evmdb-disk`
/// (`--storage.v3`) directory at `evmdb_dir`, leaving `static_files/`, `rocksdb/`, and
/// `db/mdbx.dat` completely untouched.
///
/// Copies the packed trie tables along with the hashed state so reth can compute
/// incremental roots. Publishes the directory only after the checkpoint is durable.
pub fn migrate_v2_to_v3(
    mdbx_dir: &std::path::Path,
    evmdb_dir: &std::path::Path,
    static_files_dir: &std::path::Path,
) -> eyre::Result<()> {
    use alloy_consensus::BlockHeader as _;
    use reth_db::open_db_read_only;
    use reth_db_api::{
        cursor::{DbCursorRO, DbDupCursorRO},
        database::Database,
        table::{DupSort, Table},
        tables,
        transaction::{DbTx, DbTxMut},
    };
    use reth_provider::{HeaderProvider as _, providers::StaticFileProvider};
    use std::time::Instant;
    use tempo_primitives::{TempoHeader, TempoPrimitives, TempoReceipt, TempoTxEnvelope};

    const BATCH_SIZE: usize = 25_000;

    fn stream_table<T: Table>(
        mdbx_tx: &impl DbTx,
        tempodb: &reth_tempodb::TempoDbEnv,
    ) -> eyre::Result<usize> {
        // Snapshots written by older nodes lack tables added since (e.g. BlockAccessLists).
        const MDBX_NOTFOUND: i32 = -30798;
        let mut cursor = match mdbx_tx.cursor_read::<T>() {
            Ok(cursor) => cursor,
            Err(reth_db_api::DatabaseError::Open(info)) if info.code == MDBX_NOTFOUND => {
                info!(table = T::NAME, "v2 -> v3 migration skipping table missing from MDBX");
                return Ok(0);
            }
            Err(err) => return Err(err.into()),
        };
        let mut walker = cursor.walk(None)?;
        let mut total = 0usize;
        let mut in_batch = 0usize;
        let mut tx_mut = tempodb.tx_mut()?;
        let table_start = Instant::now();

        while let Some(entry) = walker.next() {
            let (k, v) = entry?;
            tx_mut.put::<T>(k, v)?;
            total += 1;
            in_batch += 1;
            if in_batch >= BATCH_SIZE {
                tx_mut.commit()?;
                tx_mut = tempodb.tx_mut()?;
                in_batch = 0;
            }
            if total % 20_000_000 == 0 {
                let secs = table_start.elapsed().as_secs_f64();
                info!(
                    table = T::NAME,
                    entries = total,
                    entries_per_sec = (total as f64 / secs) as u64,
                    elapsed_s = secs as u64,
                    "v2 -> v3 migration progress"
                );
            }
        }
        info!(
            table = T::NAME,
            entries = total,
            elapsed_ms = table_start.elapsed().as_millis(),
            "v2 -> v3 migrated table"
        );
        if in_batch > 0 {
            tx_mut.commit()?;
        } else {
            tx_mut.abort();
        }
        Ok(total)
    }

    /// One unit of bulk-load work: either a slice of one key's duplicates, bounded by indices
    /// into the table's subkey boundaries, or a run of whole keys.
    enum BulkTask {
        Slice { key: B256, lo: Option<usize>, hi: Option<usize> },
        Keys { first: B256, last: B256 },
    }

    /// Copies a dupsort table keyed by `B256` straight into slabs on several threads.
    ///
    /// Storage in bloated databases sits under a handful of accounts, so splitting on the key alone
    /// leaves most threads idle. The work is cut into ascending (key, subkey range) tasks instead,
    /// and the tasks are split into one contiguous run per worker, balanced by an estimate of how
    /// much data each task holds. Each worker streams its run into a single slab, so the slabs
    /// cover disjoint key ranges and a range read only has to open the one slab holding its keys.
    fn bulk_load_table<T>(
        mdbx_db: &reth_db::DatabaseEnv,
        writer: &reth_tempodb::BulkSlabWriter,
        bounds: Vec<T::SubKey>,
        subkey_of: fn(&T::Value) -> T::SubKey,
    ) -> eyre::Result<u64>
    where
        T: DupSort<Key = B256>,
        T::SubKey: Clone + Sync,
    {
        use reth_db_api::table::Encode as _;

        // Each worker writes at most one slab, and a superblock holds at most 96, so this also
        // bounds how many slabs the migration leaves behind.
        let workers = std::thread::available_parallelism()
            .map_or(8, |n| n.get())
            .clamp(4, 24);
        let table_start = Instant::now();
        let encoded_bounds: Vec<Vec<u8>> = bounds
            .iter()
            .map(|bound| bound.clone().encode().as_ref().to_vec())
            .collect();

        let keys = {
            let tx = mdbx_db.tx()?;
            let mut cursor = tx.cursor_dup_read::<T>()?;
            let mut keys = Vec::new();
            let mut entry = cursor.first()?;
            while let Some((key, _)) = entry {
                keys.push(key);
                entry = cursor.next_no_dup()?;
            }
            keys
        };
        const MAX_SLICE_TASKS: usize = 1 << 20;
        let mut tasks = Vec::new();
        if keys.len() * (bounds.len() + 1) <= MAX_SLICE_TASKS {
            for &key in &keys {
                for slice in 0..=bounds.len() {
                    tasks.push(BulkTask::Slice {
                        key,
                        lo: slice.checked_sub(1),
                        hi: (slice < bounds.len()).then_some(slice),
                    });
                }
            }
        } else {
            let chunk = keys.len().div_ceil(workers * 64).max(1);
            for run in keys.chunks(chunk) {
                tasks.push(BulkTask::Keys { first: run[0], last: run[run.len() - 1] });
            }
        }
        // Estimate how much data each task holds: a key whose duplicates reach past the middle
        // subkey bound is spread over all its slices, so each of them gets a full share, while a
        // smaller key only gets a token weight on its first slice.
        let weights: Vec<u64> = {
            let tx = mdbx_db.tx()?;
            let mut cursor = tx.cursor_dup_read::<T>()?;
            let mid = bounds.len() / 2;
            let mut weights = Vec::with_capacity(tasks.len());
            let mut big: Option<(B256, bool)> = None;
            for task in &tasks {
                match task {
                    BulkTask::Slice { key, lo, .. } => {
                        let is_big = match big {
                            Some((k, b)) if k == *key => b,
                            _ => {
                                let b = !bounds.is_empty()
                                    && cursor
                                        .seek_by_key_subkey(*key, bounds[mid].clone())?
                                        .is_some();
                                big = Some((*key, b));
                                b
                            }
                        };
                        weights.push(if is_big { 256 } else if lo.is_none() { 1 } else { 0 });
                    }
                    BulkTask::Keys { .. } => weights.push(1),
                }
            }
            weights
        };
        let total_weight: u64 = weights.iter().sum::<u64>().max(1);
        let mut runs: Vec<std::ops::Range<usize>> = Vec::with_capacity(workers);
        {
            let mut start = 0usize;
            let mut acc = 0u64;
            for (index, weight) in weights.iter().enumerate() {
                acc += weight;
                let target = total_weight * (runs.len() as u64 + 1) / workers as u64;
                if acc >= target && runs.len() + 1 < workers {
                    runs.push(start..index + 1);
                    start = index + 1;
                }
            }
            runs.push(start..tasks.len());
        }

        let total = std::thread::scope(|scope| {
            let handles: Vec<_> = runs
                .into_iter()
                .map(|run| {
                    let (tasks, bounds, encoded_bounds) = (&tasks, &bounds, &encoded_bounds);
                    let mut next_task = run.start;
                    scope.spawn(move || -> eyre::Result<u64> {
                        let tx = mdbx_db.tx()?;
                        let mut cursor = tx.cursor_dup_read::<T>()?;
                        let mut read_error = None;
                        let mut current: Option<usize> = None;
                        let entries = std::iter::from_fn(|| {
                            loop {
                                if read_error.is_some() {
                                    return None;
                                }
                                let (index, entry) = match current {
                                    None => {
                                        let index = next_task;
                                        if index >= run.end {
                                            return None;
                                        }
                                        next_task += 1;
                                        let task = &tasks[index];
                                        let entry = match task {
                                            BulkTask::Slice { key, lo: Some(lo), .. } => cursor
                                                .seek_by_key_subkey(*key, bounds[*lo].clone())
                                                .map(|value| value.map(|value| (*key, value))),
                                            BulkTask::Slice { key, lo: None, .. } => {
                                                cursor.seek_exact(*key)
                                            }
                                            BulkTask::Keys { first, .. } => cursor.seek(*first),
                                        };
                                        (index, entry)
                                    }
                                    Some(index) => {
                                        let entry = match &tasks[index] {
                                            BulkTask::Slice { .. } => cursor.next_dup(),
                                            BulkTask::Keys { .. } => cursor.next(),
                                        };
                                        (index, entry)
                                    }
                                };
                                let entry = match entry {
                                    Ok(entry) => entry,
                                    Err(err) => {
                                        read_error = Some(err);
                                        return None;
                                    }
                                };
                                let in_task = entry.as_ref().is_some_and(|(key, value)| {
                                    match &tasks[index] {
                                        BulkTask::Slice { key: task_key, hi, .. } => {
                                            key == task_key
                                                && hi.is_none_or(|hi| {
                                                    subkey_of(value).encode().as_ref()
                                                        < encoded_bounds[hi].as_slice()
                                                })
                                        }
                                        BulkTask::Keys { last, .. } => key <= last,
                                    }
                                });
                                if in_task {
                                    current = Some(index);
                                    return entry;
                                }
                                current = None;
                            }
                        });
                        let count = writer.write_sorted::<T>(entries)?;
                        if let Some(err) = read_error {
                            return Err(err.into());
                        }
                        Ok(count)
                    })
                })
                .collect();
            handles.into_iter().try_fold(0u64, |total, handle| {
                let count = handle
                    .join()
                    .map_err(|_| eyre::eyre!("v2 -> v3 migration worker panicked"))??;
                Ok::<_, eyre::Report>(total + count)
            })
        })?;

        info!(
            table = T::NAME,
            entries = total,
            keys = keys.len(),
            tasks = tasks.len(),
            workers,
            elapsed_ms = table_start.elapsed().as_millis(),
            "v2 -> v3 migrated table"
        );
        Ok(total)
    }


    let start = Instant::now();
    // Build the store in a staging directory and rename it into place only once it is complete,
    // so an interrupted migration never leaves a half-written evmdb directory that later boots open.
    let final_dir = evmdb_dir;
    let staging_dir = final_dir.with_extension("migrating");
    for stale in [staging_dir.as_path(), final_dir] {
        if stale.exists() {
            warn!(path = %stale.display(), "removing incomplete evmdb directory from an earlier migration");
            std::fs::remove_dir_all(stale)
                .wrap_err_with(|| format!("failed to remove {}", stale.display()))?;
        }
    }
    let evmdb_dir = staging_dir.as_path();
    std::fs::create_dir_all(evmdb_dir).wrap_err_with(|| {
        format!(
            "failed to create evmdb target directory {}",
            evmdb_dir.display()
        )
    })?;

    // The copy takes far longer than reth's default 5 minute read-transaction limit.
    let mdbx_args = reth_db::mdbx::DatabaseArguments::default().with_max_read_transaction_duration(
        Some(reth_db::mdbx::MaxReadTransactionDuration::Unbounded),
    );
    let mdbx_db = open_db_read_only(mdbx_dir, mdbx_args)
        .wrap_err_with(|| format!("failed to open source MDBX read-only at {}", mdbx_dir.display()))?;
    let mdbx_tx = mdbx_db
        .tx()
        .wrap_err("failed to open read-only MDBX transaction")?;

    // The storage tables hold nearly all of the data and go straight into slabs, written in
    // parallel; every other table goes through the store once it is opened on top of them.
    let bulk = reth_tempodb::BulkSlabWriter::new(evmdb_dir)?;
    let hashed_storages = bulk_load_table::<tables::HashedStorages>(
        &mdbx_db,
        &bulk,
        (1..=255u8)
            .map(|byte| {
                let mut subkey = B256::ZERO;
                subkey[0] = byte;
                subkey
            })
            .collect(),
        |entry| entry.key,
    )
        .wrap_err("failed migrating HashedStorages")?;
    let storages_trie = bulk_load_table::<tables::PackedStoragesTrie>(
        &mdbx_db,
        &bulk,
        (1..=255u8)
            .map(|byte| reth_trie_common::PackedStoredNibblesSubKey::from(vec![byte >> 4, byte & 0xf]))
            .collect(),
        |entry| entry.nibbles.clone(),
    )
        .wrap_err("failed migrating StoragesTrie")?;
    bulk.finish()
        .wrap_err("failed to register bulk-loaded slabs")?;

    let tempodb = reth_tempodb::TempoDbEnv::open_with_config(
        evmdb_dir,
        storage_v3_node_config().with_max_l0_bytes(MIGRATION_MAX_L0_BYTES),
    )
    .wrap_err_with(|| {
        format!(
            "failed to open destination evmdb-disk store at {}",
            evmdb_dir.display()
        )
    })?;

    // The smaller tables go through the normal write path.
    let plain_accounts = stream_table::<tables::PlainAccountState>(&mdbx_tx, &tempodb)
        .wrap_err("failed migrating PlainAccountState")?;
    let plain_storages = stream_table::<tables::PlainStorageState>(&mdbx_tx, &tempodb)
        .wrap_err("failed migrating PlainStorageState")?;
    let hashed_accounts = stream_table::<tables::HashedAccounts>(&mdbx_tx, &tempodb)
        .wrap_err("failed migrating HashedAccounts")?;
    let bytecodes = stream_table::<tables::Bytecodes>(&mdbx_tx, &tempodb)
        .wrap_err("failed migrating Bytecodes")?;
    // Keep reth's stored trie nodes so state roots are computed incrementally instead of from
    // every hashed leaf on each block.
    let accounts_trie = stream_table::<tables::PackedAccountsTrie>(&mdbx_tx, &tempodb)
        .wrap_err("failed migrating AccountsTrie")?;

    // Stream canonical indices, headers, bodies, txs, receipts, history, changesets, and metadata.
    let _ = stream_table::<tables::CanonicalHeaders>(&mdbx_tx, &tempodb)?;
    let _ = stream_table::<tables::HeaderTerminalDifficulties>(&mdbx_tx, &tempodb)?;
    let _ = stream_table::<tables::HeaderNumbers>(&mdbx_tx, &tempodb)?;
    let _ = stream_table::<tables::Headers<TempoHeader>>(&mdbx_tx, &tempodb)?;
    let _ = stream_table::<tables::BlockBodyIndices>(&mdbx_tx, &tempodb)?;
    let _ = stream_table::<tables::BlockOmmers<TempoHeader>>(&mdbx_tx, &tempodb)?;
    let _ = stream_table::<tables::BlockWithdrawals>(&mdbx_tx, &tempodb)?;
    let _ = stream_table::<tables::BlockAccessLists>(&mdbx_tx, &tempodb)?;
    let _ = stream_table::<tables::BlockAccessListBlockNumbers>(&mdbx_tx, &tempodb)?;
    let _ = stream_table::<tables::Transactions<TempoTxEnvelope>>(&mdbx_tx, &tempodb)?;
    let _ = stream_table::<tables::TransactionHashNumbers>(&mdbx_tx, &tempodb)?;
    let _ = stream_table::<tables::TransactionBlocks>(&mdbx_tx, &tempodb)?;
    let _ = stream_table::<tables::TransactionSenders>(&mdbx_tx, &tempodb)?;
    let _ = stream_table::<tables::Receipts<TempoReceipt>>(&mdbx_tx, &tempodb)?;
    let _ = stream_table::<tables::AccountsHistory>(&mdbx_tx, &tempodb)?;
    let _ = stream_table::<tables::StoragesHistory>(&mdbx_tx, &tempodb)?;
    let _ = stream_table::<tables::AccountChangeSets>(&mdbx_tx, &tempodb)?;
    let _ = stream_table::<tables::StorageChangeSets>(&mdbx_tx, &tempodb)?;
    let _ = stream_table::<tables::StageCheckpoints>(&mdbx_tx, &tempodb)?;
    let _ = stream_table::<tables::StageCheckpointProgresses>(&mdbx_tx, &tempodb)?;
    let _ = stream_table::<tables::PruneCheckpoints>(&mdbx_tx, &tempodb)?;
    let _ = stream_table::<tables::VersionHistory>(&mdbx_tx, &tempodb)?;
    let _ = stream_table::<tables::ChainState>(&mdbx_tx, &tempodb)?;
    let _ = stream_table::<tables::Metadata>(&mdbx_tx, &tempodb)?;

    // Determine tip checkpoint metadata from static_files (read-only) or MDBX Headers/CanonicalHeaders.
    let mut tip_block = 0u64;
    let mut tip_hash = B256::ZERO;
    let mut tip_state_root = B256::ZERO;
    let mut static_file_tip = 0u64;

    if static_files_dir.exists()
        && let Ok(sf) = StaticFileProvider::<TempoPrimitives>::read_only(static_files_dir)
        && let Some(highest) =
            sf.get_highest_static_file_block(reth_provider::StaticFileSegment::Headers)
    {
        static_file_tip = highest;
        tip_block = highest;
        if let Ok(Some(sealed)) = sf.sealed_header(highest) {
            tip_hash = sealed.hash();
            tip_state_root = sealed.header().state_root();
        }
    }

    if tip_block == 0 {
        if let Ok(mut cur) = mdbx_tx.cursor_read::<tables::Headers<TempoHeader>>()
            && let Ok(Some((bn, hdr))) = cur.last()
        {
            tip_block = bn;
            tip_state_root = hdr.state_root();
            if let Ok(Some(h)) = mdbx_tx.get::<tables::CanonicalHeaders>(bn) {
                tip_hash = h;
            }
        } else if let Ok(mut cur) = mdbx_tx.cursor_read::<tables::CanonicalHeaders>()
            && let Ok(Some((bn, h))) = cur.last()
        {
            tip_block = bn;
            tip_hash = h;
        }
    }

    // Flush immutable L1 slab and atomically write dual-slot CRC32C evmdb.superblock (S >= C).
    let receipt = tempodb
        .flush_checkpoint(
            tip_block,
            tip_hash,
            tip_state_root,
            static_file_tip.max(tip_block),
        )
        .wrap_err("failed to flush evmdb-disk checkpoint during v2 -> v3 migration")?;
    tempodb
        .wait_background()
        .wrap_err("failed waiting for evmdb-disk background jobs after migration")?;
    drop(tempodb);
    std::fs::rename(evmdb_dir, final_dir).wrap_err_with(|| {
        format!(
            "failed to move migrated store {} into place at {}",
            evmdb_dir.display(),
            final_dir.display()
        )
    })?;
    if let Some(parent) = final_dir.parent() {
        std::fs::File::open(parent)
            .and_then(|dir| dir.sync_all())
            .wrap_err_with(|| format!("failed to sync {}", parent.display()))?;
    }

    info!(
        plain_accounts,
        plain_storages,
        hashed_accounts,
        hashed_storages,
        bytecodes,
        accounts_trie,
        storages_trie,
        checkpoint_block = receipt.checkpoint_block,
        flushed_entries = receipt.flushed_entries,
        flushed_bytes = receipt.flushed_bytes,
        elapsed_ms = start.elapsed().as_millis(),
        "Automatic v2 -> v3 migration into evmdb/ complete (static_files/, rocksdb/, db/mdbx.dat untouched)"
    );
    Ok(())
}

/// Creates a temporary directory on tmpfs where available.
///
/// For tests whose runtime is dominated by fsync or syncfs latency on the CI disk, which is
/// shared with node tests, rather than by the behavior they check.
#[cfg(test)]
pub(crate) fn tmpfs_tempdir() -> tempfile::TempDir {
    #[cfg(target_os = "linux")]
    if let Ok(dir) = tempfile::tempdir_in("/dev/shm") {
        return dir;
    }
    tempfile::tempdir().unwrap()
}

#[cfg(test)]
mod tests {
    use std::{
        collections::BTreeMap,
        sync::{Arc, Once, mpsc},
        time::Duration,
    };

    use alloy_genesis::GenesisAccount;
    use alloy_primitives::{Address, B256, Bytes, address};
    use clap::{CommandFactory, FromArgMatches, Parser};

    use super::*;
    use crate::follow::FollowMode;
    use reth_ethereum::cli::Commands;
    use tempo_consensus::follow::upstream::UpstreamUrl;
    use tempo_contracts::precompiles::{
        ZONE_FACTORY_ADDRESS, ZONE_MESSENGER_ADDRESS, ZONE_PORTAL_IMPL_ADDRESS,
        ZONE_VERIFIER_ADDRESS, initial_zone_factory_config,
    };
    use tokio_util::sync::CancellationToken;

    #[test]
    fn consensus_is_cancelled_before_execution_graceful_shutdown() {
        let runner = CliRunner::try_default_runtime().unwrap();
        let token = CancellationToken::new();
        let cancel_consensus = token.clone().drop_guard();
        let (observed_tx, observed_rx) = mpsc::channel();
        let execution_result: eyre::Result<()> = runner.run_command_until_exit(|ctx| async move {
            let _cancel_consensus = cancel_consensus;
            // Reth's engine terminates on this same signal.
            ctx.task_executor
                .spawn_with_graceful_shutdown_signal(async move |exit| {
                    let _guard = exit.await;
                    observed_tx.send(token.is_cancelled()).unwrap();
                });
            Ok(())
        });
        execution_result.unwrap();
        assert!(observed_rx.recv_timeout(Duration::from_secs(5)).unwrap());
    }

    fn init_defaults_once() {
        static INIT: Once = Once::new();
        INIT.call_once(defaults::init_defaults);
    }

    #[test]
    fn txpool_filter_defaults_empty_and_parses_address_list_or_file() {
        let cli = TempoCli::try_parse_from(["tempo", "node", "--dev"]).unwrap();
        let Commands::Node(node_cmd) = cli.command else {
            panic!("expected node command");
        };
        assert!(node_cmd.ext.node_args.txpool_filter.is_none());

        let cli = TempoCli::try_parse_from([
            "tempo",
            "node",
            "--dev",
            "--txpool.filter",
            "0x0000000000000000000000000000000000000001,0x0000000000000000000000000000000000000002",
        ])
        .unwrap();
        let Commands::Node(node_cmd) = cli.command else {
            panic!("expected node command");
        };
        let filter = node_cmd.ext.node_args.txpool_filter.as_ref().unwrap();
        assert_eq!(filter.len(), 2);
        assert!(filter.contains(&Address::with_last_byte(1)));
        assert!(filter.contains(&Address::with_last_byte(2)));

        let file = tempfile::NamedTempFile::new().unwrap();
        std::fs::write(
            file.path(),
            "0x0000000000000000000000000000000000000003\n\n\
             0x0000000000000000000000000000000000000004, \
             0x0000000000000000000000000000000000000005,\
             0x0000000000000000000000000000000000000003\n",
        )
        .unwrap();
        let cli = TempoCli::try_parse_from([
            "tempo",
            "node",
            "--dev",
            "--txpool.filter",
            file.path().to_str().unwrap(),
        ])
        .unwrap();
        let Commands::Node(node_cmd) = cli.command else {
            panic!("expected node command");
        };
        let filter = node_cmd.ext.node_args.txpool_filter.as_ref().unwrap();
        assert_eq!(filter.len(), 3);
        assert!(filter.contains(&Address::with_last_byte(3)));
        assert!(filter.contains(&Address::with_last_byte(4)));
        assert!(filter.contains(&Address::with_last_byte(5)));
    }

    #[test]
    fn txpool_filter_reports_invalid_file_entry() {
        let file = tempfile::NamedTempFile::new().unwrap();
        std::fs::write(
            file.path(),
            "0x0000000000000000000000000000000000000001\nnot-an-address\n",
        )
        .unwrap();

        let error = TempoCli::try_parse_from([
            "tempo",
            "node",
            "--dev",
            "--txpool.filter",
            file.path().to_str().unwrap(),
        ])
        .unwrap_err()
        .to_string();

        assert!(error.contains(file.path().to_str().unwrap()));
        assert!(error.contains("invalid address `not-an-address` on line 2"));
    }

    fn parse_follow(args: &[&str]) -> Option<FollowMode> {
        parse_node_args(args).follow
    }

    fn parse_node_args(args: &[&str]) -> TempoArgs {
        let cli = TempoCli::try_parse_from(args).unwrap();
        let Commands::Node(node_cmd) = cli.command else {
            panic!("expected node command");
        };
        node_cmd.ext
    }

    fn apply_node_overrides(args: &[&str]) -> Arc<TempoChainSpec> {
        init_defaults_once();

        let mut cli = TempoCli::try_parse_from(args).unwrap();
        apply_tempo_cli_overrides(&mut cli).unwrap();
        let Commands::Node(node_cmd) = cli.command else {
            panic!("expected node command");
        };
        node_cmd.chain
    }

    fn assert_zone_factory_alloc(chain_spec: &TempoChainSpec, owner: Address) {
        let expected_factory = GenesisAccount {
            code: Some(Bytes::from_static(&[0xef])),
            storage: Some(BTreeMap::from([(
                B256::ZERO,
                B256::from(initial_zone_factory_config(owner)),
            )])),
            ..Default::default()
        };
        assert_eq!(
            chain_spec.genesis().alloc.get(&ZONE_FACTORY_ADDRESS),
            Some(&expected_factory)
        );

        for address in [
            ZONE_PORTAL_IMPL_ADDRESS,
            ZONE_VERIFIER_ADDRESS,
            ZONE_MESSENGER_ADDRESS,
        ] {
            assert_eq!(
                chain_spec.genesis().alloc.get(&address),
                super::DEV.genesis().alloc.get(&address),
                "dev mnemonic override must not modify shared Zone runtimes"
            );
        }
    }

    #[test]
    fn default_dev_mnemonic_owns_zone_factory_genesis_alloc() {
        let chain_spec = apply_node_overrides(&["tempo", "node", "--dev"]);

        assert_eq!(chain_spec.genesis_hash(), super::DEV.genesis_hash());
        assert_zone_factory_alloc(
            &chain_spec,
            address!("0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266"),
        );
    }

    #[test]
    fn custom_dev_mnemonic_owns_zone_factory_genesis_alloc() {
        let chain_spec = apply_node_overrides(&[
            "tempo",
            "node",
            "--dev",
            "--dev.mnemonic",
            "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about",
        ]);

        assert_zone_factory_alloc(
            &chain_spec,
            address!("0x9858EfFD232B4033E47d90003D41EC34EcaEda94"),
        );
    }

    #[test]
    fn non_dev_chains_are_not_modified() {
        init_defaults_once();

        let mut cli =
            TempoCli::try_parse_from(["tempo", "node", "--dev", "--chain=mainnet"]).unwrap();
        let Commands::Node(node_cmd) = &cli.command else {
            panic!("expected node command");
        };
        let original_chain = node_cmd.chain.clone();

        apply_tempo_cli_overrides(&mut cli).unwrap();
        let Commands::Node(node_cmd) = cli.command else {
            panic!("expected node command");
        };

        assert_eq!(node_cmd.chain.genesis_hash(), original_chain.genesis_hash());
        assert_eq!(node_cmd.chain.genesis(), original_chain.genesis());
    }

    #[test]
    fn wrapped_download_matches_parse_for_tracing() {
        init_defaults_once();

        let matches = TempoCli::command()
            .mut_subcommand("download", |_| snapshot_download::Args::command())
            .try_get_matches_from([
                "tempo",
                "download",
                "--manifest-url",
                "https://snap/manifest.json",
                "--datadir",
                "/d",
                "--skip-consensus=false",
                "--log.stdout.filter",
                "debug",
            ])
            .unwrap();

        let cli = TempoCli::from_arg_matches(&matches).unwrap();

        assert!(matches!(cli.command, Commands::Download(_)));
        assert_eq!(cli.logs.log_stdout_filter, "debug");
    }

    #[test]
    fn follow_arg_parses_to_expected_mode() {
        init_defaults_once();

        assert_eq!(parse_follow(&["tempo", "node", "--dev"]), None);
        // `--follow` without a value falls back to the `auto` default.
        assert_eq!(
            parse_follow(&["tempo", "node", "--dev", "--follow"]),
            Some(FollowMode::Auto)
        );
        assert_eq!(
            parse_follow(&["tempo", "node", "--dev", "--follow", "auto"]),
            Some(FollowMode::Auto)
        );
        assert_eq!(
            parse_follow(&["tempo", "node", "--dev", "--follow", "ws://upstream:8546"]),
            Some(FollowMode::Url(UpstreamUrl::new("ws://upstream:8546")))
        );
    }

    #[test]
    fn follow_certification_defaults() {
        init_defaults_once();

        let cli = TempoCli::try_parse_from(["tempo", "node", "--follow"]).unwrap();
        let Commands::Node(node_cmd) = cli.command else {
            panic!("expected node command");
        };

        assert!(!node_cmd.ext.is_following_uncertified());
        assert!(node_cmd.ext.has_consensus_engine(false));
    }

    #[test]
    fn debug_consensus_clients_rejected_with_consensus_engine() {
        init_defaults_once();

        let rejected = [
            // certified follow
            &[
                "tempo",
                "node",
                "--follow",
                "--debug.rpc-consensus-url",
                "ws://127.0.0.1:8546",
            ][..],
            &["tempo", "node", "--follow", "--debug.etherscan"],
            // validator mode
            &[
                "tempo",
                "node",
                "--consensus.signing-key",
                "unused-signing-key",
                "--debug.rpc-consensus-url",
                "ws://127.0.0.1:8546",
            ],
        ];
        for args in rejected {
            let cli = TempoCli::try_parse_from(args).unwrap();
            let err = ensure_no_debug_forkchoice_driver(&cli).unwrap_err();
            assert!(
                err.to_string()
                    .contains("only allowed with --dev or --follow.nocertify"),
                "{args:?}: {err}"
            );
        }
    }

    #[test]
    fn debug_consensus_clients_allowed_without_consensus_engine() {
        init_defaults_once();

        let allowed = [
            &[
                "tempo",
                "node",
                "--follow",
                "--follow.nocertify",
                "--debug.rpc-consensus-url",
                "ws://127.0.0.1:8546",
            ][..],
            &[
                "tempo",
                "node",
                "--dev",
                "--debug.rpc-consensus-url",
                "ws://127.0.0.1:8546",
            ],
            &["tempo", "node", "--follow"],
        ];
        for args in allowed {
            let cli = TempoCli::try_parse_from(args).unwrap();
            ensure_no_debug_forkchoice_driver(&cli).unwrap();
        }
    }

    #[test]
    fn consensus_rpc_limit_args() {
        init_defaults_once();

        let ext = |args: &[&str]| {
            let Commands::Node(node_cmd) = TempoCli::try_parse_from(args).unwrap().command else {
                panic!("expected node command");
            };
            node_cmd.ext
        };

        let defaults = ext(&["tempo", "node", "--dev"]);
        assert_eq!(defaults.consensus_max_subscriptions.get(), 256);
        assert_eq!(defaults.consensus_max_subscriptions_per_connection.get(), 4);
        assert_eq!(defaults.consensus_max_concurrent_lookups.get(), 64);

        let custom = ext(&[
            "tempo",
            "node",
            "--dev",
            "--rpc.consensus-max-subscriptions",
            "1024",
            "--rpc.consensus-max-subscriptions-per-connection",
            "8",
            "--rpc.consensus-max-concurrent-lookups",
            "128",
        ]);
        assert_eq!(custom.consensus_max_subscriptions.get(), 1024);
        assert_eq!(custom.consensus_max_subscriptions_per_connection.get(), 8);
        assert_eq!(custom.consensus_max_concurrent_lookups.get(), 128);

        for flag in [
            "--rpc.consensus-max-subscriptions",
            "--rpc.consensus-max-concurrent-lookups",
        ] {
            assert!(TempoCli::try_parse_from(["tempo", "node", "--dev", flag, "0"]).is_err());
        }
    }

    #[test]
    fn gossip_defaults_on_and_requires_a_consensus_engine() {
        init_defaults_once();

        assert!(
            parse_node_args(&[
                "tempo",
                "node",
                "--consensus.signing-key",
                "unused-signing-key",
            ])
            .has_gossip(false)
        );
        assert!(parse_node_args(&["tempo", "node", "--follow"]).has_gossip(false));
        assert!(
            parse_node_args(&[
                "tempo",
                "node",
                "--consensus.signing-key",
                "unused-signing-key",
                "--consensus.devp2p.finalizations",
            ])
            .has_gossip(false)
        );
        assert!(
            parse_node_args(&[
                "tempo",
                "node",
                "--follow",
                "--consensus.devp2p.finalizations",
            ])
            .has_gossip(false)
        );
        assert!(
            !parse_node_args(&[
                "tempo",
                "node",
                "--follow",
                "--follow.nocertify",
                "--consensus.devp2p.finalizations",
            ])
            .has_gossip(false)
        );
        assert!(
            !parse_node_args(&["tempo", "node", "--dev", "--consensus.devp2p.finalizations",])
                .has_gossip(true)
        );
        assert!(
            !parse_node_args(&[
                "tempo",
                "node",
                "--consensus.signing-key",
                "unused-signing-key",
                "--consensus.devp2p.finalizations=false",
            ])
            .has_gossip(false)
        );
    }

    #[test]
    fn gossip_ingest_follows_node_mode() {
        init_defaults_once();

        let validator = parse_node_args(&[
            "tempo",
            "node",
            "--consensus.signing-key",
            "unused-signing-key",
        ]);
        assert!(validator.has_gossip(false));
        assert!(!validator.consensus.gossip_transport(false).ingest);

        let follower = parse_node_args(&["tempo", "node", "--follow"]);
        assert!(follower.has_gossip(false));
        assert!(follower.consensus.gossip_transport(true).ingest);
    }

    #[test]
    fn follow_upstream_request_timeout_is_certified_follow_only() {
        init_defaults_once();

        assert!(
            TempoCli::try_parse_from([
                "tempo",
                "node",
                "--dev",
                "--follow.upstream-request-timeout",
                "750ms",
            ])
            .is_err()
        );
        assert!(
            TempoCli::try_parse_from([
                "tempo",
                "node",
                "--follow",
                "--follow.nocertify",
                "--follow.upstream-request-timeout",
                "750ms",
            ])
            .is_err()
        );

        let cli = TempoCli::try_parse_from([
            "tempo",
            "node",
            "--follow",
            "--follow.upstream-request-timeout",
            "750ms",
        ])
        .unwrap();
        let Commands::Node(node_cmd) = cli.command else {
            panic!("expected node command");
        };
        assert_eq!(
            node_cmd.ext.follow_upstream_request_timeout.into_duration(),
            Duration::from_millis(750)
        );
    }

    #[test]
    fn follow_certification_disable() {
        init_defaults_once();

        let cli =
            TempoCli::try_parse_from(["tempo", "node", "--follow", "--follow.nocertify"]).unwrap();

        let Commands::Node(node_cmd) = cli.command else {
            panic!("expected node command");
        };

        assert!(node_cmd.ext.is_following_uncertified());
        assert!(!node_cmd.ext.has_consensus_engine(false));
    }

    #[test]
    fn deprecated_follow_certification_flag_is_noop() {
        init_defaults_once();

        let cli = TempoCli::try_parse_from([
            "tempo",
            "node",
            "--follow",
            "--follow.experimental.certify",
        ])
        .unwrap();

        let Commands::Node(node_cmd) = cli.command else {
            panic!("expected node command");
        };

        assert!(!node_cmd.ext.is_following_uncertified());
        assert!(node_cmd.ext.has_consensus_engine(false));
    }

    #[test]
    fn consensus_block_budget_defaults_are_stable() {
        init_defaults_once();

        let cli = TempoCli::try_parse_from(["tempo", "node", "--dev"]).unwrap();
        let Commands::Node(node_cmd) = cli.command else {
            panic!("expected node command");
        };
        assert!(node_cmd.engine.share_sparse_trie_with_payload_builder);
        assert!(
            !node_cmd
                .ext
                .node_args
                .engine_disable_execution_cache_sharing_with_builder
        );
        assert_eq!(node_cmd.builder.max_payload_tasks, 1);
        assert!(node_cmd.ext.node_args.builder_disable_prewarming);
        assert!(node_cmd.ext.node_args.builder_enable_prewarming);
        assert!(!node_cmd.ext.node_args.builder_parallel);
        assert_eq!(
            node_cmd.ext.consensus.target_block_time.into_duration(),
            Duration::from_millis(550)
        );
        assert_eq!(
            node_cmd.ext.consensus.wait_for_proposal.into_duration(),
            Duration::from_millis(1200)
        );
        assert_eq!(
            node_cmd.ext.consensus.network_budget.into_duration(),
            Duration::from_millis(50)
        );
        assert_eq!(
            node_cmd.ext.node_args.builder_build_time_multiplier,
            tempo_node::estimator::BuildTimeMultiplier::default()
        );

        let mut cli = TempoCli::try_parse_from([
            "tempo",
            "node",
            "--dev",
            "--engine.disable-execution-cache-sharing-with-builder",
        ])
        .unwrap();
        apply_tempo_cli_overrides(&mut cli).unwrap();
        let Commands::Node(node_cmd) = cli.command else {
            panic!("expected node command");
        };
        assert!(
            node_cmd
                .ext
                .node_args
                .engine_disable_execution_cache_sharing_with_builder
        );
        assert!(!node_cmd.engine.share_execution_cache_with_payload_builder);

        let cli = TempoCli::try_parse_from([
            "tempo",
            "node",
            "--dev",
            "--engine.share-sparse-trie-with-payload-builder",
        ])
        .unwrap();
        let Commands::Node(node_cmd) = cli.command else {
            panic!("expected node command");
        };
        assert_eq!(
            node_cmd.ext.consensus.target_block_time.into_duration(),
            Duration::from_millis(550)
        );
        assert_eq!(
            node_cmd.ext.consensus.wait_for_proposal.into_duration(),
            Duration::from_millis(1200)
        );
        assert_eq!(
            node_cmd.ext.consensus.network_budget.into_duration(),
            Duration::from_millis(50)
        );

        let cli =
            TempoCli::try_parse_from(["tempo", "node", "--dev", "--builder.disable-prewarming"])
                .unwrap();
        let Commands::Node(node_cmd) = cli.command else {
            panic!("expected node command");
        };
        assert!(node_cmd.ext.node_args.builder_disable_prewarming);

        let cli = TempoCli::try_parse_from([
            "tempo",
            "node",
            "--dev",
            "--builder.disable-prewarming=false",
        ])
        .unwrap();
        let Commands::Node(node_cmd) = cli.command else {
            panic!("expected node command");
        };
        assert!(!node_cmd.ext.node_args.builder_disable_prewarming);
        assert!(
            node_cmd
                .ext
                .node_args
                .payload_builder_builder()
                .enable_prewarming
        );

        let cli =
            TempoCli::try_parse_from(["tempo", "node", "--dev", "--builder.parallel"]).unwrap();
        let Commands::Node(node_cmd) = cli.command else {
            panic!("expected node command");
        };
        assert!(node_cmd.ext.node_args.builder_parallel);
        assert!(
            node_cmd
                .ext
                .node_args
                .payload_builder_builder()
                .enable_parallel
        );

        let cli = TempoCli::try_parse_from([
            "tempo",
            "node",
            "--dev",
            "--builder.enable-prewarming",
            "--builder.disable-prewarming",
        ])
        .unwrap();
        let Commands::Node(node_cmd) = cli.command else {
            panic!("expected node command");
        };
        assert!(node_cmd.ext.node_args.builder_enable_prewarming);
        assert!(node_cmd.ext.node_args.builder_disable_prewarming);
        assert!(
            !node_cmd
                .ext
                .node_args
                .payload_builder_builder()
                .enable_prewarming
        );
    }

    #[test]
    fn parses_jit_args() {
        let cli = TempoCli::try_parse_from([
            "tempo",
            "node",
            "--dev",
            "--jit",
            "--jit.hot-threshold",
            "8",
        ])
        .unwrap();
        let Commands::Node(node_cmd) = cli.command else {
            panic!("expected node command");
        };
        assert!(node_cmd.jit.enabled);
        assert_eq!(node_cmd.jit.hot_threshold, 8);
    }

    #[test]
    fn auto_migrate_v2_to_v3_preserves_mdbx_and_populates_evmdb() {
        use alloy_primitives::U256;
        use reth_db::{
            DatabaseEnv,
            mdbx::{DatabaseArguments, DatabaseEnvKind},
        };
        use reth_db_api::{
            cursor::DbDupCursorRO,
            database::Database,
            models::ClientVersion,
            tables,
            transaction::{DbTx, DbTxMut},
        };
        use reth_primitives_traits::{Account, StorageEntry};
        use reth_trie_common::{BranchNodeCompact, PackedStorageTrieEntry, PackedStoredNibbles};

        let tmp = tempfile::tempdir().unwrap();
        let mdbx_dir = tmp.path().join("db");
        let evmdb_dir = tmp.path().join("evmdb");
        let static_files_dir = tmp.path().join("static_files");

        // Seed a minimal v2 MDBX database including trie nodes.
        let addr = Address::repeat_byte(0x42);
        let hashed_addr = alloy_primitives::keccak256(addr);
        let slot = B256::with_last_byte(7);
        let account_path = PackedStoredNibbles::from(vec![1, 2]);
        let branch = BranchNodeCompact::new(3, 1, 1, vec![B256::repeat_byte(0xcd)], None);
        let storage_node = PackedStorageTrieEntry {
            nibbles: vec![4, 5, 6].into(),
            node: branch.clone(),
        };
        let acct = Account {
            nonce: 9,
            balance: U256::from(123_456u64),
            bytecode_hash: None,
            ..Default::default()
        };
        {
            let mut db = DatabaseEnv::open(
                &mdbx_dir,
                DatabaseEnvKind::RW,
                DatabaseArguments::new(ClientVersion::default()),
            )
            .unwrap();
            db.create_tables().unwrap();
            let tx = db.tx_mut().unwrap();
            tx.put::<tables::PlainAccountState>(addr, acct.clone()).unwrap();
            tx.put::<tables::HashedAccounts>(hashed_addr, acct.clone()).unwrap();
            tx.put::<tables::PlainStorageState>(
                addr,
                StorageEntry {
                    key: slot,
                    value: U256::from(999u64),
                },
            )
            .unwrap();
            tx.put::<tables::HashedStorages>(
                hashed_addr,
                StorageEntry {
                    key: alloy_primitives::keccak256(slot),
                    value: U256::from(999u64),
                },
            )
            .unwrap();
            tx.put::<tables::PackedAccountsTrie>(account_path.clone(), branch.clone())
                .unwrap();
            tx.put::<tables::PackedStoragesTrie>(hashed_addr, storage_node.clone())
                .unwrap();
            tx.put::<tables::CanonicalHeaders>(5, B256::repeat_byte(0xaa))
                .unwrap();
            tx.commit().unwrap();
        }
        let mdbx_len_before = std::fs::metadata(mdbx_dir.join("mdbx.dat")).unwrap().len();

        super::migrate_v2_to_v3(&mdbx_dir, &evmdb_dir, &static_files_dir).unwrap();

        // The source stays intact and both trie tables survive the import.
        assert!(evmdb_dir.join(reth_tempodb::SUPERBLOCK_FILENAME).exists());
        assert_eq!(
            std::fs::metadata(mdbx_dir.join("mdbx.dat")).unwrap().len(),
            mdbx_len_before
        );

        let tdb = reth_tempodb::TempoDbEnv::open(&evmdb_dir).unwrap();
        assert_eq!(tdb.checkpoint_block(), 5);
        assert_eq!(tdb.checkpoint_hash(), B256::repeat_byte(0xaa));
        let ro = tdb.tx().unwrap();
        assert_eq!(ro.get::<tables::PlainAccountState>(addr).unwrap(), Some(acct.clone()));
        assert_eq!(
            ro.get::<tables::HashedAccounts>(hashed_addr).unwrap(),
            Some(acct)
        );
        let mut cur = ro.cursor_dup_read::<tables::PlainStorageState>().unwrap();
        assert_eq!(
            cur.seek_by_key_subkey(addr, slot).unwrap().unwrap().value,
            U256::from(999u64)
        );
        assert_eq!(
            ro.get::<tables::PackedAccountsTrie>(account_path).unwrap(),
            Some(branch)
        );
        assert_eq!(
            ro.get::<tables::PackedStoragesTrie>(hashed_addr).unwrap(),
            Some(storage_node)
        );
        assert_eq!(
            ro.get::<tables::HashedStorages>(hashed_addr).unwrap(),
            Some(StorageEntry {
                key: alloy_primitives::keccak256(slot),
                value: U256::from(999u64),
            })
        );
    }
}
