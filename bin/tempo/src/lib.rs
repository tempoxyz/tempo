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
pub mod migrate_v3_history;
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
    let use_storage_v3_history = matches!(
        &cli.command,
        Commands::Node(cmd) if cmd.ext.use_storage_v3_history()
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

    // Unified node launch path for BOTH `--storage.v2` (MDBX) and `--storage.v3` (evmdb-radix +
    // evmdb-disk) backed by the top-level `TempoDb` bypass enum, running Commonware consensus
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
                            "Detected existing MDBX snapshot without evmdb.superblock; running automatic v2 -> v3 bulk migration"
                        );
                        migrate_v2_to_v3(&data_dir.db(), &evmdb_dir, &data_dir.static_files())
                            .wrap_err("automatic MDBX -> evmdb v3 bulk migration failed")?;
                    }
                    info!(
                        path = ?evmdb_dir,
                        "Opening TempoDB (--storage.v3) evmdb-radix + evmdb-disk backend (zero libmdbx)"
                    );
                    reth_tempodb::TempoDb::Evmdb(Arc::new(reth_tempodb::TempoDbEnv::open(&evmdb_dir)?))
                } else {
                    let db_path = data_dir.db();
                    info!(path = ?db_path, "Opening MDBX (--storage.v2) database");
                    let mdbx = reth_db::init_db(db_path, node_config.db.database_args())?
                        .with_metrics_if(node_config.db.metrics_enabled());
                    reth_tempodb::TempoDb::Mdbx(Arc::new(mdbx))
                };

                let _archive_provider = if use_storage_v3_history {
                    let archive_dir = data_dir.data_dir().join("evmdb-archive");
                    let manifest_path = archive_dir.join(reth_tempodb::ARCHIVE_MANIFEST_FILENAME);
                    let static_files_dir = data_dir.static_files();
                    let rocksdb_dir = data_dir.rocksdb();
                    let has_legacy_static = static_files_dir.exists()
                        && reth_provider::providers::StaticFileProvider::<
                            tempo_primitives::TempoPrimitives,
                        >::read_only(&static_files_dir)
                        .ok()
                        .and_then(|sf| {
                            sf.get_highest_static_file_block(
                                reth_provider::StaticFileSegment::Headers,
                            )
                        })
                        .is_some();
                    if !manifest_path.exists() && has_legacy_static {
                        info!(
                            static_files = %static_files_dir.display(),
                            rocksdb = %rocksdb_dir.display(),
                            target_archive = %archive_dir.display(),
                            "Detected existing static_files without evmdb-archive manifest.sb; running automatic v3-history migration"
                        );
                        let evmdb_dir = data_dir.data_dir().join("evmdb");
                        migrate_v3_history::migrate_history_to_v3(
                            &static_files_dir,
                            &rocksdb_dir,
                            Some(&data_dir.db()),
                            Some(&evmdb_dir),
                            &archive_dir,
                            256,
                        )
                        .wrap_err("automatic static_files/rocksdb -> evmdb-archive migration failed")?;
                    }
                    let archive = Arc::new(
                        reth_tempodb::TempoArchiveProvider::open(&archive_dir)
                            .wrap_err("failed to open evmdb-archive (--storage.v3-history)")?,
                    );
                    let manifest = archive.manifest()?;
                    let stats = archive.stats_summary()?;
                    info!(
                        path = %archive_dir.display(),
                        io_backend = archive.active_io_backend().as_str(),
                        has_blocks = manifest.has_blocks,
                        static_tip_block = manifest.static_tip_block,
                        static_tip_tx = manifest.static_tip_tx,
                        has_evmdb_checkpoint = manifest.has_evmdb_checkpoint,
                        evmdb_checkpoint_block = manifest.evmdb_checkpoint_block,
                        disk_bytes = stats.disk_bytes,
                        locator_ram_bytes = stats.locator_ram_bytes,
                        "Opened evmdb-archive (--storage.v3-history)"
                    );
                    if let reth_tempodb::TempoDb::Evmdb(ref env) = tempo_db {
                        env.attach_archive(Arc::clone(&archive));
                        if let Some(replay_range) = archive.evmdb_replay_range()? {
                            info!(
                                start = *replay_range.start(),
                                end = *replay_range.end(),
                                "evmdb-archive Option B replay range detected"
                            );
                        }
                    }
                    Some(archive)
                } else {
                    None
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

/// Automatically migrates an existing MDBX (v2) datadir at `mdbx_dir` into an
/// `evmdb-radix` + `evmdb-disk` (`--storage.v3`) directory at `evmdb_dir`, leaving
/// `static_files/`, `rocksdb/`, and `db/mdbx.dat` completely untouched.
///
/// Bulk-ingest architecture (zero L0 spill, zero intermediate compaction, 1 final superblock flip):
/// 1. Streams MDBX `HashedAccounts`, `HashedStorages`, and `Bytecodes` directly into
///    `EvmdbRadixStore::bulk_ingest_accounts_and_storage` (parallel 256-partition L2 write in
///    512 KiB MDTS `O_DIRECT` bursts, zero Reth codec encoding on disk, single unified hashed state).
/// 2. Streams lightweight metadata/header/index/stage tables directly into
///    `EvmdbDiskStore::bulk_ingest_l2_slab` in strictly sorted `(table_id, key)` order.
/// 3. Skips `AccountsTrie` and `StoragesTrie` completely (zero trie DB under `--storage.v3`).
pub fn migrate_v2_to_v3(
    mdbx_dir: &std::path::Path,
    evmdb_dir: &std::path::Path,
    static_files_dir: &std::path::Path,
) -> eyre::Result<()> {
    use alloy_consensus::BlockHeader as _;
    use alloy_primitives::keccak256;
    use reth_db::open_db_read_only;
    use reth_db_api::{
        cursor::DbCursorRO,
        database::Database,
        table::Table,
        tables,
        transaction::DbTx,
    };
    use reth_provider::{HeaderProvider as _, providers::StaticFileProvider};
    use reth_tempodb::{
        DiskAccountRecord, DiskStorageRecord, SlabEntry, StoreConfig, TempoDbConfig, TempoDbEnv,
        alloy_u256_to_td, reth_account_to_radix,
    };
    use std::time::Instant;
    use tempo_primitives::{TempoHeader, TempoPrimitives, TempoReceipt, TempoTxEnvelope};

    let start = Instant::now();
    std::fs::create_dir_all(evmdb_dir).wrap_err_with(|| {
        format!(
            "failed to create evmdb target directory {}",
            evmdb_dir.display()
        )
    })?;

    let mdbx_db = open_db_read_only(mdbx_dir, Default::default())
        .wrap_err_with(|| format!("failed to open source MDBX read-only at {}", mdbx_dir.display()))?;
    let mdbx_tx = mdbx_db
        .tx()
        .wrap_err("failed to open read-only MDBX transaction")?;

    // Determine tip checkpoint metadata upfront so both radix & metadata perform 1 final superblock flip.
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
    let effective_sf_tip = static_file_tip.max(tip_block);

    // Open destination TempoDbEnv in bulk-ingest mode (no L0 spill, no background compaction).
    let bulk_cfg = TempoDbConfig {
        store: StoreConfig::bulk_ingest(),
        skip_trie_writes: true,
        max_l0_bytes: 0,
        checkpoint_interval_commits: 0,
        flush_on_drop: false,
        ..TempoDbConfig::default()
    };
    let tempodb = TempoDbEnv::open_with_config(evmdb_dir, bulk_cfg).wrap_err_with(|| {
        format!(
            "failed to open destination TempoDB store at {}",
            evmdb_dir.display()
        )
    })?;

    // 1. Stream Bytecodes directly into EvmdbRadixStore content-addressed bytecode slab.
    let mut bytecodes = 0usize;
    {
        let mut cur = mdbx_tx.cursor_read::<tables::Bytecodes>()?;
        let mut walker = cur.walk(None)?;
        while let Some(entry) = walker.next() {
            let (_hash, bc) = entry?;
            let raw = bc.original_bytes();
            if !raw.is_empty() {
                tempodb
                    .radix()
                    .put_code(raw.as_ref())
                    .map_err(|e| eyre::eyre!("radix put_code failed: {e}"))?;
                bytecodes += 1;
            }
        }
    }

    // 2. Stream HashedAccounts + HashedStorages directly into EvmdbRadixStore::bulk_ingest_accounts_and_storage
    //    (parallel 256-partition L2 write, zero L0 spill, 1 atomic dual-slot superblock flip).
    let has_hashed_accts = mdbx_tx.cursor_read::<tables::HashedAccounts>()?.first()?.is_some();
    let has_hashed_stors = mdbx_tx.cursor_read::<tables::HashedStorages>()?.first()?.is_some();

    let mut acct_records: Vec<DiskAccountRecord> = Vec::new();
    if has_hashed_accts {
        let mut cur = mdbx_tx.cursor_read::<tables::HashedAccounts>()?;
        let mut walker = cur.walk(None)?;
        while let Some(entry) = walker.next() {
            let (hashed_addr, acct) = entry?;
            let rec = DiskAccountRecord::present(
                tempodb_primitives::H256(hashed_addr.0),
                reth_account_to_radix(&acct, tempodb_primitives::EMPTY_ROOT_HASH),
            );
            acct_records.push(rec);
        }
    } else {
        let mut cur = mdbx_tx.cursor_read::<tables::PlainAccountState>()?;
        let mut walker = cur.walk(None)?;
        while let Some(entry) = walker.next() {
            let (addr, acct) = entry?;
            let ha = keccak256(addr.as_slice());
            let rec = DiskAccountRecord::present(
                tempodb_primitives::H256(ha.0),
                reth_account_to_radix(&acct, tempodb_primitives::EMPTY_ROOT_HASH),
            );
            acct_records.push(rec);
        }
    }

    let mut stor_records: Vec<DiskStorageRecord> = Vec::new();
    if has_hashed_stors {
        let mut cur = mdbx_tx.cursor_read::<tables::HashedStorages>()?;
        let mut walker = cur.walk(None)?;
        while let Some(entry) = walker.next() {
            let (hashed_addr, se) = entry?;
            if !se.value.is_zero() {
                stor_records.push(DiskStorageRecord::new(
                    tempodb_primitives::H256(hashed_addr.0),
                    tempodb_primitives::H256(se.key.0),
                    alloy_u256_to_td(se.value),
                ));
            }
        }
    } else {
        let mut cur = mdbx_tx.cursor_read::<tables::PlainStorageState>()?;
        let mut walker = cur.walk(None)?;
        while let Some(entry) = walker.next() {
            let (addr, se) = entry?;
            if !se.value.is_zero() {
                let ha = keccak256(addr.as_slice());
                let hs = keccak256(se.key.as_slice());
                stor_records.push(DiskStorageRecord::new(
                    tempodb_primitives::H256(ha.0),
                    tempodb_primitives::H256(hs.0),
                    alloy_u256_to_td(se.value),
                ));
            }
        }
    }

    let radix_report = tempodb
        .radix()
        .bulk_ingest_accounts_and_storage(
            acct_records,
            stor_records,
            tip_block,
            tempodb_primitives::H256(tip_hash.0),
            tempodb_primitives::H256(tip_state_root.0),
            effective_sf_tip,
        )
        .map_err(|e| eyre::eyre!("evmdb-radix bulk_ingest_accounts_and_storage failed: {e}"))?;
    tempodb.mark_radix_populated();

    // 3. Stream lightweight metadata, header, index, history, and stage tables directly into
    //    EvmdbDiskStore::bulk_ingest_l2_slab in strictly sorted (table_id, key) order!
    //    (Zero L0 spill, zero intermediate L1->L2 compaction, 1 final superblock flip.)
    fn collect_table_sorted<T: Table>(
        mdbx_tx: &impl DbTx,
        out: &mut Vec<SlabEntry>,
    ) -> eyre::Result<usize> {
        let mut cur = mdbx_tx.cursor_read::<T>()?;
        let mut walker = cur.walk(None)?;
        let start_len = out.len();
        while let Some(entry) = walker.next() {
            let (k, v) = entry?;
            out.push(TempoDbEnv::encode_table_slab_entry::<T>(k, v));
        }
        let added = out.len() - start_len;
        if added > 1 {
            out[start_len..].sort_by(|a, b| a.1.cmp(&b.1));
            // Deduplicate identical keys keeping the last value.
            let mut write = start_len;
            for read in start_len..out.len() {
                if write > start_len && out[write - 1].1 == out[read].1 {
                    out[write - 1] = out[read].clone();
                } else {
                    if write != read {
                        out.swap(write, read);
                    }
                    write += 1;
                }
            }
            out.truncate(write);
        }
        Ok(out.len() - start_len)
    }

    #[derive(Clone, Copy)]
    enum MetaTable {
        CanonicalHeaders,
        HeaderTerminalDifficulties,
        HeaderNumbers,
        Headers,
        BlockBodyIndices,
        BlockOmmers,
        BlockWithdrawals,
        BlockAccessLists,
        BlockAccessListBlockNumbers,
        Transactions,
        TransactionHashNumbers,
        TransactionBlocks,
        TransactionSenders,
        Receipts,
        AccountsHistory,
        StoragesHistory,
        AccountChangeSets,
        StorageChangeSets,
        StageCheckpoints,
        StageCheckpointProgresses,
        PruneCheckpoints,
        VersionHistory,
        ChainState,
        Metadata,
    }

    let mut meta_tables: Vec<(u8, MetaTable)> = vec![
        (TempoDbEnv::disk_table_id::<tables::CanonicalHeaders>(), MetaTable::CanonicalHeaders),
        (TempoDbEnv::disk_table_id::<tables::HeaderTerminalDifficulties>(), MetaTable::HeaderTerminalDifficulties),
        (TempoDbEnv::disk_table_id::<tables::HeaderNumbers>(), MetaTable::HeaderNumbers),
        (TempoDbEnv::disk_table_id::<tables::Headers<TempoHeader>>(), MetaTable::Headers),
        (TempoDbEnv::disk_table_id::<tables::BlockBodyIndices>(), MetaTable::BlockBodyIndices),
        (TempoDbEnv::disk_table_id::<tables::BlockOmmers<TempoHeader>>(), MetaTable::BlockOmmers),
        (TempoDbEnv::disk_table_id::<tables::BlockWithdrawals>(), MetaTable::BlockWithdrawals),
        (TempoDbEnv::disk_table_id::<tables::BlockAccessLists>(), MetaTable::BlockAccessLists),
        (TempoDbEnv::disk_table_id::<tables::BlockAccessListBlockNumbers>(), MetaTable::BlockAccessListBlockNumbers),
        (TempoDbEnv::disk_table_id::<tables::Transactions<TempoTxEnvelope>>(), MetaTable::Transactions),
        (TempoDbEnv::disk_table_id::<tables::TransactionHashNumbers>(), MetaTable::TransactionHashNumbers),
        (TempoDbEnv::disk_table_id::<tables::TransactionBlocks>(), MetaTable::TransactionBlocks),
        (TempoDbEnv::disk_table_id::<tables::TransactionSenders>(), MetaTable::TransactionSenders),
        (TempoDbEnv::disk_table_id::<tables::Receipts<TempoReceipt>>(), MetaTable::Receipts),
        (TempoDbEnv::disk_table_id::<tables::AccountsHistory>(), MetaTable::AccountsHistory),
        (TempoDbEnv::disk_table_id::<tables::StoragesHistory>(), MetaTable::StoragesHistory),
        (TempoDbEnv::disk_table_id::<tables::AccountChangeSets>(), MetaTable::AccountChangeSets),
        (TempoDbEnv::disk_table_id::<tables::StorageChangeSets>(), MetaTable::StorageChangeSets),
        (TempoDbEnv::disk_table_id::<tables::StageCheckpoints>(), MetaTable::StageCheckpoints),
        (TempoDbEnv::disk_table_id::<tables::StageCheckpointProgresses>(), MetaTable::StageCheckpointProgresses),
        (TempoDbEnv::disk_table_id::<tables::PruneCheckpoints>(), MetaTable::PruneCheckpoints),
        (TempoDbEnv::disk_table_id::<tables::VersionHistory>(), MetaTable::VersionHistory),
        (TempoDbEnv::disk_table_id::<tables::ChainState>(), MetaTable::ChainState),
        (TempoDbEnv::disk_table_id::<tables::Metadata>(), MetaTable::Metadata),
    ];
    meta_tables.sort_unstable_by_key(|&(tid, _)| tid);

    let mut meta_entries: Vec<SlabEntry> = Vec::new();
    for &(_, tbl) in &meta_tables {
        let _ = match tbl {
            MetaTable::CanonicalHeaders => collect_table_sorted::<tables::CanonicalHeaders>(&mdbx_tx, &mut meta_entries)?,
            MetaTable::HeaderTerminalDifficulties => collect_table_sorted::<tables::HeaderTerminalDifficulties>(&mdbx_tx, &mut meta_entries)?,
            MetaTable::HeaderNumbers => collect_table_sorted::<tables::HeaderNumbers>(&mdbx_tx, &mut meta_entries)?,
            MetaTable::Headers => collect_table_sorted::<tables::Headers<TempoHeader>>(&mdbx_tx, &mut meta_entries)?,
            MetaTable::BlockBodyIndices => collect_table_sorted::<tables::BlockBodyIndices>(&mdbx_tx, &mut meta_entries)?,
            MetaTable::BlockOmmers => collect_table_sorted::<tables::BlockOmmers<TempoHeader>>(&mdbx_tx, &mut meta_entries)?,
            MetaTable::BlockWithdrawals => collect_table_sorted::<tables::BlockWithdrawals>(&mdbx_tx, &mut meta_entries)?,
            MetaTable::BlockAccessLists => collect_table_sorted::<tables::BlockAccessLists>(&mdbx_tx, &mut meta_entries)?,
            MetaTable::BlockAccessListBlockNumbers => collect_table_sorted::<tables::BlockAccessListBlockNumbers>(&mdbx_tx, &mut meta_entries)?,
            MetaTable::Transactions => collect_table_sorted::<tables::Transactions<TempoTxEnvelope>>(&mdbx_tx, &mut meta_entries)?,
            MetaTable::TransactionHashNumbers => collect_table_sorted::<tables::TransactionHashNumbers>(&mdbx_tx, &mut meta_entries)?,
            MetaTable::TransactionBlocks => collect_table_sorted::<tables::TransactionBlocks>(&mdbx_tx, &mut meta_entries)?,
            MetaTable::TransactionSenders => collect_table_sorted::<tables::TransactionSenders>(&mdbx_tx, &mut meta_entries)?,
            MetaTable::Receipts => collect_table_sorted::<tables::Receipts<TempoReceipt>>(&mdbx_tx, &mut meta_entries)?,
            MetaTable::AccountsHistory => collect_table_sorted::<tables::AccountsHistory>(&mdbx_tx, &mut meta_entries)?,
            MetaTable::StoragesHistory => collect_table_sorted::<tables::StoragesHistory>(&mdbx_tx, &mut meta_entries)?,
            MetaTable::AccountChangeSets => collect_table_sorted::<tables::AccountChangeSets>(&mdbx_tx, &mut meta_entries)?,
            MetaTable::StorageChangeSets => collect_table_sorted::<tables::StorageChangeSets>(&mdbx_tx, &mut meta_entries)?,
            MetaTable::StageCheckpoints => collect_table_sorted::<tables::StageCheckpoints>(&mdbx_tx, &mut meta_entries)?,
            MetaTable::StageCheckpointProgresses => collect_table_sorted::<tables::StageCheckpointProgresses>(&mdbx_tx, &mut meta_entries)?,
            MetaTable::PruneCheckpoints => collect_table_sorted::<tables::PruneCheckpoints>(&mdbx_tx, &mut meta_entries)?,
            MetaTable::VersionHistory => collect_table_sorted::<tables::VersionHistory>(&mdbx_tx, &mut meta_entries)?,
            MetaTable::ChainState => collect_table_sorted::<tables::ChainState>(&mdbx_tx, &mut meta_entries)?,
            MetaTable::Metadata => collect_table_sorted::<tables::Metadata>(&mdbx_tx, &mut meta_entries)?,
        };
    }

    let meta_receipt = tempodb
        .bulk_ingest_metadata_l2(
            meta_entries,
            tip_block,
            tip_hash,
            tip_state_root,
            effective_sf_tip,
        )
        .wrap_err("failed bulk-ingesting metadata tables into evmdb-disk L2 slab")?;

    info!(
        radix_accounts = radix_report.accounts_ingested,
        radix_storage_slots = radix_report.storage_slots_ingested,
        radix_bytes_written = radix_report.total_bytes_written,
        bytecodes,
        meta_entries = meta_receipt.flushed_entries,
        meta_bytes = meta_receipt.flushed_bytes,
        checkpoint_block = meta_receipt.checkpoint_block,
        elapsed_ms = start.elapsed().as_millis(),
        "Automatic v2 -> v3 bulk migration into evmdb/ complete (static_files/, rocksdb/, db/mdbx.dat untouched)"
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
        use reth_trie_common::{BranchNodeCompact, Nibbles, StoredNibbles};

        let tmp = tempfile::tempdir().unwrap();
        let mdbx_dir = tmp.path().join("db");
        let evmdb_dir = tmp.path().join("evmdb");
        let static_files_dir = tmp.path().join("static_files");

        // Seed a minimal v2 MDBX database including trie nodes.
        let addr = Address::repeat_byte(0x42);
        let hashed_addr = alloy_primitives::keccak256(addr);
        let slot = B256::with_last_byte(7);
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
            tx.put::<tables::AccountsTrie>(
                StoredNibbles(Nibbles::from_nibbles_unchecked([1, 2])),
                BranchNodeCompact::new(0, 0, 0, Vec::new(), None),
            )
            .unwrap();
            tx.put::<tables::CanonicalHeaders>(5, B256::repeat_byte(0xaa))
                .unwrap();
            tx.commit().unwrap();
        }
        let mdbx_len_before = std::fs::metadata(mdbx_dir.join("mdbx.dat")).unwrap().len();

        super::migrate_v2_to_v3(&mdbx_dir, &evmdb_dir, &static_files_dir).unwrap();

        // Verify evmdb.superblock exists, mdbx.dat is untouched, state matches, and trie DB is empty.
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
        assert_eq!(ro.entries::<tables::AccountsTrie>().unwrap(), 0);
        assert_eq!(ro.entries::<tables::StoragesTrie>().unwrap(), 0);
    }
}
