use std::{
    fs,
    path::{Path, PathBuf},
    sync::Arc,
    thread,
    time::Instant,
};

use alloy_primitives::B256;
use clap::{ArgMatches, FromArgMatches, Parser};
use commonware_consensus::types::FixedEpocher;
use commonware_runtime::Runner as _;
use eyre::{Context as _, OptionExt, ensure};
use reth_chainspec::EthChainSpec as _;
use reth_cli_commands::download::{
    manifest::{OutputFileChecksum, SingleArchive, SnapshotManifest},
    manifest_cmd::SnapshotManifestCommand,
};
use reth_cli_runner::CliRunner;
use reth_db::DatabaseEnv;
use reth_node_builder::NodeTypesWithDBAdapter;
use reth_provider::providers::{BlockchainProvider, ReadOnlyConfig};
use serde::{Deserialize, Serialize};
use tempfile::TempDir;
use tempo_chainspec::spec::{
    SUPPORTED_CHAINS, TempoChainSpec, chain_value_parser, chainspec_from_chain_id,
};
use tempo_node::node::TempoNode;
use tempo_telemetry_util::display_duration;

pub(crate) const TEMPO_CONSENSUS_MANIFEST_KEY: &str = "consensus";
const CONSENSUS_ARCHIVE_FILE: &str = "consensus.tar.zst";

type TempoExecutionProvider = BlockchainProvider<NodeTypesWithDBAdapter<TempoNode, DatabaseEnv>>;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct TempoConsensusManifest {
    pub(crate) execution_finalized_height: u64,
    pub(crate) execution_finalized_digest: B256,
    pub(crate) tip_finalization_height: u64,
    pub(crate) tip_finalization_digest: B256,
    pub(crate) anchor_finalization_height: u64,
    pub(crate) anchor_finalization_digest: B256,
    pub(crate) consensus_archive: SingleArchive,
}

#[derive(Debug, Parser)]
#[command(
    name = "snapshot-manifest",
    about = "Generate snapshot archives and a manifest for the EL plus consensus storage.",
    // Defer loading built-in specs until snapshot-manifest is selected.
    defer(|cmd| cmd.mut_arg("chain_id", |arg| {
        arg.default_value_ifs(SUPPORTED_CHAINS.iter().map(|&name| {
            let spec = chain_value_parser(name).expect("supported chain must parse");
            ("chain", name, spec.chain_id().to_string())
        }))
    }))
)]
pub(crate) struct Args {
    #[command(flatten)]
    inner: SnapshotManifestCommand,

    // TODO: remove after snapshot callers stop passing `--skip-consensus`.
    /// DEPRECATED. Consensus state is always packaged. Accepted so existing callers keep
    /// parsing; this argument is a no-op.
    #[arg(
        long,
        default_missing_value = "true",
        hide = true,
        num_args = 0..=1,
        require_equals = true
    )]
    skip_consensus: Option<bool>,

    /// Chain spec override for local/unknown chains.
    #[arg(long, short, value_parser = chain_value_parser)]
    chain: Option<Arc<TempoChainSpec>>,

    /// Consensus storage directory. If not set, this will be derived from --datadir.
    #[arg(long = "consensus.datadir", value_name = "PATH")]
    consensus_datadir: Option<PathBuf>,
}

pub(crate) fn run(matches: &ArgMatches) -> eyre::Result<()> {
    let args = Args::from_arg_matches(matches).wrap_err("failed to parse args")?;

    let source_datadir = matches
        .get_one::<PathBuf>("source_datadir")
        .cloned()
        .expect("--source-dir must be set");

    let output_dir = matches
        .get_one::<PathBuf>("output_dir")
        .cloned()
        .expect("--output-dir must be set");

    let chain_id = matches
        .get_one::<u64>("chain_id")
        .copied()
        .expect("--chain-id has a default");

    args.execute(&source_datadir, &output_dir, chain_id)
}

impl Args {
    fn execute(self, source_datadir: &Path, output_dir: &Path, chain_id: u64) -> eyre::Result<()> {
        let Self {
            inner,
            skip_consensus,
            consensus_datadir,
            chain,
        } = self;

        // TODO: remove after snapshot callers stop passing `--skip-consensus`.
        if skip_consensus.is_some() {
            eprintln!(
                "warning: deprecated flag `--skip-consensus` ignored; consensus state is always packaged"
            );
        }

        // Resolve before packaging the EL, which can take hours.
        let chainspec = resolve_chainspec(chain, chain_id)?;

        fs::create_dir_all(output_dir)
            .wrap_err_with(|| format!("failed to create output dir: {}", output_dir.display()))?;

        eprintln!("packaging execution layer");

        let start = Instant::now();
        inner
            .execute()
            .wrap_err("reth snapshot-manifest (EL packaging) failed")?;

        eprintln!(
            "execution layer snapshot finished in {}",
            display_duration(start.elapsed())
        );

        let manifest_path = output_dir.join("manifest.json");
        let manifest = read_manifest(&manifest_path)
            .wrap_err_with(|| format!("failed reading manifest: {}", manifest_path.display()))?;

        let consensus_dir = consensus_datadir.unwrap_or_else(|| source_datadir.join("consensus"));
        eprintln!(
            "reading snapshot consensus state. consensus dir: {}",
            consensus_dir.display(),
        );

        let prepared_consensus =
            prepare_snapshot_consensus_archive(&consensus_dir, chainspec, source_datadir)
                .wrap_err("failed to prepare consensus snapshot state")?;
        let consensus_state = &prepared_consensus.state;

        let consensus_archive =
            package_consensus_archive(output_dir, &prepared_consensus.archive_dir)
                .wrap_err("failed to package consensus storage")?;

        let consensus_manifest = TempoConsensusManifest {
            execution_finalized_height: consensus_state.execution_finalized_height,
            execution_finalized_digest: consensus_state.execution_finalized_digest.0,
            tip_finalization_height: consensus_state.tip_finalization_height,
            tip_finalization_digest: consensus_state.tip_finalization_digest.0,
            anchor_finalization_height: consensus_state.anchor_finalization_height,
            anchor_finalization_digest: consensus_state.anchor_finalization_digest.0,
            consensus_archive,
        };

        if consensus_manifest.anchor_finalization_height
            < consensus_state.execution_finalized_height
        {
            eprintln!(
                "warning: consensus anchor finalization `{}` is below execution finalized `{}`; \
                snapshot consumers may need to recover consensus state across the execution \
                finalized boundary",
                consensus_manifest.anchor_finalization_height,
                consensus_state.execution_finalized_height,
            );
        }

        let manifest_height = manifest.block;
        ensure!(
            manifest_height >= consensus_state.execution_finalized_height,
            "snapshot block `{manifest_height}` must be at or above execution finalized `{}`",
            consensus_state.execution_finalized_height,
        );

        let mut manifest_json =
            serde_json::to_value(&manifest).wrap_err("failed to serialize merged manifest")?;

        manifest_json
            .as_object_mut()
            .ok_or_eyre("serialized manifest was not a JSON object")?
            .insert(
                TEMPO_CONSENSUS_MANIFEST_KEY.to_string(),
                serde_json::to_value(&consensus_manifest)
                    .wrap_err("failed to serialize Tempo consensus manifest extension")?,
            );

        let manifest_json = serde_json::to_string_pretty(&manifest_json)
            .wrap_err("failed to serialize manifest")?;
        fs::write(&manifest_path, manifest_json)
            .wrap_err_with(|| format!("failed to write {}", manifest_path.display()))?;

        eprintln!(
            "packaged consensus archive with tip finalization `{}` and anchor finalization `{}`; execution finalized=`{}`; execution snapshot=`{manifest_height}`",
            consensus_manifest.tip_finalization_height,
            consensus_manifest.anchor_finalization_height,
            consensus_state.execution_finalized_height,
        );
        Ok(())
    }
}

fn read_manifest(manifest_path: &Path) -> eyre::Result<SnapshotManifest> {
    let manifest_bytes = fs::read(manifest_path).wrap_err("failed to read file")?;
    serde_json::from_slice(&manifest_bytes).wrap_err("failed to parse manifest")
}

fn resolve_chainspec(
    chain: Option<Arc<TempoChainSpec>>,
    chain_id: u64,
) -> eyre::Result<Arc<TempoChainSpec>> {
    match chain {
        None => chainspec_from_chain_id(chain_id).ok_or_eyre(format!(
            "unknown chain id `{chain_id}`; pass --chain explicitly"
        )),
        Some(spec) => {
            let spec_chain_id = spec.chain_id();
            ensure!(
                spec_chain_id == chain_id,
                "mismatch in --chain id `{spec_chain_id}` and --chain-id `{chain_id}`",
            );
            Ok(spec)
        }
    }
}

/// Lock file every Commonware runtime creates at the root of its storage
/// directory. `commonware_runtime` keeps the name private.
const COMMONWARE_HOLD_FILE: &str = ".hold";

/// Commonware runtimes take an exclusive advisory lock on `<dir>/.hold` for the
/// lifetime of the process and block indefinitely while another holder exists.
/// Fail fast instead, so a snapshot is never attempted against a running node.
fn ensure_consensus_storage_not_held(consensus_dir: &Path) -> eyre::Result<()> {
    let hold = consensus_dir.join(COMMONWARE_HOLD_FILE);
    let file = match fs::OpenOptions::new().write(true).open(&hold) {
        Ok(file) => file,
        // Never opened by a Commonware runtime that creates the hold file.
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(err) => {
            return Err(err).wrap_err_with(|| format!("failed to open {}", hold.display()));
        }
    };
    match file.try_lock() {
        // Released when `file` drops, before the source runtime acquires it.
        Ok(()) => Ok(()),
        Err(fs::TryLockError::WouldBlock) => Err(eyre::eyre!(
            "consensus storage at `{}` is held by another process; stop the node before \
             creating a snapshot",
            consensus_dir.display()
        )),
        Err(fs::TryLockError::Error(err)) => {
            Err(err).wrap_err_with(|| format!("failed to probe lock on {}", hold.display()))
        }
    }
}

fn prepare_snapshot_consensus_archive(
    consensus_dir: &Path,
    chainspec: Arc<TempoChainSpec>,
    source_datadir: &Path,
) -> eyre::Result<PreparedConsensusSnapshot> {
    ensure_consensus_storage_not_held(consensus_dir)?;
    let epoch_strategy = FixedEpocher::new(
        chainspec
            .info
            .epoch_length()
            .ok_or_eyre("chainspec did not contain epochLength")?,
    );
    let writer_epoch_strategy = epoch_strategy.clone();
    let execution_provider = execution_provider(chainspec, source_datadir)?;
    let archive_dir = tempfile::tempdir().wrap_err("failed to create consensus snapshot dir")?;
    let archive_storage_dir = archive_dir.path().to_path_buf();
    let (archive_entries_tx, archive_entries_rx) = tokio::sync::mpsc::channel(64);

    let writer_thread = thread::spawn(move || -> eyre::Result<()> {
        #[expect(
            deprecated,
            reason = "Keep exported snapshots readable by nodes using Commonware before 2026.9.0 \
                      until all nodes have been updated; V1 blob creation will be enabled \
                      in a followup."
        )]
        let output_runtime_config = commonware_runtime::tokio::Config::default()
            .with_storage_directory(archive_storage_dir)
            .with_storage_blob_layouts(
                commonware_runtime::BlobLayout::V0..=commonware_runtime::BlobLayout::V0,
            );
        let output_runner = commonware_runtime::tokio::Runner::new(output_runtime_config);
        output_runner.start(|context| async move {
            tempo_consensus::storage::snapshot::write_archive(
                &context,
                tempo_consensus::PARTITION_PREFIX,
                archive_entries_rx,
                &writer_epoch_strategy,
            )
            .await
        })
    });

    #[expect(
        deprecated,
        reason = "Opening snapshot source archives can create recovery metadata. Maintain \
                  backward compatibility until all nodes have been updated; V1 blob creation \
                  will be enabled in a followup."
    )]
    let source_runtime_config = commonware_runtime::tokio::Config::default()
        .with_storage_directory(consensus_dir)
        .with_storage_blob_layouts(
            commonware_runtime::BlobLayout::V0..=commonware_runtime::BlobLayout::V0,
        );

    let source_runner = commonware_runtime::tokio::Runner::new(source_runtime_config);
    let state = source_runner.start(|context| async move {
        tempo_consensus::storage::snapshot::prepare(
            &context,
            tempo_consensus::PARTITION_PREFIX,
            execution_provider,
            archive_entries_tx,
            &epoch_strategy,
        )
        .await
    });

    let writer_result = writer_thread
        .join()
        .map_err(|_| eyre::eyre!("snapshot consensus archive writer panicked"))?;
    let state = state?;
    writer_result?;

    Ok(PreparedConsensusSnapshot { state, archive_dir })
}

struct PreparedConsensusSnapshot {
    state: tempo_consensus::storage::snapshot::State,
    archive_dir: TempDir,
}

fn package_consensus_archive(
    output_dir: &Path,
    archive_dir: &TempDir,
) -> eyre::Result<SingleArchive> {
    let archive_path = output_dir.join(CONSENSUS_ARCHIVE_FILE);
    let output_files = consensus_archive_output_files(archive_dir.path())?;
    let decompressed_size = output_files_size(&output_files)?;
    write_zstd_tar_archive(&archive_path, archive_dir.path())?;
    let size = fs::metadata(&archive_path)
        .wrap_err_with(|| format!("failed to stat {}", archive_path.display()))?
        .len();

    Ok(SingleArchive {
        file: CONSENSUS_ARCHIVE_FILE.to_string(),
        size,
        decompressed_size,
        blake3: Some(hash_file_blake3(&archive_path)?),
        output_files,
    })
}

fn consensus_archive_output_files(root: &Path) -> eyre::Result<Vec<OutputFileChecksum>> {
    let mut output_files = Vec::new();
    collect_consensus_archive_output_files(root, root, &mut output_files)?;
    Ok(output_files)
}

fn collect_consensus_archive_output_files(
    root: &Path,
    path: &Path,
    output_files: &mut Vec<OutputFileChecksum>,
) -> eyre::Result<()> {
    let metadata =
        fs::metadata(path).wrap_err_with(|| format!("failed to stat {}", path.display()))?;

    if is_hold_file(root, path) {
        return Ok(());
    }

    if metadata.is_file() {
        let relative = path.strip_prefix(root).wrap_err_with(|| {
            format!(
                "failed to derive consensus archive output path for {}",
                path.display()
            )
        })?;
        output_files.push(OutputFileChecksum {
            path: relative.to_string_lossy().to_string(),
            size: metadata.len(),
            blake3: hash_file_blake3(path)?,
        });
        return Ok(());
    }

    if !metadata.is_dir() {
        return Ok(());
    }

    for entry in fs::read_dir(path)
        .wrap_err_with(|| format!("failed to read directory {}", path.display()))?
    {
        let entry = entry
            .wrap_err_with(|| format!("failed to read directory entry in {}", path.display()))?;
        collect_consensus_archive_output_files(root, &entry.path(), output_files)?;
    }
    Ok(())
}

fn output_files_size(output_files: &[OutputFileChecksum]) -> eyre::Result<u64> {
    let mut size = 0_u64;
    for output_file in output_files {
        size = size
            .checked_add(output_file.size)
            .ok_or_else(|| eyre::eyre!("consensus archive plain-output size exceeds u64::MAX"))?;
    }
    Ok(size)
}

fn write_zstd_tar_archive(path: &Path, source_dir: &Path) -> eyre::Result<()> {
    let file =
        fs::File::create(path).wrap_err_with(|| format!("failed to create {}", path.display()))?;
    let mut encoder = zstd::Encoder::new(file, 0)?;
    encoder.include_checksum(true)?;
    let mut builder = tar::Builder::new(encoder);
    for entry in fs::read_dir(source_dir)
        .wrap_err_with(|| format!("failed to read directory {}", source_dir.display()))?
    {
        let entry = entry.wrap_err_with(|| {
            format!("failed to read directory entry in {}", source_dir.display())
        })?;
        let path = entry.path();
        // The output runtime's lock file carries no state; the restoring node
        // recreates it on first open.
        if is_hold_file(source_dir, &path) {
            continue;
        }
        let name = entry.file_name();
        let result = if path.is_dir() {
            builder.append_dir_all(&name, &path)
        } else {
            builder.append_path_with_name(&path, &name)
        };
        result.wrap_err_with(|| {
            format!("failed to append {} to consensus archive", path.display())
        })?;
    }

    builder.finish()?;
    let encoder = builder.into_inner()?;
    encoder.finish()?;
    Ok(())
}

/// Whether `path` is the Commonware lock file at the root of `root`.
fn is_hold_file(root: &Path, path: &Path) -> bool {
    path.parent() == Some(root)
        && path
            .file_name()
            .is_some_and(|name| name == COMMONWARE_HOLD_FILE)
}

fn hash_file_blake3(path: &Path) -> eyre::Result<String> {
    let file =
        fs::File::open(path).wrap_err_with(|| format!("failed to open {}", path.display()))?;
    let mut hasher = blake3::Hasher::new();
    hasher
        .update_reader(file)
        .wrap_err_with(|| format!("failed reading {}", path.display()))?;
    Ok(hasher.finalize().to_hex().to_string())
}

fn execution_provider(
    chainspec: Arc<TempoChainSpec>,
    source_datadir: &Path,
) -> eyre::Result<TempoExecutionProvider> {
    let runner = CliRunner::try_default_runtime().wrap_err("failed to fetch execution runtime")?;

    let read_cfg = ReadOnlyConfig::from_datadir(source_datadir);
    let factory = TempoNode::provider_factory_builder()
        .open_read_only(chainspec, read_cfg, runner.runtime())
        .wrap_err("failed to open execution provider")?;

    BlockchainProvider::new(factory).wrap_err("failed to create execution provider")
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::CommandFactory;

    #[test]
    fn help_hides_skip_consensus_override() {
        let help = Args::command().render_long_help().to_string();

        assert!(!help.contains("--skip-consensus"));
    }

    #[test]
    fn args_defaults_to_include_consensus() {
        let args = Args::try_parse_from([
            "tempo",
            "--source-datadir",
            "/source",
            "--output-dir",
            "/output",
        ])
        .unwrap();

        assert_eq!(args.skip_consensus, None);
    }

    #[test]
    fn args_accepts_bare_skip_consensus() {
        let args = Args::try_parse_from([
            "tempo",
            "--source-datadir",
            "/source",
            "--output-dir",
            "/output",
            "--skip-consensus",
        ])
        .unwrap();

        assert_eq!(args.skip_consensus, Some(true));
    }

    #[test]
    fn args_accepts_explicit_skip_consensus_false() {
        let args = Args::try_parse_from([
            "tempo",
            "--source-datadir",
            "/source",
            "--output-dir",
            "/output",
            "--skip-consensus=false",
        ])
        .unwrap();

        assert_eq!(args.skip_consensus, Some(false));
    }

    #[test]
    fn known_chain_sets_chain_id() {
        for &name in SUPPORTED_CHAINS {
            let matches = Args::command()
                .try_get_matches_from([
                    "tempo",
                    "--source-datadir",
                    "/source",
                    "--output-dir",
                    "/output",
                    "--chain",
                    name,
                ])
                .unwrap();

            assert_eq!(
                matches.get_one::<u64>("chain_id").copied(),
                Some(chain_value_parser(name).unwrap().chain_id()),
                "{name}"
            );
        }
    }

    #[test]
    fn unknown_chain_id_fails_before_packaging() {
        let output = tempfile::tempdir().unwrap();
        let output_dir = output.path().join("out");
        let matches = Args::command()
            .try_get_matches_from([
                "tempo",
                "--source-datadir",
                "/nonexistent",
                "--output-dir",
                output_dir.to_str().unwrap(),
            ])
            .unwrap();

        let err = run(&matches).unwrap_err();

        assert_eq!(
            err.to_string(),
            "unknown chain id `1`; pass --chain explicitly"
        );
        assert!(!output_dir.exists());
    }

    #[test]
    fn mismatched_chain_id_fails_before_packaging() {
        let output = tempfile::tempdir().unwrap();
        let output_dir = output.path().join("out");
        let matches = Args::command()
            .try_get_matches_from([
                "tempo",
                "--source-datadir",
                "/nonexistent",
                "--output-dir",
                output_dir.to_str().unwrap(),
                "--chain",
                "mainnet",
                "--chain-id",
                "42431",
            ])
            .unwrap();

        let err = run(&matches).unwrap_err();

        assert_eq!(
            err.to_string(),
            "mismatch in --chain id `4217` and --chain-id `42431`"
        );
        assert!(!output_dir.exists());
    }

    #[test]
    fn consensus_manifest_serializes_binary_fields_as_hex() {
        let manifest = TempoConsensusManifest {
            execution_finalized_height: 40,
            execution_finalized_digest: B256::with_last_byte(0x28),
            tip_finalization_height: 42,
            tip_finalization_digest: B256::with_last_byte(0x2a),
            anchor_finalization_height: 41,
            anchor_finalization_digest: B256::with_last_byte(0x29),
            consensus_archive: SingleArchive {
                file: "consensus.tar.zst".to_string(),
                size: 3,
                decompressed_size: 0,
                blake3: Some("abc".to_string()),
                output_files: Vec::new(),
            },
        };

        let value = serde_json::to_value(manifest).unwrap();

        assert_eq!(value["execution_finalized_height"], 40);
        assert_eq!(value["tip_finalization_height"], 42);
        assert_eq!(
            value["tip_finalization_digest"],
            "0x000000000000000000000000000000000000000000000000000000000000002a"
        );
        assert_eq!(value["anchor_finalization_height"], 41);
        assert_eq!(
            value["anchor_finalization_digest"],
            "0x0000000000000000000000000000000000000000000000000000000000000029"
        );
        assert!(value.get("consensus_archive_partitions").is_none());
        assert_eq!(value["consensus_archive"]["file"], "consensus.tar.zst");
    }

    #[test]
    fn write_zstd_tar_archive_appends_partitions() {
        let dir = tempfile::tempdir().unwrap();
        let output = tempfile::tempdir().unwrap();
        let key_partition = dir.path().join("partition-key");
        let value_partition = dir.path().join("partition-value");
        fs::create_dir_all(key_partition.join("nested")).unwrap();
        fs::create_dir_all(&value_partition).unwrap();
        fs::write(key_partition.join("nested").join("00"), b"key").unwrap();
        fs::write(value_partition.join("00"), b"value").unwrap();
        // The output runtime's lock file must not be packaged, but a blob that
        // merely shares the name inside a partition must be.
        fs::write(dir.path().join(COMMONWARE_HOLD_FILE), b"").unwrap();
        fs::write(value_partition.join(COMMONWARE_HOLD_FILE), b"blob").unwrap();

        let archive_path = output.path().join("consensus.tar.zst");
        write_zstd_tar_archive(&archive_path, dir.path()).unwrap();

        let file = fs::File::open(&archive_path).unwrap();
        let decoder = zstd::stream::read::Decoder::new(file).unwrap();
        let mut archive = tar::Archive::new(decoder);
        let mut paths = archive
            .entries()
            .unwrap()
            .map(|entry| entry.unwrap().path().unwrap().to_string_lossy().to_string())
            .collect::<Vec<_>>();
        paths.sort();

        assert!(paths.iter().any(|p| p == "partition-key/nested/00"));
        assert!(paths.iter().any(|p| p == "partition-value/00"));
        assert!(paths.contains(&format!("partition-value/{COMMONWARE_HOLD_FILE}")));
        assert!(!paths.iter().any(|p| p == COMMONWARE_HOLD_FILE));

        let mut listed = consensus_archive_output_files(dir.path())
            .unwrap()
            .into_iter()
            .map(|file| file.path)
            .collect::<Vec<_>>();
        listed.sort();
        assert_eq!(
            listed,
            vec![
                "partition-key/nested/00".to_string(),
                format!("partition-value/{COMMONWARE_HOLD_FILE}"),
                "partition-value/00".to_string(),
            ]
        );
    }

    #[test]
    fn commonware_runtime_holds_lock_file_while_running() {
        // The runtime syncfs()es its storage filesystem at startup, which can take tens of
        // seconds on a CI disk busy with node tests.
        let dir = crate::tmpfs_tempdir();
        let storage_dir = dir.path().join("consensus");
        assert!(!storage_dir.exists());

        // Run a Commonware runtime on its own thread, as a node process would,
        // and keep it alive until told to stop.
        let (ready_tx, ready_rx) = std::sync::mpsc::channel::<()>();
        let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
        let runtime_dir = storage_dir.clone();
        let runtime = thread::spawn(move || {
            let runner = commonware_runtime::tokio::Runner::new(
                commonware_runtime::tokio::Config::default().with_storage_directory(runtime_dir),
            );
            runner.start(|context| async move {
                // The hold lives as long as the storage handles the context
                // owns, which is the node's whole run.
                let _context = context;
                ready_tx.send(()).unwrap();
                let _ = stop_rx.await;
            });
        });
        ready_rx.recv().unwrap();

        // Constructing the runtime created the directory and exactly the lock
        // file; no blob has been written.
        let entries = fs::read_dir(&storage_dir)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().into_string().unwrap())
            .collect::<Vec<_>>();
        assert_eq!(entries, vec![COMMONWARE_HOLD_FILE.to_string()]);

        // Probe from outside the runtime while it holds the directory.
        let err = ensure_consensus_storage_not_held(&storage_dir).unwrap_err();
        assert!(err.to_string().contains("stop the node"), "{err}");

        // Stopping the runtime releases the hold but leaves the file behind.
        stop_tx.send(()).unwrap();
        runtime.join().unwrap();
        assert!(storage_dir.join(COMMONWARE_HOLD_FILE).is_file());
        ensure_consensus_storage_not_held(&storage_dir).unwrap();
    }

    #[test]
    fn snapshot_refuses_consensus_storage_held_by_another_runtime() {
        let dir = tempfile::tempdir().unwrap();

        // No hold file: the directory predates Commonware's lock.
        ensure_consensus_storage_not_held(dir.path()).unwrap();

        // Hold file present but unlocked: the previous run has exited.
        let hold = dir.path().join(COMMONWARE_HOLD_FILE);
        fs::write(&hold, b"").unwrap();
        ensure_consensus_storage_not_held(dir.path()).unwrap();

        // Locked through a separate open file description, as a running node
        // would hold it.
        let holder = fs::OpenOptions::new().write(true).open(&hold).unwrap();
        holder.lock().unwrap();
        let err = ensure_consensus_storage_not_held(dir.path()).unwrap_err();
        assert!(
            err.to_string().contains("stop the node"),
            "unexpected error: {err}"
        );

        drop(holder);
        ensure_consensus_storage_not_held(dir.path()).unwrap();
    }

    #[test]
    fn package_consensus_archive_sets_plain_output_metadata() {
        let dir = tempfile::tempdir().unwrap();
        let output = tempfile::tempdir().unwrap();
        fs::create_dir_all(dir.path().join("partition").join("nested")).unwrap();
        fs::write(dir.path().join("partition").join("00"), b"abc").unwrap();
        fs::write(
            dir.path().join("partition").join("nested").join("01"),
            b"defg",
        )
        .unwrap();

        let archive = package_consensus_archive(output.path(), &dir).unwrap();

        assert_eq!(archive.decompressed_size, 7);
        assert_eq!(archive.file, "consensus.tar.zst");
        assert!(archive.size > 0);
        assert!(archive.blake3.is_some());

        let mut output_files = archive.output_files;
        output_files.sort_by(|a, b| a.path.cmp(&b.path));
        assert_eq!(output_files.len(), 2);
        assert_eq!(output_files[0].path, "partition/00");
        assert_eq!(output_files[0].size, 3);
        assert_eq!(
            output_files[0].blake3,
            blake3::hash(b"abc").to_hex().to_string(),
        );
        assert_eq!(output_files[1].path, "partition/nested/01");
        assert_eq!(output_files[1].size, 4);
        assert_eq!(
            output_files[1].blake3,
            blake3::hash(b"defg").to_hex().to_string(),
        );
    }
}
