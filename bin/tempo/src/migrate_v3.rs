//! Migrate an existing MDBX datadir to TempoDB (`--storage.v3`) format.
//!
//! Streams `HashedAccounts`, `HashedStorages`, and `Bytecodes` (along with
//! essential execution metadata tables) from the source MDBX database into
//! `TempoDbEnv`, leaving `static_files/` and `rocksdb/` completely untouched,
//! and verifies the resulting Ethereum `state_root`.

use std::{
    fs,
    path::PathBuf,
    time::Instant,
};

use alloy_consensus::BlockHeader as _;
use alloy_primitives::B256;
use clap::Parser;
use eyre::{WrapErr as _, bail, ensure};
use reth_chainspec::EthChainSpec;
use reth_cli_commands::common::EnvironmentArgs;
use reth_db::open_db_read_only;
use reth_db_api::{
    cursor::DbCursorRO,
    database::Database,
    table::Table,
    tables,
    transaction::{DbTx, DbTxMut},
};
use reth_ethereum::tasks::Runtime;
use reth_provider::{
    HeaderProvider as _,
    providers::StaticFileProvider,
};
use reth_tempodb::{TempoDbEnv, TempoDbParallelRoot};
use tempo_chainspec::spec::TempoChainSpecParser;
use tempo_primitives::TempoPrimitives;
use tracing::info;

/// Migrate an existing MDBX datadir to TempoDB (`--storage.v3`) format.
#[derive(Debug, Parser)]
pub struct MigrateV3<C: reth_cli::chainspec::ChainSpecParser = TempoChainSpecParser> {
    #[command(flatten)]
    env: EnvironmentArgs<C>,

    /// Destination directory for the TempoDB files (`tempodb.wal`, `tempodb.ckpt`).
    ///
    /// Defaults to the source datadir's `db/` directory.
    #[arg(long = "output-db", value_name = "PATH")]
    output_db: Option<PathBuf>,

    /// Number of table entries streamed per TempoDB commit batch.
    #[arg(long = "batch-size", default_value_t = 10_000)]
    batch_size: usize,

    /// Worker threads for `TempoDbParallelRoot` state root verification.
    #[arg(long = "threads", default_value_t = 8)]
    threads: usize,

    /// Remove `mdbx.dat` and `mdbx.lck` from the source `db/` directory after
    /// migration and `state_root` verification succeed.
    #[arg(long = "remove-mdbx", default_value_t = false)]
    remove_mdbx: bool,
}

impl<C> MigrateV3<C>
where
    C: reth_cli::chainspec::ChainSpecParser,
    C::ChainSpec: EthChainSpec,
{
    pub(crate) async fn execute(self, _runtime: Runtime) -> eyre::Result<()> {
        let start = Instant::now();
        let batch_size = self.batch_size.max(1);
        let threads = self.threads.max(1);

        let data_dir = self
            .env
            .datadir
            .clone()
            .resolve_datadir(self.env.chain.chain());
        let mdbx_dir = data_dir.db();
        let mdbx_dat = mdbx_dir.join("mdbx.dat");
        ensure!(
            mdbx_dat.exists(),
            "source MDBX database not found at {}",
            mdbx_dat.display()
        );

        let target_db_dir = self.output_db.unwrap_or_else(|| mdbx_dir.clone());
        fs::create_dir_all(&target_db_dir).wrap_err_with(|| {
            format!(
                "failed to create target TempoDB directory {}",
                target_db_dir.display()
            )
        })?;

        info!(
            source_db = %mdbx_dir.display(),
            target_db = %target_db_dir.display(),
            static_files = %data_dir.static_files().display(),
            "Starting MDBX -> TempoDB (--storage.v3) migration (static_files/ and rocksdb/ untouched)"
        );

        let mdbx_db = open_db_read_only(&mdbx_dir, Default::default())
            .wrap_err_with(|| format!("failed to open source MDBX at {}", mdbx_dir.display()))?;
        let mdbx_tx = mdbx_db
            .tx()
            .wrap_err("failed to open read-only MDBX transaction")?;

        // Read optional tip canonical header state_root from static_files (read-only) or MDBX.
        let tip_header_root = read_tip_header_state_root(&mdbx_tx, &data_dir.static_files());

        let tempodb = TempoDbEnv::open(&target_db_dir).wrap_err_with(|| {
            format!(
                "failed to open destination TempoDB at {}",
                target_db_dir.display()
            )
        })?;

        // Stream core v3 state tables.
        let hashed_accounts = stream_table::<tables::HashedAccounts>(&mdbx_tx, &tempodb, batch_size)
            .wrap_err("failed streaming HashedAccounts")?;
        info!(count = hashed_accounts, "Streamed HashedAccounts");

        let hashed_storages = stream_table::<tables::HashedStorages>(&mdbx_tx, &tempodb, batch_size)
            .wrap_err("failed streaming HashedStorages")?;
        info!(count = hashed_storages, "Streamed HashedStorages");

        let bytecodes = stream_table::<tables::Bytecodes>(&mdbx_tx, &tempodb, batch_size)
            .wrap_err("failed streaming Bytecodes")?;
        info!(count = bytecodes, "Streamed Bytecodes");

        // Stream essential execution metadata & canonical index tables so the datadir boots cleanly.
        let _ = stream_table::<tables::StageCheckpoints>(&mdbx_tx, &tempodb, batch_size)?;
        let _ = stream_table::<tables::PruneCheckpoints>(&mdbx_tx, &tempodb, batch_size)?;
        let _ = stream_table::<tables::VersionHistory>(&mdbx_tx, &tempodb, batch_size)?;
        let _ = stream_table::<tables::CanonicalHeaders>(&mdbx_tx, &tempodb, batch_size)?;
        let _ = stream_table::<tables::HeaderNumbers>(&mdbx_tx, &tempodb, batch_size)?;
        let _ = stream_table::<tables::Headers>(&mdbx_tx, &tempodb, batch_size)?;
        let _ = stream_table::<tables::BlockBodyIndices>(&mdbx_tx, &tempodb, batch_size)?;
        let _ = stream_table::<tables::HeaderTerminalDifficulties>(&mdbx_tx, &tempodb, batch_size)?;

        // Persist an atomic checkpoint on disk.
        tempodb
            .checkpoint()
            .wrap_err("failed to checkpoint migrated TempoDB")?;

        // Verify entry counts and state_root against source MDBX (and tip header when present).
        let tdb_tx = tempodb
            .tx()
            .wrap_err("failed to open read-only TempoDB transaction for verification")?;

        let tdb_accounts = tdb_tx.entries::<tables::HashedAccounts>()?;
        let tdb_storages = tdb_tx.entries::<tables::HashedStorages>()?;
        let tdb_bytecodes = tdb_tx.entries::<tables::Bytecodes>()?;
        ensure!(
            tdb_accounts == hashed_accounts
                && tdb_storages == hashed_storages
                && tdb_bytecodes == bytecodes,
            "migrated entry count mismatch: HashedAccounts ({tdb_accounts} vs {hashed_accounts}),              HashedStorages ({tdb_storages} vs {hashed_storages}),              Bytecodes ({tdb_bytecodes} vs {bytecodes})"
        );

        info!(threads, "Verifying Ethereum MPT state_root");
        let (_, source_root) = TempoDbParallelRoot::from_db_tx(&mdbx_tx, threads)
            .wrap_err("failed computing source MDBX state_root")?;
        let (_, migrated_root) = TempoDbParallelRoot::from_db_tx(&tdb_tx, threads)
            .wrap_err("failed computing migrated TempoDB state_root")?;

        if migrated_root != source_root {
            bail!(
                "state_root verification failed: migrated TempoDB root {migrated_root:?} != source MDBX root {source_root:?}"
            );
        }

        if let Some((tip_num, header_root)) = tip_header_root {
            if migrated_root != header_root {
                bail!(
                    "state_root verification failed against tip block {tip_num}:                      migrated TempoDB root {migrated_root:?} != header state_root {header_root:?}"
                );
            }
            info!(
                tip_block = tip_num,
                state_root = %migrated_root,
                "Verified state_root matches tip canonical header and source MDBX"
            );
        } else {
            info!(
                state_root = %migrated_root,
                "Verified state_root matches source MDBX"
            );
        }

        drop(tdb_tx);
        drop(mdbx_tx);
        drop(mdbx_db);

        if self.remove_mdbx {
            for file in ["mdbx.dat", "mdbx.lck"] {
                let p = mdbx_dir.join(file);
                if p.exists() {
                    fs::remove_file(&p)
                        .wrap_err_with(|| format!("failed removing {}", p.display()))?;
                }
            }
            info!(path = %mdbx_dir.display(), "Removed mdbx.dat and mdbx.lck");
        }

        info!(
            hashed_accounts,
            hashed_storages,
            bytecodes,
            state_root = %migrated_root,
            elapsed_ms = start.elapsed().as_millis(),
            "Migration to TempoDB (--storage.v3) complete"
        );
        Ok(())
    }
}

fn stream_table<T: Table>(
    mdbx_tx: &impl DbTx,
    tempodb: &TempoDbEnv,
    batch_size: usize,
) -> eyre::Result<usize> {
    let mut cursor = mdbx_tx.cursor_read::<T>()?;
    let mut walker = cursor.walk(None)?;
    let mut total = 0usize;
    let mut in_batch = 0usize;
    let mut tx_mut = tempodb.tx_mut()?;

    while let Some(entry) = walker.next() {
        let (k, v) = entry?;
        tx_mut.put::<T>(k, v)?;
        total += 1;
        in_batch += 1;

        if in_batch >= batch_size {
            tx_mut.commit()?;
            tx_mut = tempodb.tx_mut()?;
            in_batch = 0;
        }
    }

    if in_batch > 0 {
        tx_mut.commit()?;
    } else {
        tx_mut.abort();
    }

    Ok(total)
}

fn read_tip_header_state_root(
    mdbx_tx: &impl DbTx,
    static_files_dir: &std::path::Path,
) -> Option<(u64, B256)> {
    // Prefer static_files Headers segment (read-only) when present, falling back to MDBX Headers.
    if static_files_dir.exists()
        && let Ok(sf) = StaticFileProvider::<TempoPrimitives>::read_only(static_files_dir)
        && let Some(highest) = sf.get_highest_static_file_block(reth_provider::StaticFileSegment::Headers)
        && let Ok(Some(header)) = sf.header_by_number(highest)
    {
        return Some((highest, header.state_root()));
    }

    let mut cursor = mdbx_tx.cursor_read::<tables::Headers>().ok()?;
    let (block_num, header) = cursor.last().ok()??;
    Some((block_num, header.state_root()))
}
