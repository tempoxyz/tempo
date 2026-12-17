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
    tables,
    transaction::DbTx,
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

        let _ = batch_size;
        drop(mdbx_tx);
        drop(mdbx_db);

        // Execute parallel 256-partition bulk-ingest into EvmdbRadixStore + L2 metadata slab.
        crate::migrate_v2_to_v3(&mdbx_dir, &target_db_dir, &data_dir.static_files())
            .wrap_err("bulk v2 -> v3 migration failed")?;

        let mdbx_db = open_db_read_only(&mdbx_dir, Default::default())
            .wrap_err_with(|| format!("failed to reopen source MDBX at {}", mdbx_dir.display()))?;
        let mdbx_tx = mdbx_db
            .tx()
            .wrap_err("failed to open read-only MDBX transaction")?;
        let tempodb = TempoDbEnv::open(&target_db_dir).wrap_err_with(|| {
            format!(
                "failed to reopen migrated TempoDB at {}",
                target_db_dir.display()
            )
        })?;
        let radix_sb = tempodb.radix().superblock();
        let hashed_accounts = radix_sb.total_accounts as usize;
        let hashed_storages = radix_sb.total_storage_slots as usize;
        let bytecodes = mdbx_tx.entries::<tables::Bytecodes>()?;
        let tdb_tx = tempodb
            .tx()
            .wrap_err("failed to open read-only TempoDB transaction for verification")?;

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
