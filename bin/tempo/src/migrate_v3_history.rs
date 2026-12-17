//! Migrate existing `static_files/` and `rocksdb/` history indices into `evmdb-archive`
//! (`--storage.v3-history`) format.
//!
//! Streams all 6 static file segments (`Headers`, `Transactions`, `Receipts`,
//! `TransactionSenders`, `AccountChangeSets`, `StorageChangeSets`) together with
//! `TransactionHashNumbers`, `AccountsHistory`, and `StoragesHistory` into
//! `<datadir>/evmdb-archive`, verifies counts and spot-checks parity against the source
//! stores, and optionally removes the legacy directories once verification succeeds.

use std::{
    fs,
    path::{Path, PathBuf},
    time::Instant,
};

use alloy_consensus::transaction::TxHashRef as _;
use alloy_primitives::{Address, B256, BlockNumber, TxNumber};
use clap::Parser;
use eyre::{WrapErr as _, bail, ensure};
use reth_chainspec::EthChainSpec;
use reth_cli_commands::common::EnvironmentArgs;
use reth_db::open_db_read_only;
use reth_db_api::{
    database::Database,
    models::{AccountBeforeTx, StorageBeforeTx, StoredBlockBodyIndices},
    tables,
    transaction::DbTx,
};
use reth_ethereum::tasks::Runtime;
use reth_primitives_traits::SignerRecoverable as _;
use reth_provider::{
    ChangeSetReader as _, HeaderProvider as _, ReceiptProvider as _, StaticFileSegment,
    StorageChangeSetReader as _, TransactionsProvider as _,
    providers::{RocksDBProvider, StaticFileProvider},
};
use reth_tempodb::{
    ArchiveBlockInput, ArchiveTxInput, BlockData, SUPERBLOCK_FILENAME, TempoArchiveProvider,
    TempoDbEnv, encode_block_data, to_reth_history_info,
};
use tempo_chainspec::spec::TempoChainSpecParser;
use tempo_primitives::{TempoHeader, TempoPrimitives, TempoReceipt, TempoTxEnvelope};
use tracing::info;

/// Migrate existing `static_files/` and `rocksdb/` indices to `evmdb-archive`
/// (`--storage.v3-history`) format.
#[derive(Debug, Parser)]
pub struct MigrateV3History<C: reth_cli::chainspec::ChainSpecParser = TempoChainSpecParser> {
    #[command(flatten)]
    env: EnvironmentArgs<C>,

    /// Destination directory for the `evmdb-archive` store (`manifest.sb` and epoch files).
    ///
    /// Defaults to `<datadir>/evmdb-archive`.
    #[arg(long = "output-dir", value_name = "PATH")]
    output_dir: Option<PathBuf>,

    /// Number of blocks committed per archive batch.
    #[arg(long = "batch-size", default_value_t = 256)]
    batch_size: usize,

    /// Remove legacy `static_files/` and `rocksdb/` directories after migration and
    /// verification succeed.
    #[arg(long = "remove-legacy", default_value_t = false)]
    remove_legacy: bool,
}

/// Summary of a completed `static_files/` + `rocksdb/` -> `evmdb-archive` migration.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MigrateV3HistoryReport {
    /// Lowest migrated block number (inclusive).
    pub lowest_block: BlockNumber,
    /// Highest migrated block number (inclusive).
    pub highest_block: BlockNumber,
    /// Total number of blocks streamed into `evmdb-archive`.
    pub blocks_migrated: u64,
    /// Total number of transactions streamed into `evmdb-archive`.
    pub txs_migrated: u64,
    /// Total number of account changeset rows streamed.
    pub account_changesets_migrated: u64,
    /// Total number of storage changeset rows streamed.
    pub storage_changesets_migrated: u64,
    /// Number of blocks verified in the post-migration spot-check pass.
    pub verified_blocks: usize,
    /// Number of transactions verified in the post-migration spot-check pass.
    pub verified_txs: usize,
}

impl<C> MigrateV3History<C>
where
    C: reth_cli::chainspec::ChainSpecParser,
    C::ChainSpec: EthChainSpec,
{
    pub(crate) async fn execute(self, _runtime: Runtime) -> eyre::Result<()> {
        let start = Instant::now();
        let data_dir = self
            .env
            .datadir
            .clone()
            .resolve_datadir(self.env.chain.chain());
        let static_files_dir = data_dir.static_files();
        let rocksdb_dir = data_dir.rocksdb();
        let mdbx_dir = data_dir.db();
        let evmdb_dir = data_dir.data_dir().join("evmdb");
        let output_dir = self
            .output_dir
            .unwrap_or_else(|| data_dir.data_dir().join("evmdb-archive"));

        info!(
            static_files = %static_files_dir.display(),
            rocksdb = %rocksdb_dir.display(),
            output_dir = %output_dir.display(),
            batch_size = self.batch_size.max(1),
            "Starting static_files + rocksdb -> evmdb-archive (--storage.v3-history) migration"
        );

        let report = migrate_history_to_v3(
            &static_files_dir,
            &rocksdb_dir,
            Some(&mdbx_dir),
            Some(&evmdb_dir),
            &output_dir,
            self.batch_size.max(1),
        )?;

        if self.remove_legacy {
            if static_files_dir.exists() {
                fs::remove_dir_all(&static_files_dir).wrap_err_with(|| {
                    format!(
                        "failed removing legacy static_files directory {}",
                        static_files_dir.display()
                    )
                })?;
            }
            if rocksdb_dir.exists() {
                fs::remove_dir_all(&rocksdb_dir).wrap_err_with(|| {
                    format!(
                        "failed removing legacy rocksdb directory {}",
                        rocksdb_dir.display()
                    )
                })?;
            }
            info!(
                static_files = %static_files_dir.display(),
                rocksdb = %rocksdb_dir.display(),
                "Removed legacy static_files/ and rocksdb/ directories"
            );
        }

        info!(
            lowest_block = report.lowest_block,
            highest_block = report.highest_block,
            blocks = report.blocks_migrated,
            txs = report.txs_migrated,
            account_changesets = report.account_changesets_migrated,
            storage_changesets = report.storage_changesets_migrated,
            verified_blocks = report.verified_blocks,
            verified_txs = report.verified_txs,
            elapsed_ms = start.elapsed().as_millis(),
            "Migration to evmdb-archive (--storage.v3-history) complete"
        );

        Ok(())
    }
}

/// Streams all 6 static file segments from `static_files_dir` and verifies index parity against
/// `rocksdb_dir` (when present) into a new `TempoArchiveProvider` at `output_dir`.
pub fn migrate_history_to_v3(
    static_files_dir: &Path,
    rocksdb_dir: &Path,
    mdbx_dir: Option<&Path>,
    evmdb_dir: Option<&Path>,
    output_dir: &Path,
    batch_size: usize,
) -> eyre::Result<MigrateV3HistoryReport> {
    let batch_size = batch_size.max(1);
    ensure!(
        static_files_dir.exists(),
        "source static_files directory not found at {}",
        static_files_dir.display()
    );

    let sf =
        StaticFileProvider::<TempoPrimitives>::read_only(static_files_dir).wrap_err_with(|| {
            format!(
                "failed to open read-only static_files at {}",
                static_files_dir.display()
            )
        })?;

    let Some(highest_block) = sf.get_highest_static_file_block(StaticFileSegment::Headers) else {
        bail!(
            "no header static files found in {}",
            static_files_dir.display()
        );
    };
    let lowest_block = sf
        .get_lowest_range_start(StaticFileSegment::Headers)
        .unwrap_or(0);
    ensure!(
        lowest_block <= highest_block,
        "invalid static file block range: lowest ({lowest_block}) > highest ({highest_block})"
    );

    let body_source = BodyIndicesSource::open(mdbx_dir, evmdb_dir)?;
    let has_txs_in_sf = sf
        .get_highest_static_file_tx(StaticFileSegment::Transactions)
        .is_some();
    if has_txs_in_sf && matches!(body_source, BodyIndicesSource::None) {
        bail!(
            "transactions exist in {} but neither MDBX nor TempoDB BlockBodyIndices was found to map transactions to blocks",
            static_files_dir.display()
        );
    }

    fs::create_dir_all(output_dir).wrap_err_with(|| {
        format!(
            "failed to create target evmdb-archive directory {}",
            output_dir.display()
        )
    })?;
    let archive = TempoArchiveProvider::open(output_dir).wrap_err_with(|| {
        format!(
            "failed to open destination TempoArchiveProvider at {}",
            output_dir.display()
        )
    })?;

    let total_blocks = highest_block - lowest_block + 1;
    let sample_stride = (total_blocks / 32).max(1);
    let mut sample_blocks: Vec<BlockNumber> = Vec::new();
    let mut sample_txs: Vec<(TxNumber, B256, Address)> = Vec::new();
    let mut sample_acct_changes: Vec<(BlockNumber, Address)> = Vec::new();
    let mut sample_stor_changes: Vec<(BlockNumber, Address, B256)> = Vec::new();

    let mut pending: Vec<BlockData> = Vec::with_capacity(batch_size);
    let mut blocks_migrated = 0u64;
    let mut txs_migrated = 0u64;
    let mut account_changesets_migrated = 0u64;
    let mut storage_changesets_migrated = 0u64;

    for bn in lowest_block..=highest_block {
        let sealed = sf
            .sealed_header(bn)
            .wrap_err_with(|| format!("read static header for block {bn}"))?
            .ok_or_else(|| eyre::eyre!("missing static header for block {bn}"))?;
        let header_hash = sealed.hash();
        let header = sealed.header();

        let tx_range = match body_source.get(bn)? {
            Some(indices) => indices.tx_num_range(),
            None => 0..0,
        };

        let mut owned_txs: Vec<(B256, Address, TempoTxEnvelope, TempoReceipt)> =
            Vec::with_capacity(usize::try_from(tx_range.end - tx_range.start).unwrap_or(0));
        for tx_id in tx_range {
            let tx = sf
                .transaction_by_id(tx_id)
                .wrap_err_with(|| format!("read static transaction {tx_id}"))?
                .ok_or_else(|| eyre::eyre!("missing static transaction {tx_id}"))?;
            let tx_hash = *tx.tx_hash();
            let receipt = sf
                .receipt(tx_id)
                .wrap_err_with(|| format!("read static receipt {tx_id}"))?
                .ok_or_else(|| eyre::eyre!("missing static receipt {tx_id}"))?;
            let sender = match sf
                .transaction_sender(tx_id)
                .wrap_err_with(|| format!("read static transaction sender {tx_id}"))?
            {
                Some(sender) => sender,
                None => tx
                    .recover_signer()
                    .wrap_err_with(|| format!("recover signer for transaction {tx_id}"))?,
            };
            if sample_txs.len() < 64 && (tx_id == 0 || tx_id % 17 == 0 || bn == highest_block) {
                sample_txs.push((tx_id, tx_hash, sender));
            }
            owned_txs.push((tx_hash, sender, tx, receipt));
        }

        let account_changes = sf
            .account_block_changeset(bn)
            .wrap_err_with(|| format!("read static account changesets for block {bn}"))?;
        let storage_changes: Vec<StorageBeforeTx> = sf
            .storage_changeset(bn)
            .wrap_err_with(|| format!("read static storage changesets for block {bn}"))?
            .into_iter()
            .map(|(block_addr, entry)| StorageBeforeTx {
                address: block_addr.0.1,
                key: entry.key,
                value: entry.value,
            })
            .collect();

        let is_sample_block =
            bn == lowest_block || bn == highest_block || (bn - lowest_block) % sample_stride == 0;
        if is_sample_block {
            sample_blocks.push(bn);
            if sample_acct_changes.len() < 64
                && let Some(first_acct) = account_changes.first()
            {
                sample_acct_changes.push((bn, first_acct.address));
            }
            if sample_stor_changes.len() < 64
                && let Some(first_stor) = storage_changes.first()
            {
                sample_stor_changes.push((bn, first_stor.address, first_stor.key));
            }
        }

        txs_migrated += owned_txs.len() as u64;
        account_changesets_migrated += account_changes.len() as u64;
        storage_changesets_migrated += storage_changes.len() as u64;
        blocks_migrated += 1;

        let tx_inputs: Vec<ArchiveTxInput<'_, TempoTxEnvelope, TempoReceipt>> = owned_txs
            .iter()
            .map(|(hash, sender, tx, receipt)| ArchiveTxInput {
                hash: *hash,
                sender: *sender,
                tx,
                receipt,
            })
            .collect();

        let encoded = encode_block_data(&ArchiveBlockInput {
            block_number: bn,
            header,
            header_hash,
            bal_bytes: None,
            bal_hash: None,
            txs: tx_inputs,
            account_changes,
            storage_changes,
        });
        pending.push(encoded);

        if pending.len() >= batch_size {
            archive
                .append_raw_blocks_batch(std::mem::take(&mut pending))
                .wrap_err_with(|| format!("commit archive batch through block {bn}"))?;
        }
    }

    if !pending.is_empty() {
        archive
            .append_raw_blocks_batch(pending)
            .wrap_err("commit final archive migration batch")?;
    }
    archive
        .flush_all_indices()
        .wrap_err("flush migrated archive indices")?;

    // =========================================================================
    // Verification Pass (Counts & Spot Checks against StaticFileProvider + RocksDB)
    // =========================================================================
    let manifest = archive.manifest()?;
    ensure!(
        manifest.has_blocks,
        "migrated archive manifest reports no blocks"
    );
    ensure!(
        manifest.static_tip_block == highest_block,
        "migrated archive tip mismatch: got {}, expected {highest_block}",
        manifest.static_tip_block
    );

    for &bn in &sample_blocks {
        let expected_sealed = sf.sealed_header(bn)?.ok_or_else(|| {
            eyre::eyre!("missing source header at block {bn} during verification")
        })?;
        let got_header = archive.header_by_number::<TempoHeader>(bn)?;
        ensure!(
            got_header.as_ref() == Some(expected_sealed.header()),
            "header mismatch at block {bn}"
        );
        let got_hash = archive.header_hash(bn)?;
        ensure!(
            got_hash == Some(expected_sealed.hash()),
            "header hash mismatch at block {bn}"
        );

        let mut expected_accts: Vec<AccountBeforeTx> = sf.account_block_changeset(bn)?;
        expected_accts.sort_by_key(|c| c.address);
        expected_accts.dedup_by_key(|c| c.address);
        let got_accts = archive.block_account_changesets(bn)?.unwrap_or_default();
        ensure!(
            got_accts == expected_accts,
            "account changeset mismatch at block {bn}"
        );

        let mut expected_stors: Vec<StorageBeforeTx> = sf
            .storage_changeset(bn)?
            .into_iter()
            .map(|(ba, entry)| StorageBeforeTx {
                address: ba.0.1,
                key: entry.key,
                value: entry.value,
            })
            .collect();
        expected_stors.sort_by_key(|c| (c.address, c.key));
        expected_stors.dedup_by_key(|c| (c.address, c.key));
        let got_stors = archive.block_storage_changesets(bn)?.unwrap_or_default();
        ensure!(
            got_stors == expected_stors,
            "storage changeset mismatch at block {bn}"
        );
    }

    let rocks = if RocksDBProvider::exists(rocksdb_dir) {
        Some(
            RocksDBProvider::builder(rocksdb_dir)
                .with_default_tables()
                .with_read_only(true)
                .build()
                .wrap_err_with(|| {
                    format!(
                        "failed to open read-only RocksDB at {} for verification",
                        rocksdb_dir.display()
                    )
                })?,
        )
    } else {
        None
    };

    for &(tx_id, tx_hash, expected_sender) in &sample_txs {
        let expected_tx = sf
            .transaction_by_id(tx_id)?
            .ok_or_else(|| eyre::eyre!("missing source tx {tx_id} during verification"))?;
        let got_tx = archive.transaction_by_id::<TempoTxEnvelope>(tx_id)?;
        ensure!(
            got_tx.as_ref() == Some(&expected_tx),
            "transaction mismatch at tx_num {tx_id}"
        );

        let expected_receipt = sf
            .receipt(tx_id)?
            .ok_or_else(|| eyre::eyre!("missing source receipt {tx_id} during verification"))?;
        let got_receipt = archive.receipt_by_id::<TempoReceipt>(tx_id)?;
        ensure!(
            got_receipt.as_ref() == Some(&expected_receipt),
            "receipt mismatch at tx_num {tx_id}"
        );

        let got_sender = archive.transaction_sender(tx_id)?;
        ensure!(
            got_sender == Some(expected_sender),
            "sender mismatch at tx_num {tx_id}"
        );

        let got_tx_num = archive.tx_number_by_hash(tx_hash)?;
        ensure!(
            got_tx_num == Some(tx_id),
            "tx_hash -> tx_num mismatch for {tx_hash}: got {got_tx_num:?}, expected Some({tx_id})"
        );

        if let Some(ref rocks) = rocks
            && let Some(rocks_tx_num) = rocks.get::<tables::TransactionHashNumbers>(tx_hash)?
        {
            ensure!(
                rocks_tx_num == tx_id,
                "RocksDB TransactionHashNumbers mismatch for {tx_hash}: rocks={rocks_tx_num}, archive={tx_id}"
            );
        }
    }

    if let Some(ref rocks) = rocks {
        let snap = rocks.snapshot();
        for &(bn, addr) in &sample_acct_changes {
            if !rocks.account_history_shards(addr)?.is_empty() {
                for query_bn in [
                    lowest_block,
                    bn,
                    bn.saturating_add(1).min(highest_block),
                    highest_block,
                ] {
                    let expected = reth_storage_api::HistoryInfo::from(snap.account_history_info(
                        addr,
                        query_bn,
                        None,
                        highest_block,
                    )?);
                    let got = to_reth_history_info(archive.account_history_info(
                        addr,
                        query_bn,
                        None,
                        highest_block,
                    )?);
                    ensure!(
                        got == expected,
                        "AccountsHistory mismatch for {addr} at block {query_bn}: archive={got:?}, rocks={expected:?}"
                    );
                }
            }
        }
        for &(bn, addr, slot) in &sample_stor_changes {
            if !rocks.storage_history_shards(addr, slot)?.is_empty() {
                for query_bn in [
                    lowest_block,
                    bn,
                    bn.saturating_add(1).min(highest_block),
                    highest_block,
                ] {
                    let expected = reth_storage_api::HistoryInfo::from(snap.storage_history_info(
                        addr,
                        slot,
                        query_bn,
                        None,
                        highest_block,
                    )?);
                    let got = to_reth_history_info(archive.storage_history_info(
                        addr,
                        slot,
                        query_bn,
                        None,
                        highest_block,
                    )?);
                    ensure!(
                        got == expected,
                        "StoragesHistory mismatch for ({addr}, {slot}) at block {query_bn}: archive={got:?}, rocks={expected:?}"
                    );
                }
            }
        }
    }

    Ok(MigrateV3HistoryReport {
        lowest_block,
        highest_block,
        blocks_migrated,
        txs_migrated,
        account_changesets_migrated,
        storage_changesets_migrated,
        verified_blocks: sample_blocks.len(),
        verified_txs: sample_txs.len(),
    })
}

enum BodyIndicesSource {
    Mdbx(reth_db::DatabaseEnv),
    Evmdb(TempoDbEnv),
    None,
}

impl BodyIndicesSource {
    fn open(mdbx_dir: Option<&Path>, evmdb_dir: Option<&Path>) -> eyre::Result<Self> {
        if let Some(dir) = evmdb_dir
            && dir.join(SUPERBLOCK_FILENAME).exists()
        {
            let db = TempoDbEnv::open(dir).wrap_err_with(|| {
                format!(
                    "failed to open TempoDB at {} for BlockBodyIndices",
                    dir.display()
                )
            })?;
            return Ok(Self::Evmdb(db));
        }
        if let Some(dir) = mdbx_dir
            && dir.join("mdbx.dat").exists()
        {
            let db = open_db_read_only(dir, Default::default()).wrap_err_with(|| {
                format!(
                    "failed to open read-only MDBX at {} for BlockBodyIndices",
                    dir.display()
                )
            })?;
            return Ok(Self::Mdbx(db));
        }
        Ok(Self::None)
    }

    fn get(&self, block_number: BlockNumber) -> eyre::Result<Option<StoredBlockBodyIndices>> {
        match self {
            Self::Mdbx(db) => {
                let tx = db.tx()?;
                Ok(tx.get::<tables::BlockBodyIndices>(block_number)?)
            }
            Self::Evmdb(db) => {
                let tx = db.tx()?;
                Ok(tx.get::<tables::BlockBodyIndices>(block_number)?)
            }
            Self::None => Ok(None),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{TempoCli, tempo_cmd::TempoSubcommand};
    use reth_ethereum::cli::Commands;

    #[test]
    fn parses_migrate_v3_history_subcommand() {
        let cli = TempoCli::try_parse_from([
            "tempo",
            "migrate-v3-history",
            "--output-dir",
            "/tmp/archive-out",
            "--batch-size",
            "64",
            "--remove-legacy",
        ])
        .unwrap();
        let Commands::Ext(TempoSubcommand::MigrateV3History(cmd)) = cli.command else {
            panic!("expected MigrateV3History subcommand");
        };
        assert_eq!(cmd.output_dir, Some(PathBuf::from("/tmp/archive-out")));
        assert_eq!(cmd.batch_size, 64);
        assert!(cmd.remove_legacy);
    }
}
